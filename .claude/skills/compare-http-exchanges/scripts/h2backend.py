#!/usr/bin/env python3
"""Put scripted HTTP/2 servers behind the reference haproxy and ours and diff
what the clients get, the frames the servers see and the log lines.

    python3 -B h2backend.py CASES.py [name-substring ...]     SHOW=1 prints the reference's

CASES.py defines CASES, a list of dicts, and may define CONFIG. A case:
  name      shown on a difference
  clients   list of client scripts, run side by side: bytes (sent), float
            (pause), ("wait", seconds) reads until that long silent (also done
            at the end), "CLOSE", "RESET", "SHUT". Default: one GET.
  serve     list of server scripts, one for each connection in the order of
            arrival, the last one for all further ones. Steps:
              REQ       waits for the next request (HEADERS) of the connection
              ("read", type)  waits for the next frame of that type
              ("split", function)  sends what it returns byte by byte
              bytes     sent; a function of the list of stream ids seen
                        returns the bytes (see r(), d(), trailers())
              float     pause; CLOSE, RESET end the connection
  settings  values of the server's SETTINGS: ((3, 1), ...); None sends none
  ack       False: client SETTINGS and PING are not answered
  h2        True: the clients speak HTTP/2 ({fe} is then `proto h2`)
  config    lines appended to CONFIG; listen: a whole configuration instead
  unordered True: only which lines there are counts
{fe} {s1} {s2} {dead} are replaced in configurations.
"""
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port, REF, OURS, CLOSE  # noqa: E402
from h2frames import (PREFACE, frame, settings, field, block, headers, data, rst, wu, ping,  # noqa: E402
                      goaway, frames, show, normal, DATA, HEADERS, PRIORITY, RST, SETTINGS, PING,
                      GOAWAY, WU, CONT, ES, ACK, EH, PADDED)

REQ, RESET = "REQ", "RESET"

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    option httplog
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1} proto h2
"""

GET = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"


def resp_block(status=200, extra=()):
    return field(":status", str(status)) + b"".join(field(n, v) for n, v in extra)


def r(status=200, extra=(), es=False, i=-1, flags=None):
    """Response HEADERS for the i-th stream seen."""
    return lambda sids: frame(HEADERS, (EH | (ES if es else 0)) if flags is None else flags, sids[i],
                              resp_block(status, extra))


def d(payload=b"ok", es=True, i=-1):
    return lambda sids: data(sids[i], payload, es)


def trailers(fields=(("x-t", "v"),), es=True, i=-1):
    return lambda sids: frame(HEADERS, EH | (ES if es else 0), sids[i], b"".join(field(n, v) for n, v in fields))


def rs(code=8, i=-1):
    return lambda sids: rst(sids[i], code)


def ga(off=0, code=0, i=-1):
    """GOAWAY naming the stream `off` after the i-th seen."""
    return lambda sids: goaway(max(sids[i] + off, 0) if sids else 0, code)


def w(n, i=-1):
    return lambda sids: wu(sids[i], n)


def both(*parts):
    return lambda sids: b"".join(p(sids) if callable(p) else p for p in parts)


# The head and the data in one write: what is said of windows depends on
# what arrives together.
OK = [REQ, both(r(), d())]


class Server:
    def __init__(self, scripts, values, ack):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        self.port = self.sock.getsockname()[1]
        self.scripts, self.values, self.ack = scripts, values, ack
        self.seen = []
        self.conns = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            record = []
            script = self.scripts[min(len(self.seen), len(self.scripts) - 1)]
            self.seen.append(record)
            self.conns.append(conn)
            threading.Thread(target=self.handle, args=(conn, record, script), daemon=True).start()

    def handle(self, conn, record, script):
        lock = threading.Condition()
        arrived = []          # (type, sid) not yet waited for
        sids = []
        done = [False]

        def send(b):
            try:
                conn.sendall(b)
            except OSError:
                pass

        def read():
            buf, started = b"", False
            while True:
                try:
                    part = conn.recv(65536)
                except OSError as e:
                    if not done[0]:
                        record.append("end " + type(e).__name__)
                    break
                if not part:
                    if not done[0]:
                        record.append("end eof")
                    break
                buf += part
                if not started:
                    if len(buf) < len(PREFACE):
                        if PREFACE.startswith(buf):
                            continue
                    if buf.startswith(PREFACE):
                        buf = buf[len(PREFACE):]
                        record.append("preface")
                    else:
                        record.append("raw " + repr(buf[:200]))
                        buf = b""
                        continue
                    started = True
                while len(buf) >= 9:
                    n = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + n:
                        break
                    ft, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
                    payload, buf = buf[9:9 + n], buf[9 + n:]
                    record.append(show(ft, flags, sid, payload))
                    if self.ack and ft == SETTINGS and not flags & ACK:
                        send(settings(ack=True))
                    if self.ack and ft == PING and not flags & ACK:
                        send(ping(payload, ack=True))
                    with lock:
                        arrived.append((ft, sid))
                        lock.notify_all()
            with lock:
                done.append(True)
                lock.notify_all()

        def wait_for(ft):
            end = time.time() + 4
            with lock:
                while True:
                    for k, (got, sid) in enumerate(arrived):
                        if got == ft:
                            del arrived[k]
                            return sid
                    if len(done) > 1 or time.time() > end:
                        return None
                    lock.wait(0.05)

        if self.values is not None:
            send(settings(*self.values))
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        for step in script:
            if step == REQ:
                sid = wait_for(HEADERS)
                if sid is None:
                    break
                sids.append(sid)
            elif isinstance(step, tuple) and step[0] == "split":
                for byte in step[1](sids):
                    send(bytes([byte]))
                    time.sleep(0.002)
            elif isinstance(step, tuple):
                if wait_for(step[1]) is None:
                    break
            elif step == CLOSE:
                done[0] = True
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                break
            elif step == RESET:
                done[0] = True
                # A close does nothing to a socket a thread reads from.
                conn.shutdown(socket.SHUT_RD)
                reader.join(2)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return
            elif isinstance(step, float):
                time.sleep(step)
            elif callable(step):
                send(step(sids))
            else:
                send(step)
        reader.join(6)
        conn.close()


def client(port, script, start):
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    got, events, closed = b"", [], False

    def read(quiet):
        nonlocal got, closed
        end = time.time() + 8
        while not closed and time.time() < end:
            conn.settimeout(quiet)
            try:
                part = conn.recv(65536)
            except socket.timeout:
                return
            except OSError as e:
                events.append("error " + type(e).__name__)
                closed = True
                return
            if not part:
                events.append("eof")
                closed = True
                return
            got += part

    time.sleep(start)
    for step in script:
        try:
            if isinstance(step, bytes):
                conn.sendall(step)
            elif isinstance(step, float):
                time.sleep(step)
            elif step == "SHUT":
                conn.shutdown(socket.SHUT_WR)
            elif step in ("CLOSE", "RESET"):
                if step == "RESET":
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                closed = True
            else:
                read(step[1])
        except OSError as e:
            events.append("send failed " + type(e).__name__)
    read(0.6)
    if not closed:
        conn.close()
    return got, events


def run(binary, case, config):
    server = Server(case.get("serve", [OK]), case.get("settings", ()), case.get("ack", True))
    second = Server(case.get("serve2", [OK]), case.get("settings", ()), True)
    fe, dead = free_port(), free_port()
    text = case.get("listen", config) + case.get("config", "") + "\n"
    if case.get("h2"):
        text = text.replace("bind 127.0.0.1:{fe}", "bind 127.0.0.1:{fe} proto h2")
    for key, value in (("{fe}", fe), ("{s1}", server.port), ("{s2}", second.port), ("{dead}", dead)):
        text = text.replace(key, str(value))
    scripts = case.get("clients", [[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1)]
                                   if case.get("h2") else [GET]])
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f, tempfile.TemporaryFile() as log:
        f.write(text)
        f.flush()
        proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=log, stderr=log)
        try:
            for _ in range(200):
                try:
                    socket.create_connection(("127.0.0.1", fe), timeout=1).close()
                    break
                except OSError:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.02)
            time.sleep(0.05)
            out = []
            if proc.poll() is None:
                results = [None] * len(scripts)

                def one(k):
                    results[k] = client(fe, scripts[k], k * case.get("gap", 0.15))

                threads = [threading.Thread(target=one, args=(k,)) for k in range(len(scripts))]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                for k, (got, events) in enumerate(results):
                    if case.get("h2"):
                        lines = frames(got)
                    else:
                        lines = re.sub(rb"date: [^\r]*", b"date: D", got).split(b"\n")
                        lines = [repr(x[:200]) + ("" if len(x) <= 200 else " len=%d" % len(x)) for x in lines if x]
                    out += ["%d %s" % (k, x) for x in lines + events]
            else:
                out = ["did not start"]
            time.sleep(case.get("after", 0.2))
            status = proc.poll()
            # Before the proxy is stopped, which ends the connections.
            seen = [list(x) for x in server.seen]
            seen2 = [list(x) for x in second.seen]
        finally:
            proc.terminate()
            proc.wait()
            server.sock.close()
            second.sock.close()
            for c in server.conns + second.conns:
                c.close()
        log.seek(0)
        logged = [re.sub(r"check duration: \d+ms", "check duration: T", normal(x))
                  for x in log.read().decode("latin-1").replace(f.name, "CFG").splitlines()]
    servers = ["server %d %s" % (k, x) for k, c in enumerate(seen) for x in c]
    servers += ["server2 %d %s" % (k, x) for k, c in enumerate(seen2) for x in c]
    if case.get("unordered"):
        out, servers, logged = sorted(out), sorted(servers), sorted(logged)
    if status is not None:
        out.append("exited %d" % status)
    return ["client " + x for x in out] + servers + ["log " + x for x in logged
                                                     if not x.startswith(("[NOTICE]", "[WARNING]  (P) : [/", "Proxy "))]


def main():
    space = {}
    path = sys.argv[1]
    space["__file__"] = os.path.abspath(path)
    exec(compile(open(path).read(), path, "exec"), space)
    cases = [c for c in space["CASES"] if len(sys.argv) < 3 or any(a in c["name"] for a in sys.argv[2:])]
    config = space.get("CONFIG", CONFIG)
    binaries = [REF] if os.environ.get("SHOW") else [REF, OURS]
    if os.environ.get("ONLY"):
        binaries = [os.environ["ONLY"]]
    different = 0
    with ThreadPoolExecutor(2) as pool:
        for case in cases:
            results = list(pool.map(lambda b: run(b, case, config), binaries))
            if len(binaries) == 1:
                print("=== " + case["name"], *results[0], sep="\n")
            elif results[0] != results[1]:
                different += 1
                import difflib
                print("=== " + case["name"])
                print("\n".join(list(difflib.unified_diff(*results, "reference", "ours", lineterm="", n=30))[2:]))
    print("%d cases, %d differ" % (len(cases), different))
    sys.stdout.flush()
    os._exit(1 if different else 0)


if __name__ == "__main__":
    sys.modules.setdefault("h2backend", sys.modules["__main__"])
    main()
