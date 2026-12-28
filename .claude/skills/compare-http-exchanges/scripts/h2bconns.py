#!/usr/bin/env python3
"""How many connections a proxy opens to an HTTP/2 server under concurrent streams, and how they are shared.

    python3 -B h2bconns.py HAPROXY [name-part]      ROUNDS=50 CONC=20 THREADS=1 SRV="words of the server line"

The server counts its connections and the streams each had. Each case is one client behaviour (HTTP/2 with CONC streams
on one connection, in batches or refilled one by one; HTTP/1 with CONC connections) and one `http-reuse` mode; the
server answers at once, after a pause, or with a limit of streams. Figures, not a diff: run the reference twice to see
which of them hold still.
"""
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import *  # noqa: E402,F403
from exchange import free_port  # noqa: E402

ROUNDS = int(os.environ.get("ROUNDS", "50"))
CONC = int(os.environ.get("CONC", "20"))
THREADS = os.environ.get("THREADS", "1")


class Origin:
    def __init__(self, delay, limit, close_after=0):
        self.delay, self.limit = delay, limit
        self.conns = []
        self.l = socket.socket()
        self.l.bind(("127.0.0.1", 0))
        self.l.listen(512)
        self.port = self.l.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            s, _ = self.l.accept()
            record = {"streams": 0, "open": 0, "max": 0}
            self.conns.append(record)
            threading.Thread(target=self.serve, args=(s, record), daemon=True).start()

    def serve(self, s, record):
        buf, due = b"", []
        s.sendall(settings((3, self.limit)) if self.limit else settings())
        preface = False
        try:
            while True:
                wait = None if not due else max(0, due[0][0] - time.time())
                if select.select([s], [], [], wait)[0]:
                    part = s.recv(65536)
                    if not part:
                        return
                    buf += part
                if not preface and len(buf) >= len(PREFACE):
                    buf, preface = buf[len(PREFACE):], True
                out = b""
                while preface and len(buf) >= 9:
                    n = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + n:
                        break
                    ft, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
                    payload, buf = buf[9:9 + n], buf[9 + n:]
                    if ft == SETTINGS and not flags & ACK:
                        out += settings(ack=True)
                    elif ft == PING and not flags & ACK:
                        out += ping(payload, ack=True)
                    elif ft == HEADERS and flags & ES:
                        record["streams"] += 1
                        record["open"] += 1
                        record["max"] = max(record["max"], record["open"])
                        due.append((time.time() + self.delay, sid))
                    elif ft == RST:
                        due = [d for d in due if d[1] != sid]
                now = time.time()
                while due and due[0][0] <= now:
                    _, sid = due.pop(0)
                    record["open"] -= 1
                    out += frame(HEADERS, EH, sid, field(":status", "200") + field("content-length", "5")) + data(sid, b"hello", es=True)
                if out:
                    s.sendall(out)
        except OSError:
            pass
        finally:
            s.close()


def h2_client(port, rolling, results):
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(10)
    s.sendall(PREFACE + settings() + wu(0, 1 << 30))
    total, sent, done, sid, buf, ok = ROUNDS * CONC, 0, 0, 1, b"", 0
    while done < total:
        out = b""
        if rolling or sent == done:
            while sent < total and sent - done < CONC:
                out += headers(sid, es=True)
                sid += 2
                sent += 1
        if out:
            s.sendall(out)
        part = s.recv(65536)
        if not part:
            break
        buf += part
        while len(buf) >= 9:
            n = int.from_bytes(buf[:3], "big")
            if len(buf) < 9 + n:
                break
            ft, flags = buf[3], buf[4]
            payload, buf = buf[9:9 + n], buf[9 + n:]
            if ft == SETTINGS and not flags & ACK:
                s.sendall(settings(ack=True))
            elif ft == HEADERS and ":status=200" in decode(payload):
                ok += 1
            if ft == RST or (ft in (HEADERS, DATA) and flags & ES):
                done += 1
    results.append(ok)
    s.close()


def h1_clients(port, rolling, results):
    socks = [socket.create_connection(("127.0.0.1", port)) for _ in range(CONC)]
    ok = 0
    req = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"

    def answer(s):
        got = b""
        while not got.endswith(b"hello"):
            part = s.recv(65536)
            if not part:
                return 0
            got += part
        return got.startswith(b"HTTP/1.1 200")

    for s in socks:
        s.settimeout(10)
    for _ in range(ROUNDS):
        for s in socks:
            s.sendall(req)
        for s in socks:
            ok += answer(s)
    results.append(ok)
    for s in socks:
        s.close()


CASES = []
for client in ("h2-batch", "h2-roll", "h1"):
    for reuse in ("", "http-reuse always", "http-reuse never"):
        for name, delay, limit in (("now", 0, 0), ("20ms", 0.02, 0), ("limit8", 0.005, 8)):
            CASES.append(("%s %s %s" % (client, reuse.split()[-1] if reuse else "safe", name), client, reuse, delay, limit))


def run(binary, case):
    name, client, reuse, delay, limit = case
    origin = Origin(delay, limit)
    fe = free_port()
    d = tempfile.mkdtemp(prefix="h2bconns-")
    cfg = d + "/c.cfg"
    with open(cfg, "w") as f:
        f.write("global\n nbthread %s\n %s\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n"
                " timeout connect 5s\nlisten li\n bind 127.0.0.1:%d %s\n %s\n server s1 127.0.0.1:%d proto h2 %s\n"
                % (THREADS, os.environ.get("G", ""), fe, "" if client == "h1" else "proto h2", reuse, origin.port, os.environ.get("SRV", "")))
    p = subprocess.Popen([binary, "-f", cfg, "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = []
    try:
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", fe), 1).close()
                break
            except OSError:
                time.sleep(0.02)
        if client == "h1":
            h1_clients(fe, False, results)
        else:
            h2_client(fe, client == "h2-roll", results)
    except OSError as e:
        results.append(repr(e))
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait()
        os.unlink(cfg)
        os.rmdir(d)
    streams = sorted((c["streams"] for c in origin.conns if c["streams"]), reverse=True)
    return "%-28s ok=%-6s conns=%-5d streams/conn=%s max-open=%d" % (
        name, results[0] if results else None, len(streams), streams[:6],
        max((c["max"] for c in origin.conns), default=0))


if __name__ == "__main__":
    from concurrent.futures import ThreadPoolExecutor
    chosen = [c for c in CASES if len(sys.argv) < 3 or sys.argv[2] in c[0]]
    with ThreadPoolExecutor(2) as pool:
        for line in pool.map(lambda c: run(sys.argv[1], c), chosen):
            print(line, flush=True)
