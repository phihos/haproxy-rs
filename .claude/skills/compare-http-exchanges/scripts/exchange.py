#!/usr/bin/env python3
"""Send raw bytes through the reference haproxy and ours and compare what the
client and the server see.

    python3 -B exchange.py CASES.py [name-substring ...]

CASES.py defines CASES (a list of dicts) and may define CONFIG. A case:
  name    shown on a difference
  send    bytes, or a list of bytes, floats (pause in seconds), SHUT and "RESET"
  serve   what the server does on each connection, a list of: REQ (read one
          request), "read" (one recv), bytes (send), float (pause), CLOSE, "RESET";
          default [REQ, OK]. A list of such lists gives each connection its own
  config  lines appended to CONFIG (sections, or rules for the last one)
  wait    seconds of silence after which the client gives up (default 0.5)
CONFIG and a case's config may use {fe} (listen port), {s1} (server port) and {dead}
(closed port).
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REF = os.environ.get("REF", "/home/user/upstream/ref/haproxy")
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
REQ, CLOSE, SHUT = "req", "close", "shut"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

DEFAULT_CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""


_ports, _ports_lock = set(), threading.Lock()


def free_port():
    """A port which no other case of this run has had."""
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with _ports_lock:
            if port not in _ports:
                _ports.add(port)
                return port


def read_request(conn, buf):
    """One request off the server's connection; returns (request, rest)."""
    def more():
        nonlocal buf
        data = conn.recv(65536)
        if not data:
            raise EOFError
        buf += data

    while b"\r\n\r\n" not in buf:
        more()
    end = buf.index(b"\r\n\r\n") + 4
    head = buf[:end].lower()
    if b"transfer-encoding: chunked" in head:
        while b"0\r\n\r\n" not in buf[end - 2:] and not (
                b"\r\n0\r\n" in buf[end - 2:] and buf.endswith(b"\r\n\r\n")):
            more()
        stop = len(buf)
    elif b"content-length:" in head:
        length = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
        while len(buf) < end + length:
            more()
        stop = end + length
    else:
        stop = end
    return buf[:stop], buf[stop:]


class Server:
    def __init__(self, script):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        self.port = self.sock.getsockname()[1]
        self.script = script
        self.seen = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            record = []
            self.seen.append(record)
            threading.Thread(target=self.handle, args=(conn, record), daemon=True).start()

    def handle(self, conn, record):
        buf = b""
        conn.settimeout(3)
        try:
            script = self.script
            if script and isinstance(script[0], list):
                script = script[min(self.seen.index(record), len(script) - 1)]
            for step in script:
                if step == REQ:
                    request, buf = read_request(conn, buf)
                    record.append(request)
                elif step == CLOSE:
                    break
                elif step == "RESET":
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                    break
                elif step == "read":
                    # What has arrived, whole request or not.
                    record.append(b"read:" + conn.recv(65536))
                elif isinstance(step, float):
                    time.sleep(step)
                else:
                    conn.sendall(step)
            else:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    record.append(b"extra:" + data)
        except (EOFError, OSError):
            if buf:
                record.append(b"partial:" + buf)
        conn.close()


def run(binary, case, base):
    server = Server(case.get("serve", [REQ, OK]))
    fe, dead = free_port(), free_port()
    text = base.replace("{fe}", str(fe)).replace("{s1}", str(server.port)).replace("{dead}", str(dead))
    text += (case.get("config", "").replace("{fe}", str(fe)).replace("{s1}", str(server.port))
             .replace("{dead}", str(dead)))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(text + "\n")
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    got, closed = b"", False
    try:
        for _ in range(200):
            try:
                client = socket.create_connection(("127.0.0.1", fe), timeout=1)
                break
            except OSError:
                if proc.poll() is not None:
                    return {"startup": proc.stdout.read().decode(errors="replace")}
                time.sleep(0.02)
        else:
            return {"startup": "no listener"}
        send = case["send"]
        for step in send if isinstance(send, list) else [send]:
            if step == SHUT:
                client.shutdown(socket.SHUT_WR)
            elif step == "RESET":
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                client.close()
                break
            elif isinstance(step, float):
                time.sleep(step)
            else:
                try:
                    client.sendall(step)
                except OSError:
                    break
        if client.fileno() >= 0:
            client.settimeout(case.get("wait", 0.5))
        try:
            while client.fileno() >= 0:
                data = client.recv(65536)
                if not data:
                    closed = True
                    break
                got += data
        except socket.timeout:
            pass
        except OSError as e:
            got += b" reset"
        client.close()
        time.sleep(0.05)
    finally:
        proc.kill()
        out = proc.communicate()[0]
        server.sock.close()
        os.unlink(f.name)
    seen = [b"".join(r) for r in server.seen]
    result = {"client": got, "closed": closed, "server": seen}
    if os.environ.get("LOG"):
        # What `log stdout` of the configuration has written; alerts aside.
        result["log"] = [x for x in out.decode(errors="replace").splitlines() if not x.startswith("[")]
    return result


def main():
    scope = {"REQ": REQ, "CLOSE": CLOSE, "SHUT": SHUT, "OK": OK}
    with open(sys.argv[1]) as f:
        exec(compile(f.read(), sys.argv[1], "exec"), scope)
    cases = [c for c in scope["CASES"]
             if len(sys.argv) < 3 or any(w in c["name"] for w in sys.argv[2:])]
    base = scope.get("CONFIG", DEFAULT_CONFIG)

    def compare(case):
        return case, run(REF, case, base), run(OURS, case, base)

    differences = 0
    with ThreadPoolExecutor(2) as pool:
        for case, ref, ours in pool.map(compare, cases):
            if ref != ours:
                differences += 1
                print("=== " + case["name"])
                for key in sorted(set(ref) | set(ours)):
                    if ref.get(key) != ours.get(key):
                        print(f"  {key}\n    ref : {ref.get(key)!r}\n    ours: {ours.get(key)!r}")
    print(f"{len(cases)} cases, {differences} differ")


if __name__ == "__main__":
    main()
