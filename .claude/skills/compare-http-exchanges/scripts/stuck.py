#!/usr/bin/env python3
"""Peers that are slow, stuck or silent, through the reference and through ours:
what the client gets, whether it is closed, and after how many seconds the
first and the last of it came.

    python3 -B stuck.py [name-substring ...]

Times within 0.6 s of each other count as the same.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath("target/debug/haproxy")
EARLY = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc"


def serve(behaviour):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)

    def loop():
        while True:
            conn, _ = s.accept()
            threading.Thread(target=quietly, args=(behaviour, conn), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def quietly(behaviour, conn):
    try:
        behaviour(conn)
    except OSError:
        pass


def slow(conn):
    conn.recv(9999)
    time.sleep(0.6)
    conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
    time.sleep(1)


def deaf(conn):
    time.sleep(30)


def answers_then_deaf(conn):
    conn.recv(100)
    conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
    time.sleep(30)


def starts_then_deaf(conn):
    conn.recv(100)
    conn.sendall(EARLY)
    time.sleep(30)


def trickles(conn):
    conn.recv(100)
    conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n")
    for _ in range(8):
        time.sleep(0.5)
        conn.sendall(b"x")
    time.sleep(2)


def slow_reader(conn):
    for _ in range(12):
        time.sleep(0.25)
        conn.recv(65536)
    while conn.recv(65536):
        pass


def big(conn):
    conn.recv(9999)
    conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 50000000\r\n\r\n" + b"x" * 50000000)


SERVERS = {f.__name__: serve(f) for f in
           (slow, deaf, answers_then_deaf, starts_then_deaf, trickles, slow_reader, big)}


def request(path, method="GET", extra=""):
    return f"{method} /{path} HTTP/1.1\r\nhost: a\r\n{extra}\r\n".encode()


def upload(path, length=30000000):
    return request(path, "POST", f"content-length: {length}\r\n") + b"y" * length


def push(conn, data):
    try:
        conn.sendall(data)
    except OSError:
        pass


def background(conn, data):
    threading.Thread(target=push, args=(conn, data), daemon=True).start()


def rest(conn):
    got, first = b"", None
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                return got, "eof", first
            first = first or time.time()
            got += data
    except OSError as error:
        return got, type(error).__name__, first


def half_close(conn):
    conn.sendall(request("slow"))
    conn.shutdown(socket.SHUT_WR)


def endless_upload(conn):
    conn.sendall(request("deny", "POST", "transfer-encoding: chunked\r\n"))

    def chunks():
        for _ in range(70):
            push(conn, b"1\r\nx\r\n")
            time.sleep(0.1)

    threading.Thread(target=chunks, daemon=True).start()


def late_reader(conn):
    conn.sendall(request("big"))
    time.sleep(4)


def trickled_request(conn):
    for byte in request("ret", extra="connection: close\r\n"):
        conn.sendall(bytes([byte]))
        time.sleep(0.01)


def pipelined(conn):
    background(conn, request("ret") * 2000 + request("ret", extra="connection: close\r\n"))


def stalls(conn):
    conn.sendall(request("trickles", "POST", "content-length: 10\r\n") + b"ab")


CASES = {
    "half-close": half_close,
    "no answer": lambda c: c.sendall(request("deaf")),
    "upload, deaf server": lambda c: background(c, upload("deaf")),
    "upload, server answers then deaf": lambda c: background(c, upload("answers_then_deaf")),
    "upload, server starts to answer then deaf": lambda c: background(c, upload("starts_then_deaf")),
    "upload, slow server": lambda c: background(c, upload("slow_reader")),
    "upload stalls under a trickled response": stalls,
    "response trickles": lambda c: c.sendall(request("trickles")),
    "denied endless upload": endless_upload,
    "client reads late": late_reader,
    "byte by byte": trickled_request,
    "pipelined": pipelined,
}


def run(binary, case):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    config = f"""global
    nbthread 2
defaults
    mode http
    timeout client 3s
    timeout server 1500ms
    timeout connect 1s
frontend f
    bind 127.0.0.1:{port}
    http-request deny if {{ path /deny }}
    http-request return status 200 if {{ path /ret }}
"""
    for name in SERVERS:
        config += f"    use_backend {name} if {{ path /{name} }}\n"
    for name, server_port in SERVERS.items():
        config += f"backend {name}\n    server s 127.0.0.1:{server_port}\n"
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(config)
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4)
        conn = socket.create_connection(("127.0.0.1", port), timeout=1)
        conn.settimeout(12)
        start = time.time()
        CASES[case](conn)
        got, end, first = rest(conn)
        began = round(first - start, 1) if first else None
        took = time.time() - start
    finally:
        proc.kill()
        proc.wait()
        os.unlink(f.name)
    if len(got) > 1000:
        shown = f"{got.count(b'HTTP/1.1 200')} response(s), " + ("all" if len(got) > 50000000 or len(got) < 1000000 else "cut")
    else:
        head, _, body = got.partition(b"\r\n\r\n")
        status = head.split(b"\r\n")[0].decode("latin1")
        shown = f"{status!r}, {len(body)} body bytes"
    return shown, end, began, round(took, 1)


def main():
    names = [n for n in CASES if len(sys.argv) < 2 or any(w in n for w in sys.argv[1:])]
    different = 0
    with ThreadPoolExecutor(2) as pool:
        results = pool.map(lambda n: (n, run(REF, n), run(OURS, n)), names)
        for name, ref, ours in results:
            near = all(a is None and b is None or a is not None and b is not None and abs(a - b) <= 0.6
                       for a, b in zip(ref[2:], ours[2:]))
            same = ref[:2] == ours[:2] and near
            different += not same
            print(f"{'  ' if same else '!!'} {name}\n     ref  {ref}\n     ours {ours}", flush=True)
    print(f"{len(names)} cases, {different} differ")


if __name__ == "__main__":
    main()
