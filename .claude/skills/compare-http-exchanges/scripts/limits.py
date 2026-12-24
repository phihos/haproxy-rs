#!/usr/bin/env python3
"""Connection limits through the reference and through ours: who is answered,
whether the process idles at a limit, and what is served afterwards.

    python3 -B limits.py
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath("target/debug/haproxy")


def serve():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(200)

    def one(conn):
        try:
            conn.recv(9999)
            time.sleep(0.02)
            conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            conn.close()
        except OSError:
            pass

    def loop():
        while True:
            conn, _ = s.accept()
            threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


SERVER = serve()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().split(")")[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def get(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 3) as conn:
            conn.settimeout(3)
            conn.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
            got = b""
            while data := conn.recv(999):
                got += data
        return got[9:12].decode()
    except OSError as error:
        return type(error).__name__


def binds(extra, count=2, suffix=""):
    def front(ports):
        lines = "".join(f"    bind 127.0.0.1:{p}{suffix}\n" for p in ports[:count])
        return f"frontend f\n{extra}{lines}    default_backend b\n"
    return front


# name, global lines, frontend, binds used, requests per bind
CASES = [
    ("frontend maxconn 1, two binds", "", binds("    maxconn 1\n"), 2, 8),
    ("frontend maxconn 3", "", binds("    maxconn 3\n", 1), 1, 20),
    ("global maxconn 2, two binds", "    maxconn 2\n", binds(""), 2, 8),
    ("bind maxconn 1", "", binds("", 1, " maxconn 1"), 1, 10),
    ("one idle bind of five, maxconn 1", "    maxconn 1\n", binds("", 5), 1, 4),
]


def run(binary, case):
    _, global_lines, front, used, count = case
    ports = [free_port() for _ in range(5)]
    config = (f"global\n    nbthread 2\n{global_lines}defaults\n    mode http\n    timeout client 2s\n"
              f"    timeout server 2s\n    timeout connect 2s\n{front(ports)}"
              f"backend b\n    server s 127.0.0.1:{SERVER}\n")
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(config)
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        targets = ports[:used] * count
        with ThreadPoolExecutor(len(targets)) as pool:
            answers = Counter(pool.map(get, targets))
        # idle connections hold the limit, and one more waits for it
        held = [socket.create_connection(("127.0.0.1", ports[0])) for _ in range(4)]
        time.sleep(0.2)
        before = cpu_seconds(proc.pid)
        time.sleep(1)
        busy = cpu_seconds(proc.pid) - before > 0.3
        for conn in held:
            conn.close()
        time.sleep(0.3)
        after = [get(p) for p in ports[:used]]
    finally:
        proc.kill()
        proc.wait()
        os.unlink(f.name)
    return dict(answers), "busy" if busy else "idle", after


def main():
    different = 0
    for case in CASES:
        ref, ours = run(REF, case), run(OURS, case)
        different += ref != ours
        print(f"{'  ' if ref == ours else '!!'} {case[0]}\n     ref  {ref}\n     ours {ours}", flush=True)
    print(f"{len(CASES)} cases, {different} differ")
    return different


if __name__ == "__main__":
    sys.exit(bool(main()))
