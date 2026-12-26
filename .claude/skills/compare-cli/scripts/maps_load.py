#!/usr/bin/env python3
"""Lookups under load while a map of 100000 lines is replaced by prepare, add
and commit, while rules change it, and while `show map` is read slowly.

    python3 -B maps_load.py <haproxy> [threads] [method]

With a method other than str, such as sub or end, whose answers are cached,
the map has 2000 lines and each is asked again and again.

Every request must find the old or the new value, never none, and the new one
once the commit has been answered. Prints the
latency of requests in each phase, and how long the phases took."""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

LINES = 100_000


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    binary = os.path.abspath(sys.argv[1])
    threads = sys.argv[2] if len(sys.argv) > 2 else "4"
    method = sys.argv[3] if len(sys.argv) > 3 else "str"
    global LINES
    if method != "str":
        LINES = 2000
    d = tempfile.mkdtemp(prefix="mapl")
    with open(d + "/m.map", "w") as f:
        f.write("".join(f"k{i} old\n" for i in range(LINES)))
    front = port()
    with open(d + "/a.cfg", "w") as f:
        f.write(f"""
global
    stats socket {d}/s.sock level admin
    stats timeout 1m
    nbthread {threads}
defaults
    mode http
    timeout client 30s
    timeout server 30s
    timeout connect 1s
frontend fe
    bind 127.0.0.1:{front}
    http-request set-map({d}/m.map) rule-%[url_param(r)] set if {{ url_param(r) -m found }}
    http-request del-map({d}/m.map) rule-%[url_param(u)] if {{ url_param(u) -m found }}
    http-request return status 200 hdr x-v "%[url_param(k),map_{method}({d}/m.map,none)]"
""")
    server = subprocess.Popen([binary, "-db", "-f", d + "/a.cfg"], stderr=subprocess.DEVNULL)
    for _ in range(500):
        if os.path.exists(d + "/s.sock"):
            break
        time.sleep(0.02)

    def cli(text, wait=60):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(wait)
        s.connect(d + "/s.sock")
        s.sendall(text)
        s.shutdown(socket.SHUT_WR)
        out = bytearray()
        while more := s.recv(1 << 16):
            out += more
        return bytes(out)

    phase = ["quiet"]
    stop = threading.Event()
    seen = {}
    wrong = []
    committed = [float("inf")]

    def client(n):
        s = socket.create_connection(("127.0.0.1", front), 10)
        i = n * 7919
        buffered = b""
        while not stop.is_set():
            i += 97
            # Some change the map themselves, at its end.
            extra = f"&r={n}" if i % 13 == 0 else f"&u={n}" if i % 13 == 1 else ""
            name = phase[0]
            start = time.perf_counter()
            s.sendall(f"GET /?k=k{i % LINES}{extra} HTTP/1.1\r\nhost: a\r\n\r\n".encode())
            while b"\r\n\r\n" not in buffered:
                more = s.recv(4096)
                if not more:
                    wrong.append("closed")
                    return
                buffered += more
            head, buffered = buffered.split(b"\r\n\r\n", 1)
            seen.setdefault(name, []).append(time.perf_counter() - start)
            value = head.split(b"x-v: ")[1].split(b"\r\n")[0]
            allowed = (b"new",) if start > committed[0] else (b"old", b"new")
            if value not in allowed:
                wrong.append((i % LINES, value))

    clients = [threading.Thread(target=client, args=(n,)) for n in range(8)]
    for t in clients:
        t.start()
    took = {}

    def during(name, run):
        phase[0] = name
        start = time.perf_counter()
        run()
        took[name] = time.perf_counter() - start
        phase[0] = "between"

    def fill():
        version = cli(f"prepare map {d}/m.map\n".encode()).split()[-1].decode()
        batch = []
        size = 0
        for i in range(LINES):
            batch.append(f"k{i} new\n")
            size += len(batch[-1])
            if size > 100_000 or i == LINES - 1:
                out = cli(f"add map @{version} {d}/m.map <<\n{''.join(batch)}\n".encode())
                assert out == b"\n", out
                batch, size = [], 0
        fill.version = version

    def commit():
        out = cli(f"commit map @{fill.version} {d}/m.map\n".encode())
        assert out == b"\n", out
        committed[0] = time.perf_counter()

    def slow_show():
        s = socket.socket(socket.AF_UNIX)
        s.connect(d + "/s.sock")
        s.sendall(f"show map {d}/m.map\n".encode())
        s.shutdown(socket.SHUT_WR)
        total, lines = 0, 0
        end = time.time() + 3
        while time.time() < end:
            data = s.recv(512)
            total += len(data)
            lines += data.count(b"\n")
            time.sleep(0.01)
        during.read = total
        while more := s.recv(1 << 16):
            lines += more.count(b"\n")
        assert LINES <= lines <= LINES + 20, lines

    def rss():
        for line in open(f"/proc/{server.pid}/status"):
            if line.startswith("VmRSS"):
                return line.split()[1] + " kB"

    memory = [("start", rss())]
    try:
        time.sleep(1.5)
        phase[0] = "between"
        during("prepare and add", fill)
        during("commit", commit)
        time.sleep(0.5)
        memory.append(("after commit", rss()))
        during("slow show map", slow_show)
        wrong_before_clear = list(wrong)
        during("clear", lambda: cli(f"clear map {d}/m.map\n".encode()))
        time.sleep(0.2)
        stop.set()
        for t in clients:
            t.join()
        # After a clear nothing is found.
        wrong[:] = [w for w in wrong_before_clear]
        info = cli(f"show map\n".encode())
    finally:
        stop.set()
        server.terminate()
        server.wait()
    for name, times in seen.items():
        times.sort()
        at = lambda q: times[min(len(times) - 1, int(q * len(times)))] * 1000
        print(f"{name:16} {len(times):7} requests, ms: median {at(0.5):.2f} p99 {at(0.99):.2f} "
              f"p99.9 {at(0.999):.2f} max {times[-1] * 1000:.1f}")
    print({k: f"{v:.2f}s" for k, v in took.items()}, "slow reader took", during.read, "bytes in 3 s")
    print(memory)
    print(info.decode().strip())
    print(f"{len(wrong)} requests found neither value", wrong[:5])
    return 1 if wrong else 0


sys.exit(main())
