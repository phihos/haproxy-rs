#!/usr/bin/env python3
"""Requests a second and latency through four threads, with a new connection
for each request or with kept ones.

    python3 -B spreadload.py BINARY [--clients 1,10,100,1000] [--seconds 3] [--busy] [-g 'global line']

`new` opens, asks, reads and resets; `kept` asks again on the same
connection. The load comes from two processes, which is most of what a shared
machine gives: compare two binaries in turns, more than once, and read the
proxy's CPU time per request beside the rate. With --busy one connection keeps
a thread in a Lua converter meanwhile.
"""
import argparse
import multiprocessing
import os
import resource
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402
from spread import BURN  # noqa: E402

REQUEST = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
RESET = struct.pack("ii", 1, 0)


def client(port, count, new, seconds, out):
    poll = select.epoll()
    state = {}
    times = []
    end = time.monotonic() + seconds
    failed = 0

    def open_one():
        s = socket.socket()
        s.setblocking(False)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
        start = time.monotonic()
        s.connect_ex(("127.0.0.1", port))
        state[s.fileno()] = [s, start, b""]
        poll.register(s.fileno(), select.EPOLLOUT)

    for _ in range(count):
        open_one()
    while state and time.monotonic() < end + 5:
        for fd, event in poll.poll(0.5):
            entry = state[fd]
            s, start, got = entry
            try:
                if event & select.EPOLLOUT:
                    s.send(REQUEST)
                    poll.modify(fd, select.EPOLLIN)
                    continue
                piece = s.recv(4096)
            except OSError:
                piece = b""
            got += piece
            if piece and b"\r\n\r\n" not in got:
                entry[2] = got
                continue
            now = time.monotonic()
            over = now >= end
            if piece:
                times.append(now - start)
            else:
                failed += 1
            if piece and not new and not over:
                entry[1], entry[2] = now, b""
                s.send(REQUEST)
                continue
            poll.unregister(fd)
            del state[fd]
            s.close()
            if not over:
                open_one()
    out.put((times, failed))


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--clients", default="1,10,100,1000")
    p.add_argument("--seconds", type=float, default=3)
    p.add_argument("--busy", action="store_true")
    p.add_argument("-g", action="append", default=[], help="a line of `global`")
    a = p.parse_args()
    resource.setrlimit(resource.RLIMIT_NOFILE, (9000, 9000))
    d = tempfile.mkdtemp(prefix="spreadload-")
    port = free_port()
    with open(f"{d}/burn.lua", "w") as f:
        f.write(BURN)
    lua = f" lua-load-per-thread {d}/burn.lua\n tune.lua.burst-timeout 0\n" if a.busy else ""
    burn = " http-request set-var(req.x) path,lua.burn if { path /busy }\n" if a.busy else ""
    lines = "".join(f" {line}\n" for line in a.g)
    with open(f"{d}/h.cfg", "w") as f:
        f.write(f"global\n nbthread 4\n maxconn 4000\n{lines}{lua}defaults\n mode http\n timeout client 30s\n"
                f"frontend f\n bind 127.0.0.1:{port}\n{burn} http-request return status 200\n")
    proxy = subprocess.Popen([a.binary, "-db", "-f", f"{d}/h.cfg"], stdout=-3, stderr=-3)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port)).close()
            break
        except OSError:
            time.sleep(0.05)
    stop = threading.Event()

    def keep_busy():
        s = socket.create_connection(("127.0.0.1", port))
        while not stop.is_set():
            s.sendall(b"GET /busy HTTP/1.1\r\nHost: a\r\n\r\n")
            s.recv(999)

    if a.busy:
        threading.Thread(target=keep_busy, daemon=True).start()
        time.sleep(1)
    try:
        for new in (True, False):
            for clients in map(int, a.clients.split(",")):
                out = multiprocessing.Queue()
                shares = [clients] if clients == 1 else [clients // 2, clients - clients // 2]
                workers = [multiprocessing.Process(target=client, args=(port, n, new, a.seconds, out))
                           for n in shares]
                before = cpu_seconds(proxy.pid)
                for w in workers:
                    w.start()
                results = [out.get() for _ in workers]
                for w in workers:
                    w.join()
                used = cpu_seconds(proxy.pid) - before
                times = sorted(t for r, _ in results for t in r)
                failed = sum(f for _, f in results)
                n = max(len(times), 1)
                print(f"{'new ' if new else 'kept'} {clients:5} clients: {len(times) / a.seconds:8.0f} req/s"
                      f"  p50 {times[n // 2] * 1000:7.2f}ms  p99 {times[n * 99 // 100] * 1000:7.2f}ms"
                      f"  cpu {used * 1e6 / n:5.1f}us/req  failed {failed}", flush=True)
                time.sleep(0.3)
    finally:
        stop.set()
        proxy.kill()
        proxy.wait()


if __name__ == "__main__":
    main()
