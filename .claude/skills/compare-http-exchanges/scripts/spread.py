#!/usr/bin/env python3
"""Which of four threads serves each new connection.

    python3 -B spread.py BINARY [-g 'global line']... [--busy] [--counts 80,1000]

Connections kept open, then short ones, with pauses of 0, 2 and 20 ms between
them (`--pauses`). With --busy one thread spends its time in a Lua converter,
which does not yield, so that the others must take what comes. Prints the
connections per thread; run it for each proxy in turn. `--bind` adds words to
the bind line (`--bind 'thread 2-4'`), `--unix` uses a UNIX socket.
"""
import argparse
import collections
import os
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402

BURN = """core.register_converters("burn", function(value)
    local x = 0
    for i = 1, 3000000 do x = x + i end
    return value
end)
"""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("-g", action="append", default=[], help="a line of `global`")
    p.add_argument("--busy", action="store_true")
    p.add_argument("--counts", default="80,1000")
    p.add_argument("--pauses", default="0,2,20")
    p.add_argument("--bind", default="")
    p.add_argument("--unix", action="store_true")
    a = p.parse_args()
    resource.setrlimit(resource.RLIMIT_NOFILE, (9000, 9000))
    d = tempfile.mkdtemp(prefix="spread-")
    address = f"{d}/fe.sock" if a.unix else ("127.0.0.1", free_port())
    bind = address if a.unix else "%s:%d" % address
    with open(f"{d}/burn.lua", "w") as f:
        f.write(BURN)
    lines = a.g + ([f"lua-load-per-thread {d}/burn.lua", "tune.lua.burst-timeout 0"] if a.busy else [])
    burn = "http-request set-var(req.x) path,lua.burn if { path /busy }\n " if a.busy else ""
    with open(f"{d}/h.cfg", "w") as f:
        f.write("global\n nbthread 4\n maxconn 4000\n " + "\n ".join(lines) + "\ndefaults\n mode http\n"
                " timeout client 90s\n timeout server 90s\n timeout connect 9s\n"
                f"frontend f\n bind {bind} {a.bind}\n {burn}"
                "http-request return status 200 hdr t %[thread]\n")
    proxy = subprocess.Popen([a.binary, "-db", "-f", f"{d}/h.cfg"], stdout=-3)

    def connect():
        s = socket.socket(socket.AF_UNIX if a.unix else socket.AF_INET)
        s.settimeout(30)
        for _ in range(100):
            try:
                s.connect(address)
                return s
            except OSError:
                time.sleep(0.05)
        sys.exit("the proxy does not listen")

    def ask(s, path=b"/"):
        s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: a\r\n\r\n")

    def thread(s):
        got = b""
        while b"\r\n\r\n" not in got:
            piece = s.recv(999)
            if not piece:
                return "closed"
            got += piece
        return got.split(b"\r\nt: ")[1].split(b"\r\n")[0].decode()

    connect().close()
    stop = threading.Event()
    busy = []

    def keep_busy():
        s = connect()
        while not stop.is_set():
            ask(s, b"/busy")
            busy.append(thread(s))

    if a.busy:
        worker = threading.Thread(target=keep_busy)
        worker.start()
        time.sleep(1)
        print(f"busy thread: {busy[-1]}")
    try:
        for kept in (True, False):
            for count in map(int, a.counts.split(",")):
                for pause in map(int, a.pauses.split(",")):
                    got = collections.Counter()
                    open_ = []
                    start = time.time()
                    for _ in range(count):
                        s = connect()
                        ask(s)
                        if kept:
                            open_.append(s)
                        else:
                            got[thread(s)] += 1
                            s.close()
                        time.sleep(pause / 1000)
                    for s in open_:
                        got[thread(s)] += 1
                        s.close()
                    took = time.time() - start
                    print(f"{'kept' if kept else 'short'} {count:5} pause {pause:2}ms",
                          " ".join(f"{t}:{n}" for t, n in sorted(got.items())), f"({took:.1f}s)", flush=True)
                    time.sleep(0.3)
    finally:
        stop.set()
        if a.busy:
            worker.join()
        proxy.kill()
        proxy.wait()


if __name__ == "__main__":
    main()
