#!/usr/bin/env python3
"""Dumps of threads under load: `dumps_load.py <haproxy> [dumps] [panics] [seed]`.

First `show threads` many times from three connections while eight clients send
requests to four threads which run Lua; then processes which end by `debug dev
panic`, or by the watchdog in `debug dev loop`, at a random moment under load
with `show threads` going on. Every dump must answer for every thread, every
process must end with SIGABRT and a whole report. Works for the reference too
(its trace names differ, so give ROOT=c for it).
"""
import concurrent.futures as cf
import os
import random
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
BINARY = os.path.abspath(sys.argv[1])
DUMPS = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
RUNS = int(sys.argv[3]) if len(sys.argv) > 3 else 40
SEED = int(sys.argv[4]) if len(sys.argv) > 4 else 1
DIR = tempfile.mkdtemp(prefix="dumps-")
STUCK = "cli_parse_loop" if os.environ.get("ROOT") == "c" else "busy_loop"

LUA = """core.register_fetches("work", function(txn) local x = 0 for i = 1, 3000 do x = x + i end return x end)
core.register_task(function() while true do local t = {} for i = 1, 2000 do t[i] = tostring(i) end core.msleep(1) end end)
"""
CONFIG = """global
    nbthread 4
    lua-load-per-thread {dir}/w.lua
    stats socket {d}/s.sock level admin
    stats timeout 30s
defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 1s
frontend f
    bind 127.0.0.1:{port}
    http-request set-header x %[lua.work]
    default_backend b
backend b
    server s 127.0.0.1:{next}
frontend srv
    bind 127.0.0.1:{next}
    http-request return status 200 string hello content-type text/plain
"""


def start(name, port):
    d = f"{DIR}/{name}"
    os.makedirs(d)
    open(f"{d}/c.cfg", "w").write(CONFIG.format(dir=DIR, d=d, port=port, next=port + 1))
    with open(f"{d}/err", "wb") as err:
        process = subprocess.Popen([BINARY, "-db", "-f", f"{d}/c.cfg"], stdout=err, stderr=err)
    time.sleep(0.8)
    return d, process


def load(port, stop, done):
    while not stop.is_set():
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            for _ in range(20):
                c.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
                answer = b""
                while b"hello" not in answer:
                    piece = c.recv(4096)
                    if not piece:
                        raise OSError("eof")
                    answer += piece
                done.append(1)
                if stop.is_set():
                    break
            c.close()
        except OSError:
            time.sleep(0.02)


def command(path, words):
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(20)
    c.connect(path)
    c.sendall(words)
    answer = b""
    while piece := c.recv(65536):
        answer += piece
    c.close()
    return answer


def dumping():
    d, process = start("dumps", 27400)
    stop, done, counts = threading.Event(), [], []
    for _ in range(8):
        threading.Thread(target=load, args=(27400, stop, done), daemon=True).start()

    def ask():
        while len(counts) < DUMPS and process.poll() is None:
            began = time.time()
            text = command(f"{d}/s.sock", b"show threads\n")
            counts.append((text.count(b"Thread "), text.count(b"call trace("), time.time() - began))

    askers = [threading.Thread(target=ask) for _ in range(3)]
    for t in askers:
        t.start()
    for t in askers:
        t.join(600)
    stop.set()
    alive = process.poll() is None
    process.kill()
    process.wait()
    print(f"show threads: {len(counts)}, traces {sum(c[1] for c in counts)}, "
          f"short {sum(c[0] != 4 for c in counts)}, slowest {max(c[2] for c in counts):.3f}s, "
          f"requests {len(done)}, alive {alive}")


def ending(n):
    rnd = random.Random(SEED * 1000 + n)
    port = 27402 + n * 2
    d, process = start(f"p{n}", port)
    stop, done = threading.Event(), []

    def show():
        while not stop.is_set():
            try:
                command(f"{d}/s.sock", b"show threads\n")
            except OSError:
                time.sleep(0.02)

    for _ in range(3):
        threading.Thread(target=load, args=(port, stop, done), daemon=True).start()
    threading.Thread(target=show, daemon=True).start()
    time.sleep(rnd.random() * 0.3)
    kind = rnd.choice(["panic", "loop 20000"])
    c = socket.socket(socket.AF_UNIX)
    try:
        c.connect(f"{d}/s.sock")
        c.sendall(f"expert-mode on; debug dev {kind}\n".encode())
        code = process.wait(90)
    except (OSError, subprocess.TimeoutExpired) as error:
        code = repr(error)
        process.kill()
        process.wait()
    stop.set()
    text = open(f"{d}/err", "rb").read().decode("utf8", "replace")
    report = text[text.find("PANIC!"):]
    ok = (code == -6 and "For more info" in report and report.count("Thread ") >= 5
          and "call trace(" in report and (kind == "panic" or STUCK in report))
    return ok, kind, code, d


open(f"{DIR}/w.lua", "w").write(LUA)
dumping()
with cf.ThreadPoolExecutor(2) as pool:
    results = list(pool.map(ending, range(RUNS)))
bad = [r for r in results if not r[0]]
print(f"ends: {len(results)}, bad {len(bad)} {bad[:5]}")
if not bad:
    shutil.rmtree(DIR)
