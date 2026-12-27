#!/usr/bin/env python3
"""Commands which end or block the process, each in a process of its own on
both: exit status or signal, the answer, which requests on the other
connections were served at once, late or not at all, and what standard error
says.

    python3 -B debug_deaths.py <reference haproxy> <ours> [command...]

A command is what follows `debug dev `, `config line|command` adds a line to
`global`. `serve` counts and watchdog warnings move with the load of the
machine: run a case that differs again by itself."""

import concurrent.futures
import os
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

CONFIG = """global
    stats socket {d}/s.sock level admin
    nbthread 2
    {extra}
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend f
    bind unix@{d}/h.sock
    http-request return status 200
"""

CASES = [
    "abort", "bug", "warn", "check", "panic", "exit", "exit 3", "exit 300", "exit -1", "tkill",
    "tkill 1 15", "tkill 2 9", "tkill 3", "delay 1500", "loop 150", "loop 600", "loop 3000",
    "loop 500 isolated", "loop 2500 warn", "loop 2000 isolated",
    "warn-blocked-traffic-after 1000ms|loop 4000", "deadlock 1", "deadlock 2", "deadlock 3",
    "sched task count=4", "sched task count=2 print=1 inter=200", "sched tasklet count=2",
    "close 0 hard", "close 999 hard",
] + [f"tkill 0 {n}" for n in [*range(33), 33, 34, 64, 65]]


def send(path, text, shut=True):
    """What comes back and after how long, or None."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(12)
    start = time.time()
    try:
        s.connect(path)
        s.sendall(text)
        if shut:
            s.shutdown(socket.SHUT_WR)
        out = b""
        while more := s.recv(65536):
            out += more
        return out, time.time() - start
    except OSError:
        return None, time.time() - start


def run(binary, case):
    extra, _, command = case.rpartition("|")
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/c.cfg", "w") as f:
            f.write(CONFIG.format(d=d, extra=extra))
        with open(d + "/err", "wb+") as err:
            p = subprocess.Popen(
                [binary, "-db", "-f", d + "/c.cfg"], stderr=err, stdout=err, cwd=d,
                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)),
            )
            try:
                for _ in range(300):
                    if os.path.exists(d + "/s.sock"):
                        break
                    time.sleep(0.02)
                time.sleep(0.2)
                start = err.seek(0, 2)
                answer = {}
                text = f"expert-mode on;debug dev {command}\n".encode()
                first = threading.Thread(target=lambda: answer.update(a=send(d + "/s.sock", text)))
                first.start()
                time.sleep(0.15)
                asked = [b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"] * 8
                with concurrent.futures.ThreadPoolExecutor(8) as pool:
                    served = list(pool.map(lambda r: send(d + "/h.sock", r, False), asked))
                first.join()
                try:
                    status = p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    status = "alive"
            finally:
                p.kill()
                p.wait()
            err.seek(start)
            said = err.read().decode("latin1")
    at_once = sum(1 for out, took in served if out and took < 0.3)
    late = sum(1 for out, took in served if out and took >= 0.3)
    lines = [re.sub(r"pid \d+", "pid", line) for line in said.split("\n")
             if re.match(r"ABORT|FATAL|WARNING: |This was|PANIC", line)]
    return status, answer["a"][0], lines, said.count("WARNING! thread"), at_once, late


def main():
    binaries = [os.path.abspath(p) for p in sys.argv[1:3]]
    cases = sys.argv[3:] or CASES

    def both(case):
        return case, [run(binary, case) for binary in binaries]

    differ = 0
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for case, (a, b) in pool.map(both, cases):
            # A process which dies may or may not have sent what it had.
            answer = a[0] == "alive" and a[1] != b[1]
            if a[0] != b[0] or a[2:4] != b[2:4] or answer or abs(a[4] - b[4]) + abs(a[5] - b[5]) > 2:
                differ += 1
                print(f"{case}\n  reference {a}\n  ours      {b}")
    print(f"{differ} of {len(cases)} cases differ")


if __name__ == "__main__":
    main()
