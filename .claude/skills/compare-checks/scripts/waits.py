#!/usr/bin/env python3
"""Returns of epoll_wait by what they did: events, a sleep which ran out with work after it (checks started), or with none.
    python3 -B waits.py SERVER BINARY SERVERS SECS SETTLE"""
import os, re, signal, socket, subprocess, sys, tempfile, time
server, b = sys.argv[1:3]; servers = int(sys.argv[3]); secs = float(sys.argv[4]); settle = float(sys.argv[5])
def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
with tempfile.TemporaryDirectory() as w:
    port = free()
    open(w+"/s.cfg", "w").write(f"global\n  maxconn 20000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port} backlog 4096\n  http-request return status 200\n")
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    a = subprocess.Popen(["taskset", "-c", "3", server, "-db", "-f", w+"/s.cfg"], **q); time.sleep(0.3)
    lines = "".join(f"  server s{i} 127.0.0.1:{port} check inter 100ms\n" for i in range(servers))
    open(w+"/c.cfg", "w").write(f"global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{free()}\nbackend b\n{lines}")
    p = subprocess.Popen(["taskset", "-c", "0", b, "-db", "-f", w+"/c.cfg"], **q); time.sleep(settle)
    t = subprocess.Popen(["strace", "-f", "-ttt", "-e", "trace=epoll_wait,connect", "-p", str(p.pid), "-o", w+"/tr"], stderr=subprocess.DEVNULL)
    time.sleep(secs); t.send_signal(signal.SIGINT); t.wait(); p.kill(); a.kill(); p.wait(); a.wait()
    kinds = {"events": 0, "timeout, then checks": 0, "timeout, then nothing": 0, "no wait": 0}
    last = None; connects = 0; timeouts = []
    for line in open(w+"/tr"):
        m = re.search(r"epoll_wait\(.*, (\d+)\)\s+= (\d+)|<\.\.\. epoll_wait resumed>.*, (\d+)\)\s+= (\d+)", line)
        if "connect(" in line: connects += 1
        if not m: continue
        timeout, n = int(m[1] or m[3]), int(m[2] or m[4])
        if last == "timeout":
            kinds["timeout, then checks" if connects else "timeout, then nothing"] += 1
        last = None
        if n: kinds["events"] += 1
        elif timeout == 0: kinds["no wait"] += 1
        else: last = "timeout"
        connects = 0
    print({k: round(v/secs, 1) for k, v in kinds.items()}, "a second")
