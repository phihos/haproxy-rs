#!/usr/bin/env python3
"""Connections which are on their way to a busy thread when the listener
closes or the process stops, and what is counted of them.

    python3 -B spread_stop.py BINARY [connections] [actions...]

One of four threads is busy in a Lua converter. The connections send their
request, and at once the frontend is shut down, disabled, or the process gets
SIGUSR1 or SIGTTOU. Each line says how many got an answer, how many were
closed or left, what `show info` and `show stat` count, and the exit code.
Every connection the proxy accepted must be answered, and `CurrConns` must
come back to 0. Run it for each proxy in turn.
"""
import collections
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402
from spread import BURN  # noqa: E402

binary = sys.argv[1]
count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
d = tempfile.mkdtemp(prefix="spread-stop-")
with open(f"{d}/burn.lua", "w") as f:
    f.write(BURN)


def cli(command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(f"{d}/cli.sock")
    s.sendall(command.encode() + b"\n")
    got = b""
    while piece := s.recv(65536):
        got += piece
    s.close()
    return got.decode()


def one(action):
    port = free_port()
    with open(f"{d}/h.cfg", "w") as f:
        f.write(f"global\n nbthread 4\n maxconn 2000\n lua-load-per-thread {d}/burn.lua\n"
                f" tune.lua.burst-timeout 0\n stats socket {d}/cli.sock level admin\n"
                "defaults\n mode http\n timeout client 4s\n"
                f"frontend f\n bind 127.0.0.1:{port}\n"
                " http-request set-var(req.x) path,lua.burn if { path /busy }\n"
                " http-request return status 200 hdr t %[thread]\n")
    log = open(f"{d}/log", "w")
    proxy = subprocess.Popen([binary, "-db", "-f", f"{d}/h.cfg"], stdout=log, stderr=log)
    for _ in range(100):
        if os.path.exists(f"{d}/cli.sock"):
            break
        time.sleep(0.05)
    time.sleep(0.2)
    stop = threading.Event()

    def busy():
        try:
            s = socket.create_connection(("127.0.0.1", port))
            while not stop.is_set():
                s.sendall(b"GET /busy HTTP/1.1\r\nHost: a\r\n\r\n")
                if not s.recv(999):
                    return
        except OSError:
            pass

    worker = threading.Thread(target=busy, daemon=True)
    worker.start()
    time.sleep(0.5)
    conns = []
    got = collections.Counter()
    for _ in range(count):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            conns.append(s)
        except OSError:
            got["refused"] += 1
    if action.startswith("SIG"):
        proxy.send_signal(getattr(signal, action))
    else:
        cli(action)
    if action == "SIGTTOU":
        time.sleep(1)
        proxy.send_signal(signal.SIGTTIN)
    for s in conns:
        s.settimeout(8)
        try:
            data = b""
            while b"\r\n\r\n" not in data and (piece := s.recv(999)):
                data += piece
            got["answered" if data.startswith(b"HTTP/1.1 200") else "closed" if not data else data[9:12]] += 1
        except ConnectionResetError:
            got["reset"] += 1
        except TimeoutError:
            got["no answer"] += 1
        s.close()
    stop.set()
    worker.join(10)
    line = f"{action:20} {dict(got)}"
    if action != "SIGUSR1":
        time.sleep(1)
        info = dict(x.split(": ", 1) for x in cli("show info").splitlines() if ": " in x)
        line += " " + " ".join(f"{k}={info.get(k)}" for k in ("CurrConns", "CumConns", "MaxconnReached"))
        stat = cli("show stat").splitlines()
        names = stat[0].lstrip("# ").split(",")
        for row in stat[1:]:
            row = dict(zip(names, row.split(",")))
            if row.get("pxname") == "f" and row.get("svname") == "FRONTEND":
                line += " " + " ".join(f"{k}={row[k]}" for k in ("scur", "stot", "conn_tot", "req_tot"))
        proxy.send_signal(signal.SIGUSR1)
    try:
        code = proxy.wait(20)
    except subprocess.TimeoutExpired:
        proxy.kill()
        code = "did not stop"
    log.close()
    said = [x.split(" : ")[-1].strip() for x in open(f"{d}/log") if "cumulated" in x]
    print(line, f"exit={code}", said, flush=True)


for action in sys.argv[3:] or ("shutdown frontend f", "disable frontend f", "SIGUSR1", "SIGTTOU"):
    one(action)
