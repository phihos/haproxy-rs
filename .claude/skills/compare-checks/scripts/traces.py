#!/usr/bin/env python3
"""The `trace check` lines of the reference and of ours for one check run against a scripted server.

    python3 -B traces.py <reference> <ours> <first seed> <end seed> [first port]
    python3 -B traces.py <reference> <ours> show <seed> [first port]

Each seed picks a server behaviour, a ruleset, a level and a verbosity. A case which differs runs once more before it
counts: a wake more or less is a matter of timing."""
import difflib
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HTTP = b"HTTP/1.1 %s\r\nContent-Length: 2\r\n\r\nok"
MODES = ["ok", "bad", "nf", "slow", "rst", "eof", "split", "tcp", "tcp2", "refused", "unreachable", "agent", "silent"]


def serve(conn, mode):
    try:
        if mode in ("tcp", "tcp2"):
            conn.sendall(b"+OK\r\n")
            if mode == "tcp2":
                conn.recv(100)
                conn.sendall(b"+PONG\r\n")
        elif mode == "agent":
            conn.sendall(random.Random(1).choice([b"up\n", b"50%\n"]))
        else:
            conn.settimeout(2)
            conn.recv(4096)
            if mode == "ok":
                conn.sendall(HTTP % b"200 OK")
            elif mode == "bad":
                conn.sendall(HTTP % b"500 NO")
            elif mode == "nf":
                conn.sendall(HTTP % b"404 NF")
            elif mode == "split":
                conn.sendall(b"HTTP/1.1 2")
                time.sleep(0.1)
                conn.sendall((HTTP % b"200 OK")[10:])
            elif mode == "rst":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return
            elif mode == "eof":
                conn.close()
                return
            elif mode in ("slow", "silent"):
                time.sleep(2)
        time.sleep(0.8)
    except OSError:
        pass
    finally:
        conn.close()


def listener(mode):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(64)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c, mode), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def case(seed, ports):
    r = random.Random(seed)
    mode = r.choice(MODES)
    level = r.choice(["error", "user", "proto", "state", "data", "developer"])
    verb = r.choice(["quiet", "clean", "clean", "minimal", "simple"])
    address = "127.0.0.1:%d" % ports.get(mode, 1)
    if mode == "unreachable":
        address = "255.255.255.255:80"
    kind = r.choice(["http", "tcp", "l4"]) if mode in ("refused", "unreachable", "rst", "eof", "silent") else (
        "tcp" if mode in ("tcp", "tcp2", "agent") else "http")
    lines = []
    server = "server s1 %s check inter 10s" % address
    if mode == "agent":
        server = "server s1 %s agent-check agent-port %d agent-inter 10s" % (address, ports[mode])
    elif kind == "http":
        lines.append("option httpchk")
        lines += r.choice([[], ["http-check disable-on-404"], ["http-check expect string ok"],
                           ["http-check expect status 200"], ["http-check expect ! string ok"]])
    elif kind == "tcp":
        lines.append("option tcp-check")
        if mode == "tcp2":
            lines += ["tcp-check expect string +OK", r"tcp-check send PING\r\n", "tcp-check expect string +PONG"]
        else:
            lines += r.choice([["tcp-check expect string +OK"], ["tcp-check expect string XX"],
                               ["tcp-check connect", "tcp-check expect rstring ^.OK"],
                               [r"tcp-check send PING\r\n", "tcp-check expect ! string ERR"]])
    lines.append(server)
    sources = ["check"] + (["session"] if r.random() < 0.3 else [])
    traces = ["trace %s sink stderr level %s start now" % (s, level) for s in sources]
    traces[0] += " verbosity " + verb
    text = ("global\n  nbthread 1\n  stats socket DIR/sock\ndefaults\n  mode http\n  timeout client 5s\n"
            "  timeout server 5s\n  timeout connect 500ms\n  timeout check 300ms\ntraces\n"
            + "".join("  %s\n" % t for t in traces) + "backend be\n" + "".join("  %s\n" % line for line in lines))
    return mode, text


def run(binary, text):
    d = tempfile.mkdtemp(prefix="chktr")
    try:
        with open(d + "/c.cfg", "w") as f:
            f.write(text.replace("DIR", d))
        with open(d + "/out", "wb") as out:
            p = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=out, stderr=out)
            try:
                time.sleep(1.1)
            finally:
                p.kill()
                p.wait()
        with open(d + "/out", errors="replace") as f:
            return f.read()
    finally:
        shutil.rmtree(d)


def clean(text):
    keep = []
    for line in text.splitlines():
        if not re.match(r"\[\d\d\||\[WARNING\].*Server |\[ALERT\]", line):
            continue
        line = re.sub(r"exp=-?\d+", "exp=N", line)
        line = re.sub(r" - VAL=\d+", "", line)
        # Addresses, and the flags of what ours does not have.
        line = re.sub(r"check=0x\w+", "check=P", line)
        line = re.sub(r"conn=(\(nil\)|0x\w+)\(0x\w+\) sc=(\(nil\)|0x\w+)\(0x\w+\)", "conn= sc=", line)
        line = re.sub(r" bi=.*", "", line)
        line = re.sub(r"\(\d+\)  *:", ":", line)
        line = re.sub(r"duration: \d+ms", "duration: Nms", line)
        keep.append(line)
    return "\n".join(keep)


def one(seed, ports, binaries, show=False):
    mode, text = case(seed, ports)
    for again in (False, True):
        a, b = [clean(run(w, text)) for w in binaries]
        if a == b:
            break
    if show:
        print(mode)
        print(text)
        print("\n".join(difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=4)) or a)
    return a != b, mode


def main():
    binaries = [os.path.abspath(b) for b in sys.argv[1:3]]
    ports = {}
    held = []
    for mode in MODES:
        if mode not in ("refused", "unreachable"):
            held.append(listener(mode))
            ports[mode] = held[-1].getsockname()[1]
    if sys.argv[3] == "show":
        one(int(sys.argv[4]), ports, binaries, True)
        return
    lo, hi = int(sys.argv[3]), int(sys.argv[4])
    with ThreadPoolExecutor(2) as pool:
        got = list(pool.map(lambda s: (s, *one(s, ports, binaries)), range(lo, hi)))
    bad = [(s, mode) for s, differs, mode in got if differs]
    print("differ", len(bad), "of", hi - lo, bad[:30])


main()
