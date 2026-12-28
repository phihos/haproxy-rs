#!/usr/bin/env python3
"""A process with stick tables is replaced with `-x -sf`: how long the old one lives, and which entries the new one
and a remote peer then have.

    takeover_peers.py REFERENCE OLD NEW [CASE...]     as root; REFERENCE is also the remote peer

In a network namespace of its own. The new process is started when the old one is YOUNG (its sections have not
given up learning, so it teaches nothing) or OLD (6 s). Lifetimes are rounded to half seconds: compare the
reference with itself first.
"""
import os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../compare-namespaces"))
import lab

# name: (the other peer, age of the old one, sections, extra global lines)
CASES = {
    "alone-young": ("none", 0.5, 1, ""),
    "alone-old": ("none", 6, 1, ""),
    "refused-young": ("refused", 0.5, 1, ""),
    "refused-old": ("refused", 6, 1, ""),
    "silent-young": ("silent", 0.5, 1, ""),
    "silent-old": ("silent", 6, 1, ""),
    "answers-young": ("answers", 0.5, 1, ""),
    "answers-old": ("answers", 6, 1, ""),
    "two-old": ("none", 6, 2, ""),
    "two-refused-old": ("refused", 6, 2, ""),
    "hard-young": ("refused", 0.5, 1, "    hard-stop-after 700ms\n"),
    "hard-old": ("refused", 6, 1, "    hard-stop-after 700ms\n"),
    "grace-old": ("refused", 6, 1, "    grace 1s\n"),
}


def config(other, sections, extra, d, name):
    text = f"global\n{extra}    stats socket unix@{d}/{name}.sock level admin expose-fd listeners\n"
    text += "defaults\n    mode http\n    timeout client 9s\n    timeout server 9s\n    timeout connect 9s\n"
    for i in range(sections):
        text += f"peers p{i}\n"
        if name == "remote":
            text += f"    bind 127.0.0.1:{12791 + i}\n    server other\n    server loc 127.0.0.1:{12801 + i}\n"
        else:
            text += f"    bind 127.0.0.1:{12801 + i}\n    server loc\n"
            if other != "none":
                text += f"    server other 127.0.0.1:{12791 + i}\n"
        for j in range(2):
            text += f"backend t{i}{j}\n    stick-table type ip size 10 expire 1h peers p{i} store gpc0\n"
    return text


def cli(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.sendall(command.encode() + b"\n")
    data = b""
    while part := s.recv(65536):
        data += part
    s.close()
    return data.decode()


def run(case, reference, old, new):
    other, age, sections, extra = CASES[case]
    d = tempfile.mkdtemp(prefix="tp")
    processes, held = [], []

    def start(binary, name, local, *more):
        open(f"{d}/{name}.cfg", "w").write(config(other, sections, extra, d, name))
        p = subprocess.Popen([binary, "-db", "-q", "-L", local, "-f", f"{d}/{name}.cfg", *more],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
        processes.append(p)
        return p

    def entries(name):
        return "".join(str(cli(f"{d}/{name}.sock", f"show table t{i}{j}").count("gpc0=5"))
                       for i in range(sections) for j in range(2))

    try:
        if other == "silent":
            for i in range(sections):
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", 12791 + i))
                s.listen(64)
                held.append(s)
        if other == "answers":
            start(reference, "remote", "other")
            time.sleep(0.3)
        a = start(old, "old", "loc")
        time.sleep(age)
        for i in range(sections):
            for j in range(2):
                cli(f"{d}/old.sock", f"set table t{i}{j} key 1.2.3.{i}{j} data.gpc0 5")
        time.sleep(0.2)
        began = time.time()
        start(new, "new", "loc", "-x", f"{d}/old.sock", "-sf", str(a.pid))
        try:
            a.wait(12)
            lived = round((time.time() - began) * 2) / 2
        except subprocess.TimeoutExpired:
            lived = "over 12"
        time.sleep(1)
        result = f"{case}: old lived {lived}, new has {entries('new')}"
        if other == "answers":
            time.sleep(5)
            result += f", remote has {entries('remote')}, new later {entries('new')}"
        return result
    finally:
        for p in processes:
            p.kill()
            p.wait()
        for s in held:
            s.close()
        shutil.rmtree(d, ignore_errors=True)


reference, old, new = (os.path.abspath(a) for a in sys.argv[1:4])
lab.enter()
for case in sys.argv[4:] or CASES:
    print(run(case, reference, old, new), flush=True)
