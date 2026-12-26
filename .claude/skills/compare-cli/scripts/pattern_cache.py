#!/usr/bin/env python3
"""Random changes of a map and an ACL file while the same few values are asked
again and again, through every method that C keeps results for: ours must
answer as the reference does.

    python3 -B pattern_cache.py <reference haproxy> <ours> [first seed] [seconds]

One thread each, so that both caches hold the same. The files have around 20
patterns, C's threshold, and are cleared, prepared and committed. Each pair of
seeds runs with the cache at its default and at 3."""

import os
import random
import socket
import subprocess
import sys
import tempfile
import time

VALUES = ["ab", "xaby", "a/b.c", "b.a", "aab", "zzz", "AB", "ba", "c/ab", "abc"]
PATTERNS = ["a", "b", "ab", "ba", "c", "a.c", "b.a", "AB", "aab", "zz", "abc", "x"]
MAPS = ["sub", "end", "beg", "reg", "dom", "dir", "str", "regm"]
ACLS = ["sub", "end", "beg", "reg", "dom", "str", "len"]


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self, binary, fill, size):
        self.d = tempfile.mkdtemp(prefix="patc")
        d = self.d
        self.front = port()
        with open(d + "/m", "w") as f:
            f.write("".join(f"{k} v{i}\n" for i, k in enumerate(fill)))
        with open(d + "/a", "w") as f:
            f.write("".join(k + "\n" for k in fill))
        maps = " ".join(f"{m}=%[url_param(k),map_{m}({d}/m,-)]" for m in MAPS)
        acls = "".join(
            f"    acl a_{m} url_param(k) -m {m} -f {d}/a\n"
            f"    acl i_{m} url_param(k) -i -m {m} -f {d}/a\n"
            for m in ACLS
            if m != "len"
        )
        rules = "".join(
            f"    http-request set-var-fmt(txn.r) %[var(txn.r)]{p}{m}, if {{ always_true }} {p}_{m}\n"
            for m in ACLS
            if m != "len"
            for p in "ai"
        )
        cache = "" if size is None else f"    tune.pattern.cache-size {size}\n"
        with open(d + "/c.cfg", "w") as f:
            f.write(
                f"global\n    stats socket {d}/s level admin\n    nbthread 1\n{cache}"
                f"defaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n"
                f"    timeout connect 1s\nfrontend fe\n    bind 127.0.0.1:{self.front}\n"
                f"{acls}{rules}"
                f'    http-request return status 200 hdr x-v "{maps} %[var(txn.r)]"\n'
            )
        self.p = subprocess.Popen(
            [binary, "-db", "-f", d + "/c.cfg"],
            stderr=open(d + "/err", "w"),
            stdout=subprocess.DEVNULL,
        )
        for _ in range(500):
            if os.path.exists(d + "/s"):
                return
            time.sleep(0.01)
        sys.exit(f"{binary} did not start: " + open(d + "/err").read())

    def cli(self, text):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(10)
        s.connect(self.d + "/s")
        s.sendall((text.replace("DIR", self.d) + "\n").encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        s.close()
        return out.decode("latin1").replace(self.d, "DIR")

    def ask(self, value):
        s = socket.create_connection(("127.0.0.1", self.front), 10)
        s.sendall(f"GET /?k={value} HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        s.close()
        return [l for l in out.decode("latin1").split("\r\n") if l.startswith("x-v")]

    def stop(self):
        self.p.kill()
        self.p.wait()
        subprocess.run(["rm", "-rf", self.d])


def operation(r, state):
    which = r.choice(["map", "map", "acl"])
    file = "DIR/m" if which == "map" else "DIR/a"
    value = (lambda: f" w{r.randrange(9)}") if which == "map" else (lambda: "")
    key = r.choice(PATTERNS)
    version = state.get(which, 0)
    other = max(version - r.randrange(2), 0)
    kind = r.choice(
        ["add"] * 4 + ["del"] * 2 + ["clear", "prepare", "fill", "commit", "commit"]
        + ["vadd"] * 3 + ["vclear", "get", "set"]
    )
    if kind == "add":
        return [f"add {which} {file} {key}{value()}"]
    if kind == "del":
        return [f"del {which} {file} {key}"]
    if kind == "set" and which == "map":
        return [f"set map {file} {key}{value()}"]
    if kind == "clear":
        return [f"clear {which} {file}"]
    if kind == "vclear":
        return [f"clear {which} @{other} {file}"]
    if kind == "prepare":
        state[which] = version + 1
        return [f"prepare {which} {file}"]
    if kind == "vadd":
        return [f"add {which} @{version} {file} {key}{value()}"]
    if kind == "fill":
        keys = r.sample(PATTERNS * 3, r.randrange(18, 30))
        return [f"add {which} @{version} {file} {k}{value()}" for k in keys]
    if kind == "commit":
        return [f"commit {which} @{other} {file}"]
    return [f"get {which} {file} {r.choice(VALUES)}"]


def run(reference, ours, seed):
    r = random.Random(seed)
    fill = [r.choice(PATTERNS) for _ in range(r.choice([0, 4, 19, 20, 30]))]
    size = None if seed % 4 < 2 else 3
    both = [Server(b, fill, size) for b in (reference, ours)]
    state, history, asked = {}, [], 0
    try:
        for _ in range(150):
            if r.random() < 0.35:
                for op in operation(r, state):
                    history.append(op)
                    a, b = [s.cli(op) for s in both]
                    if a != b:
                        return history, a, b, asked
            else:
                value = r.choice(VALUES[: r.choice([3, 10])])
                history.append("ask " + value)
                a, b = [s.ask(value) for s in both]
                asked += 1
                if a != b or not a:
                    return history, a, b, asked
    finally:
        for s in both:
            s.stop()
    return None, None, None, asked


def main():
    reference, ours = (os.path.abspath(p) for p in sys.argv[1:3])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    end = time.time() + float(sys.argv[4] if len(sys.argv) > 4 else 60)
    runs = asked = 0
    while time.time() < end:
        history, a, b, n = run(reference, ours, seed)
        runs, asked = runs + 1, asked + n
        if history:
            print(f"seed {seed} differs after {len(history)} steps:")
            print("\n".join(history[-25:]))
            print("reference:", a, "\nours:     ", b)
            sys.exit(1)
        seed += 1
    print(f"{runs} runs, {asked} requests, no difference")


if __name__ == "__main__":
    main()
