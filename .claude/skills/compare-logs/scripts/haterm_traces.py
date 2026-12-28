#!/usr/bin/env python3
"""Random comparison of `trace haterm` over requests to a `mode haterm` frontend.

    haterm_traces.py <ref> <ours> <first seed> <end seed>   or   haterm_traces.py <ref> <ours> show <seed>

Each seed is a level, a verbosity, the options of a URI and what the client does (a body in pieces, a half-close, a
reset, silence until the client's timeout, a second request). Compared are the lines of the source, pointers left out.
`--ref-twice` compares the reference with itself. Run it alone: load changes which pieces arrive together."""
import concurrent.futures
import difflib
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


def case(seed):
    rng = random.Random(seed)
    level = rng.choice(["error", "proto", "state", "developer", "developer"])
    verbosity = rng.choice(["clean", "clean", "quiet", "default"])
    options = []
    size = rng.choice([0, 1, 10, 100, 100, 5000, 30000, 100000])
    options.append(f"s={size}")
    for name, values, often in [("t", [0, 30, 100], 6), ("k", [1], 8), ("A", [1], 6), ("a", [0, 4], 12),
                                ("v", [0], 8), ("e", [3], 10), ("c", [0], 10), ("R", [1], 12), ("b", [0], 10),
                                ("p", [4000, 50000], 10), ("B", [2], 10), ("C", [1], 8), ("r", [204, 500], 10)]:
        if rng.randrange(often) == 0:
            options.append(f"{name}={rng.choice(values)}")
    if rng.randrange(20) == 0:
        options = ["help"]
    uri = "/?" + "&".join(options)
    what = rng.choice(["get", "get", "get", "body", "body", "expect", "shut", "reset", "silent", "twice", "early"])
    return level, verbosity, uri, what


def steps(uri, what):
    host = b"Host: a\r\n"
    get = b"GET " + uri.encode() + b" HTTP/1.1\r\n" + host + b"\r\n"
    post = b"POST " + uri.encode() + b" HTTP/1.1\r\nContent-Length: 6\r\n" + host
    return {
        "get": [get, "read"],
        "twice": [get, 0.2, get, "read"],
        "body": [post + b"\r\nabc", 0.15, b"def", "read"],
        "expect": [post + b"Expect: 100-continue\r\n\r\n", 0.15, b"abcdef", "read"],
        "early": [post + b"\r\nabcdef", "read"],
        "shut": [post + b"\r\nabc", 0.15, "shut", "read"],
        "reset": [post + b"\r\nabc", 0.15, "reset"],
        "silent": [post + b"\r\nabc", 1.3, "read"],
    }[what]


def drive(port, todo):
    s = socket.create_connection(("127.0.0.1", port), 2)
    s.settimeout(0.5)
    try:
        for step in todo:
            if isinstance(step, float):
                time.sleep(step)
            elif step == "shut":
                s.shutdown(socket.SHUT_WR)
            elif step == "reset":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                break
            elif step == "read":
                try:
                    while s.recv(65536):
                        pass
                except OSError:
                    pass
            else:
                s.sendall(step)
                time.sleep(0.05)
    except OSError:
        pass
    finally:
        s.close()


def run(binary, seed):
    level, verbosity, uri, what = case(seed)
    d = tempfile.mkdtemp(prefix="trace-haterm-")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with open(f"{d}/h.cfg", "w") as f:
        f.write(f"""global
  nbthread 1
traces
  trace haterm sink stderr level {level} verbosity {verbosity} start now
defaults
  timeout client 1s
  timeout server 1s
  timeout connect 1s
frontend fe
  mode haterm
  bind 127.0.0.1:{port}
""")
    with open(f"{d}/err", "wb") as err:
        p = subprocess.Popen([binary, "-db", "-f", f"{d}/h.cfg"], stdout=subprocess.DEVNULL, stderr=err)
    try:
        time.sleep(0.3)
        drive(port, steps(uri, what))
        time.sleep(0.3)
    except OSError:
        pass
    finally:
        p.kill()
        p.wait()
    with open(f"{d}/err", "rb") as f:
        out = f.read().decode("latin1")
    shutil.rmtree(d)
    found = []
    for line in out.split("\n"):
        line = re.sub(r"^<\d+>", "", line)
        if re.match(r"\[\d\d\|haterm\|", line):
            found.append(re.sub(r"0x[0-9a-f]{6,}", "P", line))
    return found


def main():
    args = sys.argv[1:]
    twice = "--ref-twice" in args
    args = [a for a in args if a != "--ref-twice"]
    ref, ours = args[0], args[0] if twice else args[1]
    if args[2] == "show":
        seed = int(args[3])
        print(case(seed))
        a, b = run(ref, seed), run(ours, seed)
        print("\n".join(difflib.unified_diff(a, b, "ref", "ours", lineterm="", n=3)) or f"equal, {len(a)} lines")
        return
    seeds = range(int(args[2]), int(args[3]))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        both = lambda s: run(ref, s) != run(ours, s)
        bad = [s for s, differs in zip(seeds, pool.map(both, seeds)) if differs]
    print(f"differ {len(bad)} of {len(seeds)} {bad[:40]}")


main()
