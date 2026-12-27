#!/usr/bin/env python3
"""Random requests to a `mode haterm` frontend of the reference and ours.

    python3 -B haterm_random.py [SEED [CASES]]      BOTH=ref compares the reference with itself

One process of each serves all cases, ten at a time. Times are masked, random
bodies (`?R=1`) count by length. Differences are printed by URI.
"""
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port, REF, OURS  # noqa: E402


def uri(r):
    parts = []
    for _ in range(r.randint(0, 5)):
        key = r.choice("sssrkctbBCKAPpRaeGvF?x")
        if key == "s":
            value = r.choice([str(r.randint(0, 100)), str(r.randint(0, 40000)), "16k", "1m", "0x20", "010", "-0", "", "a",
                              "15000:1,3:1", "5,7", "1:0", "e100", "l100", "10:", "99999999999999999999"])
        elif key == "r":
            value = r.choice(["200", "204", "304", "404", "500", "999", "0", "99", "101", "100", "65740", "-5", "abc",
                              "201:1,202:1", "0x194"])
        elif key == "t":
            value = r.choice(["0", "1", "20", "50", "0x10", "5:1,6:1"])
        elif key == "p":
            value = r.choice(["1", "7", "100", "5000", "0"])
        elif key == "a":
            value = r.choice(["0", "1", "5", "17000"])
        elif key == "P":
            value = r.choice(["0", "1", "30"])
        elif key in "bAB":
            value = r.choice(["0", "1", "2", "3", "9", "17", "1000"])
        else:
            value = r.choice(["0", "1", "2", "", "1000", "500"])
        parts.append(key + "=" + value if r.random() < 0.95 else key)
    query = r.choice(["?", "?", "?", "&"]) + r.choice(["&", "&", "&", ","]).join(parts) if parts else ""
    # A small piece of a large body takes C seconds, and `?p=` with a drawn
    # pause differs in its recv boundaries only, which are joined here.
    if "p=1&" in query + "&" or "p=7&" in query + "&":
        query += "&s=200"
    return r.choice(["/", "/", "/x/y", "*", "http://h/a"]) + query


def request(r, last):
    method = r.choice(["GET", "GET", "GET", "HEAD", "POST", "PUT", "OPTIONS"])
    target = uri(r)
    if target.startswith("*") and method != "OPTIONS":
        target = "/" + target
    version = r.choice(["1.1", "1.1", "1.1", "1.0"])
    head, body = "", b""
    if method in ("POST", "PUT"):
        body = bytes(r.choice(b"ab") for _ in range(r.choice([0, 1, 5, 2000, 40000])))
        if version == "1.1" and r.random() < 0.3:
            head += "Transfer-Encoding: chunked\r\n"
            body = (b"%x\r\n%s\r\n" % (len(body), body) if body else b"") + b"0\r\n\r\n"
        else:
            head += "Content-Length: %d\r\n" % len(body)
        if r.random() < 0.2:
            head += "Expect: %s\r\n" % r.choice(["100-continue", "x", ""])
    if r.random() < 0.2:
        head += "Connection: %s\r\n" % r.choice(["close", "keep-alive", "x, close"])
    if last and r.random() < 0.7:
        head = head.replace("Connection: keep-alive\r\n", "") + "Connection: close\r\n"
    return ("%s %s HTTP/%s\r\n%s\r\n" % (method, target, version, head)).encode(), body


def case(seed):
    r = random.Random(seed)
    count = r.choice([1, 1, 2, 3])
    requests = [request(r, n == count - 1) for n in range(count)]
    split = r.random() < 0.3
    return requests, split


def normal(out):
    out = re.sub(rb"time=\d+ us \(\d+ real\)", b"time=T", out)
    out = re.sub(rb"x-req: time=-?\d+ us", b"x-req: time=T", out)
    out = re.sub(rb"date: [^\r]*", b"date: D", out)
    return out


def run(port, one):
    requests, split = one
    conn = socket.create_connection(("127.0.0.1", port), timeout=4)
    conn.settimeout(4)
    out, end = b"", "eof"
    try:
        whole = b"".join(h + b for h, b in requests)
        if split:
            cut = len(requests[0][0]) - 1
            conn.sendall(whole[:cut])
            time.sleep(0.02)
            conn.sendall(whole[cut:])
        else:
            conn.sendall(whole)
    except OSError:
        pass
    try:
        while len(out) < 3 << 20:
            part = conn.recv(1 << 16)
            if not part:
                break
            out += part
    except socket.timeout:
        end = "open"
    except OSError:
        end = "reset"
    conn.close()
    # What never ends is compared by its start.
    out = normal(out)[:2 << 20]
    if any(re.search(rb"R=[1-9]", h) for h, _ in requests):
        out = "%d bytes %r" % (len(out), out[:12])
    return out, end


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 500
    other = REF if os.environ.get("BOTH") == "ref" else OURS
    procs, ports = [], []
    with tempfile.TemporaryDirectory() as home:
        for n, binary in enumerate((REF, other)):
            port = free_port()
            path = os.path.join(home, "%d.cfg" % n)
            with open(path, "w") as f:
                f.write("global\n    nbthread 2\n    node n1\ndefaults\n    mode haterm\n    timeout client 1s\n"
                        "frontend f\n    bind 127.0.0.1:%d\n" % port)
            procs.append(subprocess.Popen([binary, "-db", "-q", "-f", path], stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL))
            ports.append(port)
        time.sleep(0.5)
        different, reached = [], []
        try:
            def both(n):
                one = case(seed * 100000 + n)
                return n, one, run(ports[0], one), run(ports[1], one)

            with ThreadPoolExecutor(10) as pool:
                for n, one, a, b in pool.map(both, range(count)):
                    # The point: the reference answered.
                    if str(a[0]).find("HTTP/1.") >= 0:
                        reached.append(n)
                    if a != b:
                        different.append(n)
                        if len(different) <= int(os.environ.get("MOST", 8)):
                            print("case", n, [h for h, _ in one[0]], [len(b) for _, b in one[0]], one[1])
                            for x in (a, b):
                                print("   ", x[1], len(x[0]), x[0][:600])
            print("seed %d: %d cases, %d differ; alive %s" % (seed, count, len(different),
                                                              [p.poll() is None for p in procs]))
            print("SAMPLE " + json.dumps({"cases": list(map(str, range(count))), "reached": list(map(str, reached)),
                                          "differ": list(map(str, different)),
                                          "crashed": list(map(str, range(count))) if procs[0].poll() is not None else []}))
        finally:
            for p in procs:
                p.kill()
                p.wait()


if __name__ == "__main__":
    main()
