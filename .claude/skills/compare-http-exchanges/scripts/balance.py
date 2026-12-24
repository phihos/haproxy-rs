#!/usr/bin/env python3
"""Compare which server each of a row of requests reaches, for random server
lines (weights, backup, disabled).

    python3 -B balance.py [rounds] [seed] [uri]

`uri` compares `balance uri` with random arguments and request targets.
"""
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath("target/debug/haproxy")


def backend(name):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(64)

    def serve():
        while True:
            conn, _ = s.accept()
            conn.recv(65536)
            body = name.encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]


PORTS = [backend("s%d" % i) for i in range(6)]


def lines(rng):
    out = []
    for i in range(rng.randint(1, 6)):
        words = ["weight %d" % rng.choice([0, 1, 1, 2, 3, 5, 7, 16, 100, 256])]
        if rng.random() < 0.15:
            words.append("backup")
        if rng.random() < 0.1:
            words.append("disabled")
        out.append("    server s%d 127.0.0.1:%d %s" % (i, PORTS[i], " ".join(words)))
    return "\n".join(out)


def targets(rng):
    piece = lambda: "".join(rng.choice("ab/?=&.%1") for _ in range(rng.randint(0, 12)))
    return [rng.choice(["/", "/", "/", "http://h:8/"]) + piece() for _ in range(60)]


def run(binary, servers, balance, paths):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    config = ("global\n    nbthread 1\ndefaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n"
              "    timeout connect 1s\nlisten li\n    bind 127.0.0.1:%d\n    balance %s\n%s\n" % (port, balance, servers))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(config)
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = []
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.02)
        for path in paths:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
                c.sendall(b"GET %s HTTP/1.0\r\n\r\n" % path.encode())
                data = b""
                while True:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            got.append(data.split(b"\r\n\r\n", 1)[-1][:40].decode())
    except OSError as error:
        got.append(str(error))
    finally:
        proc.kill()
        proc.wait()
        os.unlink(f.name)
    return got


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    uri = "uri" in sys.argv[3:]

    def case():
        if not uri:
            return "roundrobin", lines(rng), ["/"] * 60
        args = [a for a in ["whole", "path-only", "len %d" % rng.randint(1, 9),
                            "depth %d" % rng.randint(1, 4)] if rng.random() < 0.25]
        return " ".join(["uri"] + args), lines(rng), targets(rng)

    cases = [case() for _ in range(rounds)]

    def compare(c):
        balance, servers, paths = c
        return balance + "\n" + servers, run(REF, servers, balance, paths), run(OURS, servers, balance, paths)

    differences = 0
    with ThreadPoolExecutor(2) as pool:
        for servers, ref, ours in pool.map(compare, cases):
            if ref != ours:
                differences += 1
                if differences <= 5:
                    print(servers)
                    print("  ref ", ref)
                    print("  ours", ours)
    print(f"{rounds} configurations, {differences} differ")


if __name__ == "__main__":
    main()
