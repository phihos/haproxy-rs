#!/usr/bin/env python3
"""What large maps cost, for the reference and for ours: memory per entry, the
time to start, lookups per second and the replacement of a map.

    python3 -B maps_measure.py <reference haproxy> <our release haproxy> [part...]

On a loaded machine a figure for lookups varies up to threefold from one run
to the next.

Parts: mem, start, lookup, replace, hold (default: all but hold). `mem` runs
several processes at once; the others time something and run one process at a
time, so run nothing else beside them. The load of the machine is printed.
A lookup's cost is the CPU time of the process with the lookup rules less that
with the same rules without a map, so the client's speed does not count.
`hold` replaces and clears a map of a million entries under requests and prints
how long the slowest took (not part of the default: it takes its own minute)."""

import concurrent.futures
import os
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
TICK = os.sysconf("SC_CLK_TCK")


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def address(i):
    return f"{10 + (i >> 24)}.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"


def key(kind, i):
    if kind == "ip":
        return address(i)
    if kind == "end":
        return f".host{i}.example.com"
    if kind == "sub":
        return f"-word{i}-"
    if kind == "reg":
        return f"^/item{i}(/.*)?$"
    return f"key-{i:07}"


def write_map(path, kind, n):
    with open(path, "w") as f:
        for i in range(n):
            f.write(f"{key(kind, i)} value{i % 100}\n")


class Server:
    """One haproxy with `rules` in front of an answer of its own."""

    def __init__(self, binary, d, rules):
        self.d = d
        self.port = port()
        self.sock = f"{d}/{self.port}.sock"
        cfg = f"{d}/{self.port}.cfg"
        with open(cfg, "w") as f:
            f.write(f"""
global
    stats socket {self.sock} level admin
    stats timeout 2m
    nbthread 1
    tune.cli.max-payload-size 8m
defaults
    mode http
    timeout client 60s
    timeout server 60s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:{self.port}
{rules}
    http-request return status 200
""")
        began = time.perf_counter()
        self.process = subprocess.Popen([binary, "-db", "-f", cfg], stderr=subprocess.DEVNULL)
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            except OSError:
                if self.process.poll() is not None or time.perf_counter() - began > 120:
                    self.stop()
                    raise RuntimeError("did not start: " + cfg)
                time.sleep(0.002)
        self.started = time.perf_counter() - began

    def stop(self):
        self.process.kill()
        self.process.wait()

    def rss(self):
        for line in open(f"/proc/{self.process.pid}/status"):
            if line.startswith("VmRSS"):
                return int(line.split()[1]) * 1024

    def cpu(self):
        fields = open(f"/proc/{self.process.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / TICK

    def cli(self, text):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(120)
        s.connect(self.sock)
        s.sendall(text)
        s.shutdown(socket.SHUT_WR)
        out = bytearray()
        while more := s.recv(1 << 16):
            out += more
        s.close()
        return bytes(out)

    def load(self, paths, seconds):
        """Pipelined requests for `seconds`; CPU seconds per request."""
        s = socket.create_connection(("127.0.0.1", self.port), 30)
        batches = [
            "".join(f"GET /?k={p} HTTP/1.1\r\nhost: a\r\n\r\n" for p in paths[at:at + 16]).encode()
            for at in range(0, len(paths), 16)
        ]
        count, i, tail = 0, 0, b""
        cpu, end = self.cpu(), time.time() + seconds
        while time.time() < end:
            batch = batches[i % len(batches)]
            want = batch.count(b"GET ")
            s.sendall(batch)
            got = 0
            while got < want:
                data = tail + s.recv(65536)
                got += data.count(b"\r\n\r\n")
                tail = data[-3:]
                if tail.endswith(b"\r\n\r\n"):
                    tail = b""
            count += want
            i += 1
        cpu = self.cpu() - cpu
        s.close()
        return cpu / count


def memory(binaries, d):
    jobs = []
    for kind in ("str", "ip"):
        for n in (1, 100_000, 1_000_000):
            path = f"{d}/{kind}{n}.map"
            write_map(path, kind, n)
            jobs.append((kind, n, path))

    def one(job):
        (kind, n, path), (name, binary) = job
        server = Server(binary, d, f"    http-request set-var(txn.r) url_param(k),map_{kind}({path})")
        server.load(["1"], 0.2)
        used = server.rss()
        server.stop()
        return kind, n, name, used

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(one, [(j, b) for j in jobs for b in binaries]))
    used = {(k, n, name): u for k, n, name, u in results}
    print("memory: bytes per entry (VmRSS less that with one entry), and VmRSS in MB")
    for kind in ("str", "ip"):
        for n in (100_000, 1_000_000):
            print(f"  {kind:3} {n:>8}  " + "  ".join(
                f"{name} {(used[kind, n, name] - used[kind, 1, name]) / n:6.0f} B"
                f" ({used[kind, n, name] / 1e6:6.1f} MB)" for name, _ in binaries))


def starting(binaries, d):
    print("start: seconds until the listener accepts, best of 3")
    for kind in ("str", "ip"):
        for n in (100_000, 1_000_000):
            path = f"{d}/{kind}{n}.map"
            if not os.path.exists(path):
                write_map(path, kind, n)
            out = []
            for name, binary in binaries:
                best = 1e9
                for _ in range(3):
                    server = Server(binary, d, f"    http-request set-var(txn.r) url_param(k),map_{kind}({path})")
                    best = min(best, server.started)
                    server.stop()
                out.append(f"{name} {best:6.3f}")
            print(f"  {kind:3} {n:>8}  " + "  ".join(out))


def rate(seconds):
    """Lookups per second, unless the cost is too small to be told from none."""
    return f"{1 / seconds:10.0f}/s" if seconds > 5e-8 else "  too cheap"


def lookups(binaries, d):
    print("lookups: per second of one thread (hits for str, ip, beg; misses, which look at every")
    print("entry in a list, of values not asked before, for end, sub, reg)")
    cases = [(k, n, 100) for k in ("str", "ip", "beg") for n in (100_000, 1_000_000)]
    # One rule for a list: C keeps the answers, and a second rule would ask again.
    cases += [(k, n, 1) for k, n in (("end", 1000), ("end", 100_000), ("sub", 1000),
                                     ("sub", 100_000), ("reg", 100), ("reg", 1000))]
    for kind, n, rules in cases:
        path = f"{d}/{kind}{n}.map"
        write_map(path, "str" if kind == "beg" else kind, n)
        if kind in ("str", "beg"):
            tail = "-and-more" if kind == "beg" else ""
            asked = [key("str", i * 7919 % n) + tail for i in range(512)]
        elif kind == "ip":
            asked = [address(i * 7919 % n) for i in range(512)]
        else:
            # C keeps the last 10000 answers of a list: twice as many values
            # in turn never find theirs, one value always does.
            asked = [f"/nothing/{i}/of-the-kind.in.this.host.example.org" for i in range(20000)]
        same = kind in ("end", "sub", "reg")
        out = []
        for name, binary in binaries:
            costs = []
            for converter in (f",map_{kind}({path})", ""):
                line = f"    http-request set-var(txn.r) url_param(k){converter}\n"
                server = Server(binary, d, line * rules)
                server.load(asked, 0.2)
                costs.append(server.load(asked, 1.0))
                server.stop()
            out.append(f"{name} {rate((costs[0] - costs[1]) / rules)}")
            if same:
                again = ["/nothing/of/the/kind.in.this.host.example.org"] * 64
                server = Server(binary, d, f"    http-request set-var(txn.r) url_param(k),map_{kind}({path})\n" * rules)
                server.load(again, 0.2)
                cost = server.load(again, 1.0)
                server.stop()
                out.append(f"(one value again and again {rate((cost - costs[1]) / rules)})")
        print(f"  {kind:3} {n:>8}  " + "  ".join(out))


def replace(binaries, d):
    n = 100_000
    path = f"{d}/replace.map"
    write_map(path, "str", n)
    print(f"replacing a map of {n} lines 3 times (prepare, add by payloads of 100 kB, commit) under")
    print("requests: seconds to add, VmRSS afterwards, slowest request")
    for name, binary in binaries:
        server = Server(binary, d, f"    http-request set-var(txn.r) url_param(k),map_str({path})")
        before = server.rss()
        stop, slowest = threading.Event(), [0.0]

        def client():
            s = socket.create_connection(("127.0.0.1", server.port), 30)
            while not stop.is_set():
                began = time.perf_counter()
                s.sendall(b"GET /?k=key-0000001 HTTP/1.1\r\nhost: a\r\n\r\n")
                got = b""
                while b"\r\n\r\n" not in got:
                    got += s.recv(4096)
                slowest[0] = max(slowest[0], time.perf_counter() - began)
                time.sleep(0.001)

        thread = threading.Thread(target=client)
        thread.start()
        added, held = [], []
        try:
            for round in range(3):
                version = server.cli(f"prepare map {path}\n".encode()).split()[-1].decode()
                batches, batch, size = [], [], 0
                for i in range(n):
                    batch.append(f"{key('str', i)} value{round}\n")
                    size += len(batch[-1])
                    if size > 100_000 or i == n - 1:
                        batches.append(f"add map @{version} {path} <<\n{''.join(batch)}\n".encode())
                        batch, size = [], 0
                began = time.perf_counter()
                for text in batches:
                    assert server.cli(text) == b"\n"
                added.append(time.perf_counter() - began)
                assert server.cli(f"commit map @{version} {path}\n".encode()) == b"\n"
                time.sleep(0.5)
                held.append(server.rss())
            server.cli(f"clear map {path}\n".encode())
            time.sleep(1)
            cleared = server.rss()
        finally:
            stop.set()
            thread.join()
            server.stop()
        print(f"  {name}: start {before / 1e6:.0f} MB; add " + " ".join(f"{a:.2f}" for a in added)
              + " s; after commit " + " ".join(f"{h / 1e6:.0f}" for h in held)
              + f" MB; after clear {cleared / 1e6:.0f} MB; slowest {slowest[0] * 1000:.0f} ms")


def hold(binaries, d):
    n = 1_000_000
    path = f"{d}/hold.map"
    write_map(path, "str", n)
    print(f"a map of {n}: slowest request (ms) while it is shown in part, cleared, filled by one payload")
    print("of 4 MB, and committed")
    for name, binary in binaries:
        server = Server(binary, d, f"    http-request set-var(txn.r) url_param(k),map_str({path})")
        stop, slowest = threading.Event(), [0.0]

        def client():
            s = socket.create_connection(("127.0.0.1", server.port), 60)
            while not stop.is_set():
                began = time.perf_counter()
                s.sendall(b"GET /?k=key-0000001 HTTP/1.1\r\nhost: a\r\n\r\n")
                got = b""
                while b"\r\n\r\n" not in got:
                    got += s.recv(4096)
                slowest[0] = max(slowest[0], time.perf_counter() - began)
                time.sleep(0.001)

        thread = threading.Thread(target=client)
        thread.start()
        out = []

        def during(what, run):
            time.sleep(0.3)
            slowest[0] = 0.0
            began = time.perf_counter()
            run()
            took = time.perf_counter() - began
            time.sleep(1.0)
            out.append(f"{what} {slowest[0] * 1000:.0f} ({took:.2f} s)")

        try:
            during("clear", lambda: server.cli(f"clear map {path}\n".encode()))
            version = server.cli(f"prepare map {path}\n".encode()).split()[-1].decode()
            text = "".join(f"{key('str', i)} v\n" for i in range(220_000))
            during("payload", lambda: server.cli(f"add map @{version} {path} <<\n{text}\n".encode()))
            during("commit", lambda: server.cli(f"commit map @{version} {path}\n".encode()))
        finally:
            stop.set()
            thread.join()
            server.stop()
        print(f"  {name}: " + ", ".join(out))


def main():
    binaries = [("C", os.path.abspath(sys.argv[1])), ("ours", os.path.abspath(sys.argv[2]))]
    parts = sys.argv[3:] or ["mem", "start", "lookup", "replace"]
    d = tempfile.mkdtemp(prefix="mapm")
    run = {"mem": memory, "start": starting, "lookup": lookups, "replace": replace, "hold": hold}
    try:
        for part in parts:
            print(f"load average {os.getloadavg()[0]:.1f} on {os.cpu_count()} cores", flush=True)
            began = time.time()
            run[part](binaries, d)
            print(f"({part}: {time.time() - began:.0f} s)", flush=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)


main()
