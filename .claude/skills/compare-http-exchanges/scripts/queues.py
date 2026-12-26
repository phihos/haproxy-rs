#!/usr/bin/env python3
"""Compare the queues of the reference haproxy and ours: random server limits and
algorithms, and random steps in which requests arrive, are held by their server
and are released one by one, clients give up, and commands change states and
limits. After every step: which server got which request, who was answered and
how, `qcur` of every row; at the end the counters and the log lines.

    python3 -B queues.py [rounds] [seed] [-v]      (from the worktree)

`STEPS=8` shortens the scripts; `KEEP=word[,word]` keeps only scripts of these
algorithms. A difference prints the seed, the configuration and the first step
that differs.
"""
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
SETTLE = float(os.environ.get("SETTLE", "0.12"))
ALGORITHMS = {
    "rr": "balance roundrobin",
    "first": "balance first",
    "static-rr": "balance static-rr",
    "uri": "balance uri",
    "chash": "balance uri\n    hash-type consistent",
    "affinity-maxconn": "balance uri\n    hash-type consistent\n    hash-preserve-affinity maxconn",
    "affinity-maxqueue": "balance uri\n    hash-type consistent\n    hash-preserve-affinity maxqueue",
    "sticky": "balance sticky",
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class World:
    """The servers, which hold each request until it is released."""

    def __init__(self, count):
        self.lock = threading.Lock()
        self.arrived = []
        self.gates = {}
        self.ports = []
        self.sockets = []
        for server in range(count):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(64)
            self.ports.append(listener.getsockname()[1])
            self.sockets.append(listener)
            threading.Thread(target=self.accept, args=(listener, server), daemon=True).start()

    def gate(self, number):
        with self.lock:
            return self.gates.setdefault(number, threading.Event())

    def accept(self, listener, server):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn, server), daemon=True).start()

    def serve(self, conn, server):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                head, data = data.split(b"\r\n\r\n", 1)
                number = int(head.split()[1].split(b"/")[1].split(b"?")[0])
                with self.lock:
                    self.arrived.append((number, server))
                self.gate(number).wait(30)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except OSError:
            pass
        finally:
            conn.close()


def script(seed, steps):
    rng = random.Random(seed)
    names = os.environ.get("KEEP", ",".join(ALGORITHMS)).split(",")
    name = rng.choice(names)
    count = rng.choice([1, 2, 2, 3])
    lines = []
    for n in range(count):
        line = f"server s{n} 127.0.0.1:{{s{n}}} maxconn {rng.choice([1, 1, 2, 3])}"
        if rng.random() < 0.3:
            line += f" maxqueue {rng.choice([1, 2])}"
        if rng.random() < 0.2:
            line += f" minconn 1"
        if n and rng.random() < 0.2:
            line += " backup"
        lines.append(line)
    extra = []
    if rng.random() < 0.3:
        extra.append(f"fullconn {rng.choice([1, 3, 6])}")
    if rng.random() < 0.2:
        extra.append("option allbackups")
    if rng.random() < 0.3:
        extra.append("option redispatch")
    priorities = rng.random() < 0.4
    if priorities:
        extra.append("http-request set-priority-class req.hdr(x-class),add(0) if { req.hdr(x-class) -m found }")
        extra.append("http-request set-priority-offset req.hdr(x-offset),add(0) if { req.hdr(x-offset) -m found }")
    ops = []
    sent = 0
    for _ in range(steps):
        choice = rng.random()
        if choice < 0.45:
            headers = ""
            if priorities and rng.random() < 0.6:
                headers += f"x-class: {rng.choice([-3000, -5, -1, 0, 1, 7])}\r\n"
            if priorities and rng.random() < 0.6:
                headers += f"x-offset: {rng.choice([-20000, -600, 0, 600, 20000])}\r\n"
            ops.append(("send", sent, headers))
            sent += 1
        elif choice < 0.72:
            ops.append(("release", rng.randrange(8)))
        elif choice < 0.80:
            ops.append(("close", rng.randrange(8)))
        else:
            server = f"be/s{rng.randrange(count)}"
            ops.append(("cli", rng.choice([
                f"set server {server} state maint",
                f"set server {server} state ready",
                f"set server {server} state drain",
                f"set server {server} state ready",
                f"set server {server} health down",
                f"set server {server} health up",
                f"set server {server} health stopping",
                f"set maxconn server {server} {rng.choice([0, 1, 2, 4])}",
                f"set weight {server} {rng.choice([0, 1])}",
            ])))
    return name, count, lines, extra, ops


def run(binary, seed, steps):
    name, count, lines, extra, ops = script(seed, steps)
    world = World(count)
    fe = free_port()
    syslog = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    syslog.bind(("127.0.0.1", 0))
    syslog.settimeout(0.3)
    with tempfile.TemporaryDirectory() as tmp:
        sock = os.path.join(tmp, "s")
        servers = "\n    ".join(lines).format(**{f"s{n}": p for n, p in enumerate(world.ports)})
        config = f"""global
    nbthread 1
    stats socket {sock} level admin
    log 127.0.0.1:{syslog.getsockname()[1]} format raw local0
defaults
    mode http
    log global
    log-format "%[capture.req.uri] %b/%s %ST %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq tw=%Tw"
    timeout client 60s
    timeout server 60s
    timeout connect 5s
    timeout queue 60s
frontend fe
    bind 127.0.0.1:{fe}
    http-request capture path len 20
    default_backend be
backend be
    {ALGORITHMS[name]}
    {(chr(10) + '    ').join(extra)}
    {servers}
"""
        path = os.path.join(tmp, "c.cfg")
        with open(path, "w") as out:
            out.write(config)
        proc = subprocess.Popen([binary, "-f", path, "-db"], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)

        def cli(command):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(sock)
                s.sendall(command.encode() + b"\n")
                answer = b""
                while chunk := s.recv(65536):
                    answer += chunk
                return answer.decode()

        def stats(columns):
            table = cli("show stat").split("\n")
            head = table[0].lstrip("# ").split(",")
            rows = []
            for row in table[1:]:
                field = dict(zip(head, row.split(",")))
                if field.get("pxname") == "be":
                    rows.append(" ".join(field[c] for c in columns.split()))
            return rows

        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.01)
        time.sleep(0.05)
        clients = {}
        seen = 0
        trace = []

        def finished():
            done = []
            for number, conn in list(clients.items()):
                conn.setblocking(False)
                try:
                    data = conn.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                done.append((number, data.split(b" ")[1].decode() if data else "-"))
                conn.close()
                del clients[number]
            return sorted(done)

        try:
            for op in ops:
                if op[0] == "send":
                    conn = socket.create_connection(("127.0.0.1", fe))
                    conn.sendall(f"GET /{op[1]} HTTP/1.1\r\nHost: a\r\n{op[2]}Connection: close\r\n\r\n".encode())
                    clients[op[1]] = conn
                elif op[0] == "release":
                    with world.lock:
                        held = sorted(n for n, _ in world.arrived if not world.gates.get(n, threading.Event()).is_set())
                    if held:
                        world.gate(held[op[1] % len(held)]).set()
                elif op[0] == "close":
                    open_ones = sorted(clients)
                    if open_ones:
                        clients.pop(open_ones[op[1] % len(open_ones)]).close()
                else:
                    cli(op[1])
                time.sleep(SETTLE)
                with world.lock:
                    new = sorted(world.arrived[seen:])
                    seen = len(world.arrived)
                trace.append((str(op), new, finished(), stats("svname qcur scur status")))
            # Everything is let go of.
            for _ in range(len(ops)):
                with world.lock:
                    held = sorted(n for n, _ in world.arrived if not world.gates.get(n, threading.Event()).is_set())
                if not held:
                    break
                world.gate(held[0]).set()
                time.sleep(SETTLE)
                with world.lock:
                    new = sorted(world.arrived[seen:])
                    seen = len(world.arrived)
                trace.append(("drain", new, finished(), stats("svname qcur")))
            trace.append(("end", stats("svname qcur qmax qlimit scur smax stot econ eresp wretr wredis cli_abrt lbtot connect"), sorted(clients)))
            logs = []
            try:
                while True:
                    line = syslog.recv(4096).decode(errors="replace").strip()
                    line = re.sub(r"tw=\d\d+|tw=[1-9]", "tw=+", line)
                    logs.append(line)
            except socket.timeout:
                pass
            trace.append(("log", sorted(logs)))
        except (OSError, IndexError) as error:
            trace.append(("broken", type(error).__name__, proc.poll()))
        finally:
            proc.kill()
            proc.wait()
            for conn in clients.values():
                conn.close()
            for listener in world.sockets:
                listener.close()
            for gate in world.gates.values():
                gate.set()
    return trace, config


REACHED, CRASHED = [], []


def compare(seed, steps, verbose):
    theirs, config = run(REF, seed, steps)
    ours, _ = run(OURS, seed, steps)
    # The point: a request waited in a queue of the reference (`qmax` of a row).
    for t in theirs:
        if t[0] == "end" and any(row.split()[2] not in ("", "0") for row in t[1]):
            REACHED.append(seed)
        if t[0] == "broken" and (t[2] or 0) < 0:
            CRASHED.append(seed)
    # Ports differ between the runs, nothing else may.
    if theirs == ours:
        return None
    for at, (a, b) in enumerate(zip(theirs, ours)):
        if a != b:
            before = "\n".join(f"  step {n}: {t}" for n, t in enumerate(theirs[:at]))
            return (f"seed {seed}\n{config if verbose else ''}{before if verbose else ''}\n"
                    f"  step {at} reference: {a}\n  step {at} ours:      {b}")
    return f"seed {seed}: the traces have {len(theirs)} and {len(ours)} steps"


def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    rounds = int(args[0]) if args else 20
    first = int(args[1]) if len(args) > 1 else 1
    steps = int(os.environ.get("STEPS", "14"))
    verbose = "-v" in sys.argv
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda s: compare(s, steps, verbose), range(first, first + rounds)))
    bad = [r for r in results if r]
    for report in bad[:8]:
        print(report)
    print(f"{rounds - len(bad)}/{rounds} alike")
    seeds = range(first, first + rounds)
    print("SAMPLE " + json.dumps({"cases": list(seeds), "reached": REACHED, "crashed": CRASHED,
                                  "differ": [s for s, r in zip(seeds, results) if r]}))
    return 1 if bad else 0


sys.exit(main())
