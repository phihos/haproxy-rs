#!/usr/bin/env python3
"""Compare retries, `option redispatch` and `retry-on` of the reference haproxy
and ours: servers which refuse, close, answer a status, half a head or junk, or
say nothing, random `retries`, redispatch intervals, algorithms and request
sequences. For each request: the answer, which servers saw it and the log line;
at the end the counters.

    python3 -B retries.py [rounds] [seed] [-v]      (from the worktree)

`KINDS=ok,dead` keeps only these kinds of server.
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
ANSWERS = {
    "ok": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "s503": b"HTTP/1.1 503 No\r\nContent-Length: 2\r\n\r\nno",
    "s404": b"HTTP/1.1 404 No\r\nContent-Length: 2\r\n\r\nno",
    "close": b"",
    "cut": b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab",
    "partial": b"HTTP/1.1 200 OK\r\nContent-Le",
    "junk": b"SSH-2.0-nothing\r\n\r\n",
    "interim": b"HTTP/1.1 100 Continue\r\n\r\n",
    "silent": None,
}
RETRY_ON = ["conn-failure", "empty-response", "response-timeout", "junk-response", "503", "404",
            "all-retryable-errors", "none"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, kind, name, seen):
        self.kind, self.name, self.seen = kind, name, seen
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        if kind != "dead":
            self.sock.listen(64)
            threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                head, data = data.split(b"\r\n\r\n", 1)
                length = 0
                for line in head.lower().split(b"\r\n"):
                    if line.startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                while len(data) < length:
                    data += conn.recv(65536) or b""
                body, data = data[:length], data[length:]
                self.seen.append(f"{self.name}:{head.split()[1].decode()}:{body.decode()}")
                answer = ANSWERS[self.kind]
                if answer is None:
                    time.sleep(2)
                    return
                if answer:
                    conn.sendall(answer)
                if self.kind in ("close", "cut", "partial", "junk", "interim"):
                    return
        except OSError:
            pass
        finally:
            conn.close()


def script(seed):
    rng = random.Random(seed)
    kinds = os.environ.get("KINDS", "dead," + ",".join(ANSWERS)).split(",")
    servers = [rng.choice(kinds) for _ in range(rng.choice([1, 2, 2, 3]))]
    lines = [f"retries {rng.choice([0, 1, 2, 3])}"]
    lines.append(rng.choice(["balance roundrobin", "balance first", "balance uri",
                             "balance roundrobin"]))
    if rng.random() < 0.5:
        lines.append("option redispatch" + rng.choice(["", "", " 1", " 2", " -1", " -2"]))
    if rng.random() < 0.6:
        lines.append("retry-on " + " ".join(rng.sample(RETRY_ON[:-1], rng.choice([1, 2, 3]))))
        if rng.random() < 0.1:
            lines[-1] = "retry-on none"
    if rng.random() < 0.1:
        lines.append("http-request set-retries 2")
    if rng.random() < 0.1:
        lines.append("http-request disable-l7-retry")
    requests = [(rng.choice(["GET", "GET", "POST"]), rng.randrange(6)) for _ in range(rng.choice([1, 3, 5]))]
    return servers, lines, requests


def run(binary, seed):
    kinds, lines, requests = script(seed)
    seen = []
    servers = [Server(kind, f"s{n}", seen) for n, kind in enumerate(kinds)]
    fe = free_port()
    syslog = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    syslog.bind(("127.0.0.1", 0))
    syslog.settimeout(3)
    with tempfile.TemporaryDirectory() as tmp:
        sock = os.path.join(tmp, "s")
        server_lines = "\n    ".join(f"server s{n} 127.0.0.1:{s.port}" for n, s in enumerate(servers))
        config = f"""global
    nbthread 1
    stats socket {sock} level admin
    log 127.0.0.1:{syslog.getsockname()[1]} format raw local0
defaults
    mode http
    log global
    log-format "%ST %tsc %b/%s %ac/%fc/%bc/%sc/%rc %sq/%bq tw=%Tw tc=%Tc %B"
    timeout client 10s
    timeout server 300ms
    timeout connect 200ms
frontend fe
    bind 127.0.0.1:{fe}
    default_backend be
backend be
    http-after-response set-header x-retries "%[txn.conn_retries] %[txn.redispatched]"
    {(chr(10) + '    ').join(lines)}
    {server_lines}
"""
        path = os.path.join(tmp, "c.cfg")
        with open(path, "w") as out:
            out.write(config)
        proc = subprocess.Popen([binary, "-f", path, "-db"], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.01)
        time.sleep(0.05)
        trace = []
        try:
            for method, target in requests:
                body = "abc" if method == "POST" else ""
                length = f"Content-Length: {len(body)}\r\n" if body else ""
                before = len(seen)
                with socket.create_connection(("127.0.0.1", fe)) as conn:
                    conn.settimeout(15)
                    conn.sendall(f"{method} /{target} HTTP/1.1\r\nHost: a\r\n{length}Connection: close\r\n\r\n{body}".encode())
                    answer = b""
                    while chunk := conn.recv(65536):
                        answer += chunk
                head = answer.split(b"\r\n\r\n")[0].decode(errors="replace").split("\r\n")
                said = [head[0]] + [line for line in head if line.startswith("x-")]
                log = syslog.recv(4096).decode(errors="replace").strip()
                log = " ".join(w if not w.startswith("tc=") or w == "tc=-1" else "tc=+" for w in log.split())
                log = " ".join(w if not w.startswith("tw=") or w == "tw=-1" else "tw=+" for w in log.split())
                time.sleep(0.02)
                trace.append((method, target, said, sorted(seen[before:]), log))
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(sock)
                s.sendall(b"show stat\n")
                table = b""
                while chunk := s.recv(65536):
                    table += chunk
            table = table.decode().split("\n")
            names = table[0].lstrip("# ").split(",")
            for row in table[1:]:
                field = dict(zip(names, row.split(",")))
                if field.get("pxname") == "be":
                    trace.append(tuple(f"{c}={field[c]}" for c in
                                       "svname stot econ eresp wretr wredis lbtot connect reuse scur cli_abrt".split()))
        except (OSError, IndexError) as error:
            trace.append(("broken", type(error).__name__, proc.poll()))
        finally:
            proc.kill()
            proc.wait()
            for server in servers:
                server.sock.close()
    return trace, f"# servers: {kinds}\n{config}"


REACHED, CRASHED = [], []


def compare(seed, verbose):
    theirs, config = run(REF, seed)
    ours, _ = run(OURS, seed)
    # The point: a server failed a request of the reference, which was tried again or answered 5xx.
    if any(len(t) == 5 and (t[4].startswith("5") or re.search(r"/\+?[1-9]\d* \d+/\d+ tw=", t[4])) for t in theirs):
        REACHED.append(seed)
    if any(t[0] == "broken" and (t[2] or 0) < 0 for t in theirs):
        CRASHED.append(seed)
    if theirs == ours:
        return None
    for at, (a, b) in enumerate(zip(theirs, ours)):
        if a != b:
            return (f"seed {seed}: {config if verbose else script(seed)[:2]}\n"
                    f"  {at} reference: {a}\n  {at} ours:      {b}")
    return f"seed {seed}: the traces have {len(theirs)} and {len(ours)} entries"


def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    rounds = int(args[0]) if args else 40
    first = int(args[1]) if len(args) > 1 else 1
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda s: compare(s, "-v" in sys.argv), range(first, first + rounds)))
    bad = [r for r in results if r]
    for report in bad[:8]:
        print(report)
    print(f"{rounds - len(bad)}/{rounds} alike")
    seeds = range(first, first + rounds)
    print("SAMPLE " + json.dumps({"cases": list(seeds), "reached": REACHED, "crashed": CRASHED,
                                  "differ": [s for s, r in zip(seeds, results) if r]}))
    return 1 if bad else 0


sys.exit(main())
