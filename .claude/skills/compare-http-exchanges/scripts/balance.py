#!/usr/bin/env python3
"""Compare which server each step reaches, for random server lines (weights,
backup, disabled, ids), requests and commands on the stats socket.

    python3 -B balance.py [rounds] [seed] [mode...]

A mode per algorithm; without one, all of them in turn:

    rr static-rr first sticky   the order of equal requests, weights and states changing
    source uri url_param hdr hash rdp
                                what is hashed, map-based and consistent, every function
    factor                      consistent hashing with hash-balance-factor and held streams
    leastconn                   held streams of different length
    random                      not exact: the shares of the servers, side by side
"""
import os
import json
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# `REF=` and `OURS=` compare other binaries, such as a build from before a change.
REF = os.path.abspath(os.environ.get("REF", "/home/user/upstream/ref/haproxy"))
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
SERVERS = 6
# The share of steps which are commands; raise it to stress changes of state.
CHANGES = float(os.environ.get("CHANGES", "0.15"))
HELD = {}  # id -> Event
LOCK = threading.Lock()


def answer(conn, name):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].lower()
        for line in head.split(b"\r\n"):
            if line.startswith(b"x-hold:"):
                event(line.split(b":", 1)[1].strip().decode()).wait(20)
        body = name.encode()
        # The name goes first, so that a held stream is known to have arrived.
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    except OSError:
        pass
    finally:
        conn.close()


def event(key):
    with LOCK:
        return HELD.setdefault(key, threading.Event())


ARRIVED = {}


def backend(name):
    s = socket.socket()
    s.bind(("0.0.0.0", 0))
    s.listen(256)

    def serve():
        while True:
            conn, _ = s.accept()
            threading.Thread(target=held_answer, args=(conn, name), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]


def held_answer(conn, name):
    try:
        peek = conn.recv(65536, socket.MSG_PEEK)
        for line in peek.lower().split(b"\r\n"):
            if line.startswith(b"x-hold:"):
                ARRIVED[line.split(b":", 1)[1].strip().decode()] = name
    except OSError:
        pass
    answer(conn, name)


PORTS = [backend("s%d" % i) for i in range(SERVERS)]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- cases -------------------------------------------------------------------

def server_lines(rng, mode, count=None):
    count = count or rng.randint(1, SERVERS)
    ids = rng.sample(range(1, 40), count) if rng.random() < 0.3 else None
    out = []
    for i in range(count):
        words = ["weight %d" % rng.choice([0, 1, 1, 1, 2, 3, 5, 7, 16, 100, 256])]
        if rng.random() < 0.2:
            words.append("backup")
        if rng.random() < 0.1:
            words.append("disabled")
        # So long that the first step of the weight stands for the whole case.
        if rng.random() < 0.15:
            words.append("slowstart 1000s")
        if ids:
            words.append("id %d" % ids[i])
        if rng.random() < 0.1:
            words.append("hash-key " + rng.choice(["id", "id32", "addr", "addr-port", "guid"]))
        out.append("    server s%d 127.0.0.1:%d %s" % (i, PORTS[i], " ".join(words)))
    return out


def command(rng, count, dynamic=True):
    server = "li/s%d" % rng.randrange(count)
    return ("cli", rng.choice([
        "disable server %s" % server, "enable server %s" % server, "enable server %s" % server,
        "set weight %s %s" % (server, rng.choice(["0", "1", "2", "7", "50%", "100%", "256"])),
        "set server %s state %s" % (server, rng.choice(["drain", "ready", "maint"])),
        "set server %s health %s" % (server, rng.choice(["up", "down", "stopping"])),
        "set server %s addr 127.0.0.%d" % (server, rng.choice([1, 2])),
        "get weight %s" % server,
    ]))


def piece(rng):
    return "".join(rng.choice("ab/?=&.%1,; ") for _ in range(rng.randint(0, 12))).replace(" ", "")


def request(rng, mode, pool):
    """A request: (method, target, headers, body, source)."""
    target = rng.choice(["/", "/", "/", "http://h:8/"]) + piece(rng)
    headers, body, method, source = [], b"", "GET", "127.0.0.1"
    if mode == "source":
        source = "127.%d.%d.%d" % (rng.randrange(4), rng.randrange(250), rng.randrange(1, 250))
    elif mode == "url_param":
        names = ["id", "ID", "i", "idx", ""]
        query = "&".join(rng.choice(names) + rng.choice(["=", "=", ""]) + rng.choice(pool + ["", "a(b"]) for _ in range(rng.randint(0, 3)))
        target = "/p" + rng.choice(["?", "?", ""]) + query
        if rng.random() < 0.4:
            method = "POST"
            body = "&".join(rng.choice(names) + "=" + rng.choice(pool + ["x y", "a(b", "a\r\nb", ""]) for _ in range(rng.randint(0, 3))).encode()
    elif mode == "hdr":
        host = ".".join(rng.choice(["www", "a", "b", "example", "com", ""]) for _ in range(rng.randint(1, 4)))
        value = rng.choice([host, host, host + ", other.tld", '"q,r"', "", rng.choice(pool)])
        for _ in range(rng.choice([1, 1, 1, 0, 2])):
            headers.append("%s: %s" % (rng.choice(["X-K", "x-k"]), value))
    elif mode in ("hash", "rdp"):
        if rng.random() < 0.85:
            headers.append("X-K: %s" % rng.choice(pool + ["12", "-3", "99999999999", " 7x", ""]))
    return (method, target, headers, body, source)


def hash_type(rng):
    if rng.random() < 0.25:
        return ""
    words = [rng.choice(["map-based", "consistent", "consistent"])]
    if rng.random() < 0.7:
        words.append(rng.choice(["sdbm", "djb2", "wt6", "crc32", "none"]))
        if rng.random() < 0.3:
            words.append("avalanche")
    return "    hash-type " + " ".join(words)


HASHES = ["source", "uri", "url_param", "hdr", "hash", "rdp"]
EXACT = ["rr", "static-rr", "first", "sticky"] + HASHES


def case(rng, mode):
    settings, extra = [], []
    lines = server_lines(rng, mode)
    if mode == "rr":
        settings.append("    balance roundrobin")
    elif mode in ("static-rr", "first", "sticky"):
        settings.append("    balance " + mode)
    elif mode == "source":
        settings += ["    balance source", hash_type(rng)]
    elif mode == "uri":
        args = [a for a in ["whole", "path-only", "len %d" % rng.randint(1, 9),
                            "depth %d" % rng.randint(1, 4)] if rng.random() < 0.25]
        settings += [" ".join(["    balance uri"] + args), hash_type(rng)]
    elif mode == "url_param":
        settings += ["    balance url_param id", hash_type(rng)]
    elif mode == "hdr":
        settings += ["    balance hdr(X-K)" + rng.choice(["", " use_domain_only"]), hash_type(rng)]
    elif mode == "hash":
        settings += ["    balance hash " + rng.choice(["req.hdr(x-k)", "req.hdr(x-k),lower", "path", "url,word(1,?)", "src,ipmask(16)"]), hash_type(rng)]
    elif mode == "rdp":
        settings += ["    balance rdp-cookie(x)", hash_type(rng)]
    elif mode == "factor":
        settings += ["    balance uri", "    hash-type consistent", "    hash-balance-factor %d" % rng.choice([101, 125, 200])]
    if rng.random() < 0.25:
        settings.append("    option allbackups")
    threads = "    nbthread 1"
    if mode in HASHES and rng.random() < 0.2:
        threads = "    nbthread 4\n    thread-groups 2"
    pool = [piece(rng) for _ in range(8)]
    steps = []
    held = []
    for i in range(70):
        if rng.random() < CHANGES:
            steps.append(command(rng, len(lines)))
        elif mode == "factor" and rng.random() < 0.35:
            key = "h%d-%d" % (id(steps), i)
            steps.append(("hold", key, "/" + rng.choice(pool)))
            held.append(key)
        elif mode == "factor" and held and rng.random() < 0.2:
            steps.append(("release", held.pop(rng.randrange(len(held)))))
        else:
            method, target, headers, body, source = request(rng, mode, pool)
            if mode == "factor":
                target = "/" + rng.choice(pool)
            steps.append(("req", method, target, headers, body, source))
    return "\n".join([s for s in settings if s] + lines), threads, steps


# --- running -----------------------------------------------------------------

class Proxy:
    def __init__(self, binary, settings, threads):
        self.port, self.cli = free_port(), free_port()
        config = ("global\n%s\n    stats socket ipv4@127.0.0.1:%d level admin\ndefaults\n    mode http\n"
                  "    timeout client 30s\n    timeout server 30s\n    timeout connect 1s\n"
                  "listen li\n    bind 127.0.0.1:%d\n%s\n" % (threads, self.cli, self.port, settings))
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
            f.write(config)
        self.file = f.name
        self.proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.02)

    def stop(self):
        self.proc.kill()
        _, errors = self.proc.communicate()
        os.unlink(self.file)
        return errors

    def connect(self, source="127.0.0.1"):
        s = socket.socket()
        s.settimeout(5)
        s.bind((source, 0))
        s.connect(("127.0.0.1", self.port))
        return s

    def command(self, text):
        with socket.create_connection(("127.0.0.1", self.cli), timeout=5) as c:
            c.sendall(text.encode() + b"\n")
            return read_all(c).decode(errors="replace").strip()


def read_all(c):
    data = b""
    while True:
        chunk = c.recv(4096)
        if not chunk:
            return data
        data += chunk


def body_of(data):
    status = data[9:12].decode(errors="replace")
    body = data.split(b"\r\n\r\n", 1)[-1]
    return body.decode(errors="replace") if status == "200" else status


def encode(method, target, headers, body):
    head = ["%s %s HTTP/1.0" % (method, target)] + headers
    if method == "POST":
        head.append("Content-Length: %d" % len(body))
    return ("\r\n".join(head) + "\r\n\r\n").encode() + body


def run(binary, settings, threads, steps, tag):
    proxy = Proxy(binary, settings, threads)
    got, held = [], {}
    try:
        for step in steps:
            if step[0] == "cli":
                got.append(proxy.command(step[1]))
            elif step[0] == "hold":
                key = tag + step[1]
                c = proxy.connect()
                c.sendall(encode("GET", step[2], ["X-Hold: " + key], b""))
                got.append(wait_for(key, c))
                held[step[1]] = c
            elif step[0] == "release":
                event(tag + step[1]).set()
                c = held.pop(step[1])
                got.append("released " + body_of(read_all(c)))
                c.close()
                # The server's count goes down when the stream has ended.
                time.sleep(0.02)
            else:
                _, method, target, headers, body, source = step
                with proxy.connect(source) as c:
                    c.sendall(encode(method, target, headers, body))
                    got.append(body_of(read_all(c)))
    except OSError as error:
        got.append(str(error))
    finally:
        for key, c in held.items():
            event(tag + key).set()
            c.close()
        errors = proxy.stop().decode(errors="replace")
        if not got:
            got.append(errors)
        # What is said of the changes, with the counts of servers left.
        got += [line.split(" : ", 1)[-1] for line in errors.splitlines() if "server" in line.lower()]
    return got


def wait_for(key, c):
    """The server a held stream reached, or the status it got at once."""
    for _ in range(200):
        if key in ARRIVED:
            return ARRIVED[key]
        c.settimeout(0.01)
        try:
            data = c.recv(4096)
            if data:
                return body_of(data)
        except OSError:
            pass
        finally:
            c.settimeout(5)
    return "?"


# --- leastconn and random ----------------------------------------------------

def leastconn_case(rng):
    """Streams of different length. C draws among servers of equal load, so
    every server first gets one, and a step is only taken where the least load
    belongs to one server."""
    weights = rng.sample([3, 5, 7, 11, 13, 17, 19, 23, 29, 31], rng.randint(2, 5))
    backups = [rng.random() < 0.15 for _ in weights]
    lines = ["    balance leastconn"]
    for i, w in enumerate(weights):
        lines.append("    server s%d 127.0.0.1:%d weight %d%s" % (i, PORTS[i], w, " backup" if backups[i] else ""))
    return "\n".join(lines), weights, backups


def run_leastconn(binary, settings, weights, backups, seed, tag):
    rng = random.Random(seed)
    weights = list(weights)
    proxy = Proxy(binary, settings, "    nbthread 1")
    count = len(weights)
    down = [False] * count
    held = []  # (server, key, socket)
    got = []

    def load(i):
        n = sum(1 for h in held if h[0] == i)
        return (n + 1) * 4096 // (weights[i] * 16) if n else 0

    def usable():
        main = [i for i in range(count) if not down[i] and weights[i] and not backups[i]]
        return main or [i for i in range(count) if not down[i] and weights[i] and backups[i]][:1]

    def unique():
        loads = sorted(load(i) for i in usable())
        return not loads or len(loads) == 1 or loads[0] != loads[1] or loads[0] == 0

    def hold(n):
        key = "%sl%d" % (tag, n)
        c = proxy.connect()
        c.sendall(encode("GET", "/", ["X-Hold: " + key], b""))
        name = wait_for(key, c)
        if name.startswith("s"):
            held.append((int(name[1:]), key, c))
        return name

    try:
        for n in range(len(usable())):
            hold(1000 + n)
        got.append(sorted(h[0] for h in held))
        for n in range(80):
            what = rng.random()
            if what < 0.45 and unique() and usable() and min(map(load, usable())) > 0:
                got.append(("hold", hold(n)))
            elif what < 0.75 and held:
                i = rng.choice(sorted(set(h[0] for h in held)))
                at = next(k for k, h in enumerate(held) if h[0] == i)
                _, key, c = held.pop(at)
                event(key).set()
                got.append(("release", body_of(read_all(c))))
                c.close()
                time.sleep(0.02)
            elif what < 0.85:
                i = rng.randrange(count)
                text = rng.choice(["disable server li/s%d" % i, "enable server li/s%d" % i,
                                   "set weight li/s%d %d" % (i, rng.choice([0, 3, 37, 41, 43]))])
                got.append(proxy.command(text))
                if text.startswith("disable"):
                    down[i] = True
                elif text.startswith("enable"):
                    down[i] = False
                else:
                    weights[i] = int(text.split()[-1])
            elif unique():
                with proxy.connect() as c:
                    c.sendall(encode("GET", "/", [], b""))
                    name = body_of(read_all(c))
                # Among idle servers the draw is free.
                idle = [i for i in usable() if load(i) == 0]
                got.append(("probe", "idle" if len(idle) > 1 and name in ["s%d" % i for i in idle] else name))
                time.sleep(0.02)
    except OSError as error:
        got.append(str(error))
    finally:
        for _, key, c in held:
            event(key).set()
            c.close()
        proxy.stop()
    return got


def shares(binary, balance, lines, holds, tag):
    proxy = Proxy(binary, "\n".join([balance] + lines), "    nbthread 1")
    counts, held = {}, []
    try:
        for n in range(holds):
            key = "%sr%d" % (tag, n)
            c = proxy.connect()
            c.sendall(encode("GET", "/", ["X-Hold: " + key], b""))
            wait_for(key, c)
            held.append((key, c))
        for _ in range(600):
            with proxy.connect() as c:
                c.sendall(encode("GET", "/", [], b""))
                name = body_of(read_all(c))
            counts[name] = counts.get(name, 0) + 1
    finally:
        for key, c in held:
            event(key).set()
            c.close()
        proxy.stop()
    return dict(sorted(counts.items()))


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    modes = sys.argv[3:] or EXACT + ["factor", "leastconn", "random"]
    total = 0
    sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
    for mode in modes:
        rng = random.Random("%s %d" % (mode, seed))
        if mode == "random":
            for n in range(max(rounds // 10, 3)):
                balance = rng.choice(["", "    balance random", "    balance random(1)", "    balance random(8)"])
                lines = server_lines(rng, mode)
                holds = rng.choice([0, 0, 3])
                print("random:", balance.strip() or "(none)", "weights", [l.split()[4] for l in lines], "held", holds)
                print("  ref ", shares(REF, balance, lines, holds, "a%d" % n))
                print("  ours", shares(OURS, balance, lines, holds, "b%d" % n))
            continue
        if mode == "leastconn":
            cases = [leastconn_case(rng) + (rng.random(),) for _ in range(rounds)]

            def compare(n):
                settings, weights, backups, s = cases[n]
                return (settings, run_leastconn(REF, settings, weights, backups, s, "a%d-" % n),
                        run_leastconn(OURS, settings, weights, backups, s, "b%d-" % n))
        else:
            cases = [case(rng, mode) for _ in range(rounds)]

            def compare(n):
                settings, threads, steps = cases[n]
                return (settings, run(REF, settings, threads, steps, "a%d-" % n),
                        run(OURS, settings, threads, steps, "b%d-" % n))
        differences = 0
        with ThreadPoolExecutor(2) as pool:
            for n, (settings, ref, ours) in enumerate(pool.map(compare, range(rounds))):
                sample["cases"].append("%s/%d" % (mode, n))
                # The point: the reference spread the requests over several servers.
                if len(set(re.findall(r"\bs\d+\b", str(ref)))) > 1:
                    sample["reached"].append("%s/%d" % (mode, n))
                if ref != ours:
                    sample["differ"].append("%s/%d" % (mode, n))
                    differences += 1
                    if differences <= 3:
                        print(settings)
                        at = next((i for i, (a, b) in enumerate(zip(ref, ours)) if a != b), min(len(ref), len(ours)))
                        if mode != "leastconn":
                            steps = cases[n][2]
                            # ALL=1: every step up to it, with the reference's answer.
                            everything = os.environ.get("ALL")
                            for i in range(0 if everything else max(at - 4, 0), at + 1):
                                print("    step", steps[i], "->", ref[i] if everything and i < len(ref) else "")
                        print("  first difference at", at)
                        print("  ref ", ref[max(at - 3, 0):at + 3])
                        print("  ours", ours[max(at - 3, 0):at + 3])
        total += differences
        print(f"{mode}: {rounds} configurations, {differences} differ", flush=True)
    print("SAMPLE " + json.dumps(sample))
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
