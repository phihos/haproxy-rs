#!/usr/bin/env python3
"""Teaching to a newcomer, shards, recv-only, write-to and the dictionary of
server keys, each with the reference (C) and ours (R) in every place.

  features.py <reference haproxy> <our haproxy> [--only shards] [--entries N] [--seed N]

Each scenario prints, per pairing, whether every node's tables are as in the
run with the reference alone, and the entries which differ.
"""
import argparse, itertools, os, random, shutil, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peers import cli, free_port  # noqa: E402


def web_server():
    """Answers every request, keeping nothing."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(128)

    def serve(c):
        try:
            c.settimeout(5)
            if c.recv(4096):
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        except OSError:
            pass
        c.close()

    def accept():
        while True:
            threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return s.getsockname()[1]


class Run:
    """The instances of one scenario and pairing."""

    def __init__(self, programs, letters):
        self.programs = dict(zip("ABC", (programs[c] for c in letters)))
        self.d = tempfile.mkdtemp(prefix="peers-")
        self.procs = {}
        self.ports = {n: free_port() for n in "ABC"}

    def sock(self, name):
        return f"{self.d}/{name}.sock"

    def start(self, name, body):
        path = f"{self.d}/{name}.cfg"
        with open(path, "w") as f:
            f.write(f"global\n  stats socket {self.sock(name)} level admin\n  nbthread 2\n"
                    "defaults\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n" + body)
        self.procs[name] = subprocess.Popen(
            [self.programs[name], "-db", "-L", name, "-f", path],
            stdout=subprocess.DEVNULL, stderr=open(f"{self.d}/{name}.log", "w"))
        for _ in range(100):
            if os.path.exists(self.sock(name)):
                return
            time.sleep(0.02)
        sys.exit(open(f"{self.d}/{name}.log").read())

    def peers(self, names, lines=lambda name, other: ""):
        text = "peers p\n" + lines(None, None)
        for n in names:
            text += f"  peer {n} 127.0.0.1:{self.ports[n]}\n"
        return text

    def set(self, name, table, commands):
        for c in commands:
            out = cli(self.sock(name), f"set table {table} {c}").strip()
            if out:
                sys.exit(f"set table {table} {c}: {out}")

    def entries(self, name, table):
        out = cli(self.sock(name), f"show table {table}").splitlines()
        rows = []
        for line in out[1:]:
            words = line.split(" ", 1)[1].split() if ": " in line else []
            rows.append(" ".join(w for w in words if not w.startswith(("exp=", "use="))))
        return sorted(r for r in rows if r)

    def stop(self):
        for p in self.procs.values():
            p.kill()
            p.wait()
        for n in self.procs:
            text = open(f"{self.d}/{n}.log").read()
            if "panic" in text:
                print(text)
        shutil.rmtree(self.d, ignore_errors=True)


def table(name, data, extra=""):
    return f"backend {name}\n  stick-table type string len 30 size 2k expire 1h store {data} {extra} peers p\n"


def settle(run, wanted, seconds=12):
    """Waits until `wanted()` stops changing."""
    last, same, end = None, 0, time.time() + seconds
    while time.time() < end and same < 8:
        time.sleep(0.25)
        now = wanted()
        same, last = (same + 1, now) if now == last else (0, now)
    return last


def newcomer(run, args, rng):
    """B comes up after A has its entries, and again after it has gone."""
    body = run.peers("AB") + table("t", "gpc0,conn_rate(60s),server_id")
    run.start("A", body)
    run.set("A", "t", [f"key k{i} data.gpc0 {rng.randrange(9)} data.server_id {i % 5}"
                       for i in range(args.entries)])
    time.sleep(1)
    run.start("B", body)
    out = {"first": settle(run, lambda: run.entries("B", "t"))}
    run.procs["B"].kill()
    run.procs["B"].wait()
    os.unlink(run.sock("B"))
    run.set("A", "t", [f"key later{i} data.gpc0 1" for i in range(20)])
    time.sleep(1)
    run.start("B", body)
    out["again"] = settle(run, lambda: run.entries("B", "t"))
    return out


def shards(run, args, rng):
    """A spreads its keys over the shards of B and C."""
    def body(me):
        text = "peers p\n  shards 2\n"
        for n, shard in (("A", 0), ("B", 1), ("C", 2)):
            if n == me:
                text += f"  peer {n} 127.0.0.1:{run.ports[n]}\n"
            else:
                text += f"  server {n} 127.0.0.1:{run.ports[n]} shard {shard}\n"
        return text + table("t", "gpc0")

    for n in "BCA":
        run.start(n, body(n))
    time.sleep(7)
    run.set("A", "t", [f"key k{rng.randrange(10**9)} data.gpc0 {i % 7}" for i in range(args.entries)])
    both = lambda: (run.entries("A", "t"), run.entries("B", "t"), run.entries("C", "t"))
    return dict(zip("ABC", settle(run, both)))


def recv_only(run, args, rng):
    """B only listens, so it takes over what A alone can know."""
    data = "gpc0,conn_cur,gpc0_rate(60s)"
    run.start("A", run.peers("AB") + table("t", data) + table("u", data, "recv-only"))
    run.start("B", run.peers("AB") + table("t", data, "recv-only") + table("u", data))
    time.sleep(7)
    for name in "tu":
        for side in "AB":
            run.set(side, name, [f"key {side}{i} data.gpc0 {i % 7} data.conn_cur {i % 3 + 1}"
                                 for i in range(30)])
    both = lambda: [run.entries(n, t) for n in "AB" for t in "tu"]
    return dict(zip(("At", "Au", "Bt", "Bu"), settle(run, both)))


def write_to(run, args, rng):
    """What B learns for t it also writes to w, where it adds to its own."""
    data = "gpc0,gpc1,server_id,conn_cnt,gpt0"
    run.start("A", run.peers("AB") + table("t", data))
    other = "backend w\n  stick-table type string len 30 size 2k expire 1h store gpc0,conn_cnt,http_req_cnt\n"
    run.start("B", run.peers("AB") + table("t", data, "write-to w") + other)
    time.sleep(7)
    run.set("B", "w", [f"key k{i} data.gpc0 100 data.http_req_cnt 5" for i in range(0, 40, 4)])
    run.set("A", "t", [f"key k{i} data.gpc0 {i} data.conn_cnt {i + 1} data.gpc1 2 data.gpt0 3"
                       for i in range(40)])
    both = lambda: (run.entries("B", "t"), run.entries("B", "w"))
    return dict(zip(("t", "w"), settle(run, both)))


def dictionary(run, args, rng):
    """Traffic sticks keys to more servers than the dictionaries hold."""
    web = web_server()
    front = {n: free_port() for n in "AB"}

    def body(me):
        text = run.peers("AB")
        text += f"frontend f\n  mode http\n  bind 127.0.0.1:{front[me]}\n  default_backend t\n"
        text += ("backend t\n  mode http\n  balance roundrobin\n"
                 "  stick-table type string len 30 size 2k expire 1h store server_id,server_key peers p\n"
                 "  stick on path\n")
        for i in range(150):
            text += f"  server server-number-{i} 127.0.0.1:{web}\n"
        return text

    run.start("A", body("A"))
    run.start("B", body("B"))
    time.sleep(7)

    def get(side, path):
        with socket.create_connection(("127.0.0.1", front[side]), 5) as c:
            c.sendall(f"GET /{path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n".encode())
            while c.recv(4096):
                pass

    for i in range(args.entries):
        get("A", f"a{i}")
        if i % 3 == 0:
            get("B", f"b{i}")
    # Changes of entries whose server the peer has heard of.
    for i in rng.sample(range(args.entries), args.entries // 3):
        run.set("A", "t", [f"key /a{i} data.server_id {i % 150 + 1}"])
    both = lambda: (run.entries("A", "t"), run.entries("B", "t"))
    out = dict(zip("AB", settle(run, both)))
    for side in "AB":
        caches, inside = [], False
        for line in cli(run.sock(side), "show peers dict").splitlines():
            if "dictionary cache:" in line:
                inside = True
            elif not line.startswith("         "):
                inside = False
            if inside:
                caches.append(f"{len(caches):04} {line.strip()}")
        out[f"caches of {side}"] = caches
    return out


def busy(run, args, rng):
    """Both change the same entries over and over while they are being sent;
    each must hold the last value of every one."""
    body = run.peers("AB") + "".join(table(t, "gpc0") for t in "tuv")
    run.start("A", body)
    run.start("B", body)
    time.sleep(1)
    end = time.time() + 8

    def writer(side, w):
        rng = random.Random(w)
        while time.time() < end:
            cli(run.sock(side), " ; ".join(
                f"set table {rng.choice('tuv')} key {side}{w}-{rng.randrange(150)} "
                f"data.gpc0 {rng.randrange(1000)}" for _ in range(100)))

    writers = [threading.Thread(target=writer, args=(s, w)) for s in "AB" for w in range(2)]
    for t in writers:
        t.start()
    for t in writers:
        t.join()
    out = settle(run, lambda: [(run.entries("A", t), run.entries("B", t)) for t in "tuv"], 20)
    # The values are random, so only the two sides of one run are compared.
    apart = [f"{t}: {x}" for t, (a, b) in zip("tuv", out) for x in sorted(set(a) ^ set(b))]
    return {"keys": [r.split()[0] for a, _ in out for r in a], "apart": apart}


SCENARIOS = {"newcomer": newcomer, "shards": shards, "recv_only": recv_only,
             "write_to": write_to, "dictionary": dictionary, "busy": busy}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference")
    ap.add_argument("ours")
    ap.add_argument("--only")
    ap.add_argument("--entries", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    programs = {"C": os.path.abspath(args.reference), "R": os.path.abspath(args.ours)}
    bad = 0
    for name, scenario in SCENARIOS.items():
        if args.only and name not in args.only.split(","):
            continue
        three = name == "shards"
        pairings = ["CCC", "RCC", "CRR", "RRR"] if three else ["CC", "CR", "RC", "RR"]
        want = None
        for letters in pairings:
            run = Run(programs, letters)
            try:
                got = scenario(run, args, random.Random(args.seed))
            finally:
                run.stop()
            if want is None:
                want = got
                print(f"{name} {letters}: " + ", ".join(f"{k}={len(v)}" for k, v in got.items()))
                continue
            wrong = [k for k in want if want[k] != got[k]]
            print(f"{name} {letters}: {'same' if not wrong else 'DIFFERS'}")
            for k in wrong:
                bad += 1
                a, b = set(want[k]), set(got[k])
                print(f"  {k}: only {pairings[0]} ({len(a - b)}) {sorted(a - b)[:3]}")
                print(f"  {k}: only {letters} ({len(b - a)}) {sorted(b - a)[:3]}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
