#!/usr/bin/env python3
"""Five peers of four threads each, changed all at once while one of them is
killed and started again: in the end every one must hold what was written.

  mesh.py <reference haproxy> <our haproxy> [--seconds S] [--mix CCCCC,RRRRR,CRCRC] [--no-kill]

Each key is written by one node only, so the tables must end alike. A key is
listed as missing or wrong on a node with its writer. A run of the reference
alone tells what the protocol itself loses.
"""
import argparse, os, random, re, shutil, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peers import cli, free_port  # noqa: E402

NAMES = "ABCDE"


class Node:
    def __init__(self, program, name, ports, d):
        self.program, self.name, self.d = program, name, d
        text = (f"global\n  stats socket {d}/{name}.s level admin\n  nbthread 4\n"
                "defaults\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n"
                "peers p\n")
        text += "".join(f"  peer {n} 127.0.0.1:{p}\n" for n, p in ports.items())
        text += ("backend t\n  stick-table type string len 16 size 100k expire 1h "
                 "store gpc0,server_key peers p\n")
        with open(f"{d}/{name}.cfg", "w") as f:
            f.write(text)
        self.start()

    def start(self):
        sock = f"{self.d}/{self.name}.s"
        if os.path.exists(sock):
            os.unlink(sock)
        with open(f"{self.d}/{self.name}.log", "a") as log:
            self.proc = subprocess.Popen([self.program, "-db", "-L", self.name, "-f", f"{self.d}/{self.name}.cfg"],
                                         stdout=subprocess.DEVNULL, stderr=log)
        for _ in range(250):
            if os.path.exists(sock):
                break
            time.sleep(0.02)

    def cli(self, command):
        return cli(f"{self.d}/{self.name}.s", command)

    def table(self):
        return dict(re.findall(r"key=(\S+) .*? gpc0=(\d+)", self.cli("show table t")))

    def kill(self):
        self.proc.kill()
        self.proc.wait()


def run(mix, programs, seconds, kill):
    d = tempfile.mkdtemp(prefix="peers-mesh-")
    ports = {n: free_port() for n in NAMES}
    nodes = [Node(programs[c], n, ports, d) for n, c in zip(NAMES, mix)]
    written, down, stop = {}, set(), threading.Event()

    def writer(at):
        rng = random.Random(at)
        value = 0
        while not stop.is_set():
            if at in down:
                time.sleep(0.05)
                continue
            batch = []
            for _ in range(20):
                value += 1
                key = f"{NAMES[at]}{rng.randrange(3000)}"
                batch.append((key, value))
            try:
                nodes[at].cli(";".join(f"set table t key {k} data.gpc0 {v}" for k, v in batch))
                written.update({k: str(v) for k, v in batch})
            except OSError:
                pass
            time.sleep(0.02)

    try:
        time.sleep(1)
        threads = [threading.Thread(target=writer, args=(at,)) for at in range(5)]
        for t in threads:
            t.start()
        time.sleep(seconds / 3)
        if kill:
            down.add(4)
            time.sleep(0.3)
            nodes[4].kill()
            time.sleep(seconds / 3)
            # What it wrote is learnt back from the others.
            nodes[4].start()
            time.sleep(7)
            down.discard(4)
        else:
            time.sleep(seconds / 3)
        time.sleep(seconds / 3)
        stop.set()
        for t in threads:
            t.join()
        tables, deadline = [], time.time() + 25
        while time.time() < deadline:
            time.sleep(1)
            tables = [node.table() for node in nodes]
            if all(t == written for t in tables):
                break
        print(f"{mix}: {len(written)} keys written")
        for name, table in zip(NAMES, tables):
            missing = [k for k in written if k not in table]
            wrong = [k for k in written if k in table and table[k] != written[k]]
            by = lambda keys: {n: sum(k[0] == n for k in keys) for n in NAMES if any(k[0] == n for k in keys)}
            print(f"  {name}: {len(table)} entries, missing {by(missing)}, wrong {by(wrong)}")
        for name, node in zip(NAMES, nodes):
            if node.proc.poll() is not None:
                print(f"  {name} ended", open(f"{d}/{name}.log").read()[-2000:])
            peers = node.cli("show peers p")
            errors = sum(map(int, re.findall(r"proto_err=(\d+)", peers)))
            beats = sum(map(int, re.findall(r"no_hbt=(\d+)", peers)))
            status = sorted(set(re.findall(r"last_status=(\w+)", peers)))
            print(f"  {name}: proto_err={errors} no_hbt={beats} {status}")
    finally:
        stop.set()
        for node in nodes:
            node.kill()
        shutil.rmtree(d, ignore_errors=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("--seconds", type=float, default=30)
    a.add_argument("--mix", default="CCCCC,RRRRR,CRCRC")
    a.add_argument("--no-kill", action="store_true")
    args = a.parse_args()
    programs = {"C": os.path.abspath(args.reference), "R": os.path.abspath(args.ours)}
    for mix in args.mix.split(","):
        run(mix, programs, args.seconds, not args.no_kill)


if __name__ == "__main__":
    main()
