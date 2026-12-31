#!/usr/bin/env python3
"""How long a newcomer takes to learn a table from a peer, for every pairing.

  speed.py <reference haproxy> <our haproxy> [--entries N] [--runs N] [--only CC,RR] [--nbthread N] [--shuffle]

The teacher (first letter) is filled once; the learner (second letter) is
started again for each run. The time runs from the learner's first entry to
its last. Use release builds, and say what else ran.
"""
import argparse, os, random, re, shutil, socket, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peers import cli, free_port  # noqa: E402


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("--entries", type=int, default=100000)
    a.add_argument("--runs", type=int, default=5)
    a.add_argument("--only", default="CC,RR,CR,RC")
    a.add_argument("--nbthread", type=int, default=2)
    a.add_argument("--shuffle", action="store_true", help="keys reach the teacher in no order")
    args = a.parse_args()
    programs = {"C": os.path.abspath(args.reference), "R": os.path.abspath(args.ours)}
    for pair in args.only.split(","):
        d = tempfile.mkdtemp(prefix="peers-speed-")
        ports = {"A": free_port(), "B": free_port()}
        procs = {}

        def start(name, letter):
            text = (f"global\n  stats socket {d}/{name}.s level admin\n  nbthread {args.nbthread}\n"
                    "defaults\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n"
                    "peers p\n" + "".join(f"  peer {n} 127.0.0.1:{p}\n" for n, p in ports.items()) +
                    f"backend t\n  stick-table type string len 32 size {max(args.entries, 200_000)} expire 1h "
                    "store gpc0,conn_cnt,http_req_rate(10s) peers p\n")
            with open(f"{d}/{name}.cfg", "w") as f:
                f.write(text)
            if os.path.exists(f"{d}/{name}.s"):
                os.unlink(f"{d}/{name}.s")
            procs[name] = subprocess.Popen([programs[letter], "-db", "-L", name, "-f", f"{d}/{name}.cfg"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(250):
                if os.path.exists(f"{d}/{name}.s"):
                    break
                time.sleep(0.02)

        def cpu(name):
            """The seconds of processor time it has had."""
            with open(f"/proc/{procs[name].pid}/stat") as f:
                fields = f.read().rsplit(") ", 1)[1].split()
            return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

        def used(name):
            found = re.search(r"used:(\d+)", cli(f"{d}/{name}.s", "show table"))
            return int(found[1]) if found else 0

        try:
            start("A", pair[0])
            order = list(range(args.entries))
            if args.shuffle:
                random.Random(1).shuffle(order)
            for first in range(0, args.entries, 200):
                cli(f"{d}/A.s", ";".join(f"set table t key key-{i:08d} data.gpc0 {i % 1000} data.conn_cnt 3"
                                         for i in order[first:first + 200]))
            assert used("A") == args.entries, used("A")
            # It teaches in full only once its own resync is over.
            time.sleep(11)
            times, learning, teaching = [], [], []
            for _ in range(args.runs):
                before = cpu("A")
                start("B", pair[1])
                began = None
                deadline = time.time() + 30
                while time.time() < deadline:
                    n, now = used("B"), time.time()
                    if n and began is None:
                        began = now
                    if n >= args.entries:
                        break
                    time.sleep(0.005)
                times.append(now - began if began else None)
                learning.append(cpu("B"))
                teaching.append(cpu("A") - before)
                procs["B"].kill()
                procs["B"].wait()
                time.sleep(0.5)
            good = sorted(t for t in times if t is not None)
            print(f"{pair}: median {good[len(good) // 2]:.3f} s, {good[0]:.3f}..{good[-1]:.3f}, "
                  f"cpu {sorted(teaching)[len(teaching) // 2]:.2f} s to teach, {sorted(learning)[len(learning) // 2]:.2f} s "
                  f"to learn, load {os.getloadavg()[0]:.1f}; over 1 s (sent again): "
                  f"{sum(t >= 1 for t in good)} of {len(times)}, never {len(times) - len(good)}", flush=True)
        finally:
            for p in procs.values():
                p.kill()
                p.wait()
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
