#!/usr/bin/env python3
"""A process replaced with -sf or -st by another of the same local peer: which
entries the new one has, and how long the old one lives, for every pairing.

  reload.py <reference haproxy> <our haproxy> [--entries N] [--remote] [--hard]

--remote adds a second peer which stays, --hard uses -st.
"""
import argparse, os, re, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import peers


def main():
    a = argparse.ArgumentParser()
    a.add_argument("ref")
    a.add_argument("ours")
    a.add_argument("--entries", type=int, default=1000)
    a.add_argument("--remote", action="store_true")
    a.add_argument("--hard", action="store_true")
    a.add_argument("--only")
    args = a.parse_args()
    binaries = {"C": os.path.abspath(args.ref), "R": os.path.abspath(args.ours)}
    for pair in (args.only.split(",") if args.only else ["CC", "CR", "RC", "RR"]):
        d = tempfile.mkdtemp(prefix="reload-")
        la, lb = peers.free_port(), peers.free_port()
        procs = []

        def start(name, letter, extra=(), sock=None, listen=None, other=None, port=None):
            sock = sock or f"{d}/{name}.sock"
            with open(f"{d}/{name}.cfg", "w") as f:
                text = peers.config(name, sock, listen, other, port, False)
                if not args.remote and name == "A":
                    text = text.replace(f"  peer {other} 127.0.0.1:{port}\n", "")
                f.write(text)
            log = open(f"{d}/{name}-{len(procs)}.log", "w")
            p = subprocess.Popen([binaries[letter], "-db", "-L", name, "-f", f"{d}/{name}.cfg", *extra],
                                 stdout=log, stderr=log)
            procs.append(p)
            return p

        try:
            if args.remote:
                start("B", "C", listen=lb, other="A", port=la)
            old = start("A", pair[0], sock=f"{d}/old.sock", listen=la, other="B", port=lb)
            # Until it has learnt its tables itself, which it must have to teach.
            time.sleep(12 if args.remote else 1)
            for i in range(args.entries):
                peers.cli(f"{d}/old.sock", f"set table str key k{i} data.gpc0 {i + 1} data.conn_cnt 2")
            peers.cli(f"{d}/old.sock", "set table int key 7 data.gpt[1] 9 data.gpc_rate[0] 5")
            began = time.time()
            new = start("A", pair[1], ["-st" if args.hard else "-sf", str(old.pid)],
                        sock=f"{d}/new.sock", listen=la, other="B", port=lb)
            try:
                old.wait(12)
                lived = f"{time.time() - began:.0f}s"
            except subprocess.TimeoutExpired:
                lived = "more than 12s"
            time.sleep(0.5)
            got = peers.table(f"{d}/new.sock", "str")
            ok = sum(1 for k, v in got.items() if f"gpc0={int(k[1:]) + 1} " in v)
            array = peers.table(f"{d}/new.sock", "int").get("7", "")
            print(f"{pair}: old lived {lived}, exit {old.poll()}; new has {len(got)} entries, {ok} right;"
                  f" array {'gpt1=9' in array}")
        finally:
            for p in procs:
                p.kill()


if __name__ == "__main__":
    main()
