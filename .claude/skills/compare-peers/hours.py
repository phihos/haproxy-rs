#!/usr/bin/env python3
"""Memory and entries of peers under a long load: two nodes of one program with
many tables, written all the time, one of them killed and started again now and
then, and a peer which comes, asks for a lesson and leaves or stalls. Prints
VmRSS (kB) and the entries of both nodes, C and ours under the same load.

  hours.py <reference haproxy> <our haproxy> [--minutes N] [--tables N] [--rate KEYS_PER_SECOND]
"""
import argparse, os, random, shutil, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hostile import frame, hello, number  # noqa: E402
from peers import cli, free_port  # noqa: E402


def rss(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


class Pair:
    def __init__(self, program, tables):
        self.program, self.tables = program, tables
        self.d = tempfile.mkdtemp(prefix="peers-hours-")
        self.ports = {n: free_port() for n in ("A", "B", "X")}
        self.procs = {}
        for name in "AB":
            text = (f"global\n  stats socket {self.d}/{name}.s level admin\n  nbthread 2\n"
                    "defaults\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n"
                    "peers p\n" + "".join(f"  peer {n} 127.0.0.1:{p}\n" for n, p in self.ports.items()))
            for i in range(tables):
                text += (f"backend t{i}\n  stick-table type string len 32 size 3k expire {20 + i}s "
                         "store gpc0,conn_cnt,server_key,http_req_rate(10s) peers p\n")
            with open(f"{self.d}/{name}.cfg", "w") as f:
                f.write(text)
            self.start(name)

    def start(self, name):
        if os.path.exists(f"{self.d}/{name}.s"):
            os.unlink(f"{self.d}/{name}.s")
        self.procs[name] = subprocess.Popen([self.program, "-db", "-L", name, "-f", f"{self.d}/{name}.cfg"],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def command(self, name, text):
        try:
            return cli(f"{self.d}/{name}.s", text)
        except OSError:
            return ""

    def used(self, name):
        text = self.command(name, "show table")
        return sum(int(line.rsplit("used:", 1)[1]) for line in text.splitlines() if "used:" in line)

    def stranger(self, rng):
        """X connects, learns for a while and goes: closes, resets or stalls."""
        try:
            s = socket.create_connection(("127.0.0.1", self.ports["A"]), 2)
            s.settimeout(1)
            s.sendall(hello(peer=b"X 7 1") + b"\0\0")
            how = rng.randrange(3)
            if how == 0:
                s.recv(100000)
                s.close()
            elif how == 1:
                time.sleep(0.05)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                s.close()
            else:
                time.sleep(8)
                s.close()
        except OSError:
            pass

    def stop(self):
        for p in self.procs.values():
            p.kill()
            p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("--minutes", type=float, default=15)
    a.add_argument("--tables", type=int, default=30)
    a.add_argument("--rate", type=int, default=600)
    args = a.parse_args()
    pairs = {"C": Pair(os.path.abspath(args.reference), args.tables),
             "R": Pair(os.path.abspath(args.ours), args.tables)}
    rng = random.Random(1)
    start = time.time()
    last_report = last_kill = last_stranger = 0
    keys = 0
    try:
        time.sleep(1)
        while (now := time.time() - start) < args.minutes * 60:
            batch = []
            for _ in range(args.rate // 5):
                keys += 1
                table, key = rng.randrange(args.tables), f"k{rng.randrange(100000)}"
                batch.append(f"set table t{table} key {key} data.gpc0 {keys % 1000} data.conn_cnt 1 "
                             f"data.server_key srv{rng.randrange(300)}")
            to = rng.choice("AAAB")
            for pair in pairs.values():
                for at in range(0, len(batch), 40):
                    pair.command(to, ";".join(batch[at:at + 40]))
            if now - last_stranger > 3:
                last_stranger = now
                seed = rng.randrange(1 << 30)
                for pair in pairs.values():
                    threading.Thread(target=pair.stranger, args=(random.Random(seed),), daemon=True).start()
            if now - last_kill > 90:
                last_kill = now
                for pair in pairs.values():
                    pair.procs["B"].kill()
                    pair.procs["B"].wait()
                    pair.start("B")
            if now - last_report > 45:
                last_report = now
                row = [f"{now:5.0f}s"]
                for letter, pair in pairs.items():
                    for name in "AB":
                        row.append(f"{letter}{name} rss={rss(pair.procs[name].pid)} used={pair.used(name)}")
                print(" ".join(row), flush=True)
            time.sleep(0.2)
    finally:
        for pair in pairs.values():
            pair.stop()


if __name__ == "__main__":
    main()
