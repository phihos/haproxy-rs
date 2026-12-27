#!/usr/bin/env python3
"""Requests counted in stick tables while peers keep two nodes alike: many
connections send requests with a key to node A, and in the end both nodes must
hold exactly the number of requests of every key.

  load.py <reference haproxy> <our haproxy> [--seconds S] [--connections N] [--keys N]
"""
import argparse, os, random, re, shutil, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peers import cli, free_port  # noqa: E402


def run(program, args):
    d = tempfile.mkdtemp(prefix="peers-load-")
    ports = {"A": free_port(), "B": free_port()}
    front = free_port()
    procs = {}
    try:
        for name in "AB":
            text = (f"global\n  stats socket {d}/{name}.s level admin\n  nbthread 4\n"
                    "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 1s\n"
                    "peers p\n" + "".join(f"  peer {n} 127.0.0.1:{p}\n" for n, p in ports.items()) +
                    "backend t\n  stick-table type string len 32 size 100k expire 1h store http_req_cnt peers p\n")
            if name == "A":
                text += (f"frontend f\n  bind 127.0.0.1:{front}\n  http-request track-sc0 req.hdr(x-key) table t\n"
                         "  http-request return status 200\n")
            with open(f"{d}/{name}.cfg", "w") as f:
                f.write(text)
            procs[name] = subprocess.Popen([program, "-db", "-L", name, "-f", f"{d}/{name}.cfg"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Nothing is pushed to a peer before the start-up resync is over.
        time.sleep(6)
        sent = [dict() for _ in range(args.connections)]
        stop = time.time() + args.seconds
        errors = []

        def client(i):
            rng = random.Random(i)
            try:
                s = socket.create_connection(("127.0.0.1", front), 5)
                s.settimeout(10)
                buf = b""
                while time.time() < stop:
                    keys = [f"k{rng.randrange(args.keys)}" for _ in range(8)]
                    s.sendall("".join(f"GET / HTTP/1.1\r\nhost: a\r\nx-key: {k}\r\n\r\n" for k in keys).encode())
                    for k in keys:
                        while b"\r\n\r\n" not in buf:
                            x = s.recv(65536)
                            assert x, "closed"
                            buf += x
                        head, buf = buf.split(b"\r\n\r\n", 1)
                        assert head.startswith(b"HTTP/1.1 200"), head[:40]
                        sent[i][k] = sent[i].get(k, 0) + 1
            except (OSError, AssertionError) as e:
                errors.append(str(e))

        threads = [threading.Thread(target=client, args=(i,)) for i in range(args.connections)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total = {}
        for one in sent:
            for k, n in one.items():
                total[k] = total.get(k, 0) + n

        def held(name):
            text = cli(f"{d}/{name}.s", "show table t")
            return {k: int(n) for k, n in re.findall(r"key=(\S+) .*?http_req_cnt=(\d+)", text)}

        wrong = {}
        for name in "AB":
            for _ in range(100):
                got = held(name)
                if got == total:
                    break
                time.sleep(0.1)
            wrong[name] = sum(got.get(k) != n for k, n in total.items())
        print(f"{sum(total.values())} requests, {len(total)} keys, {len(errors)} connections failed {errors[:2]}; "
              f"keys wrong: A {wrong['A']}, B {wrong['B']}")
    finally:
        for p in procs.values():
            p.kill()
            p.wait()
        shutil.rmtree(d, ignore_errors=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("reference")
    a.add_argument("ours")
    a.add_argument("--seconds", type=float, default=20)
    a.add_argument("--connections", type=int, default=50)
    a.add_argument("--keys", type=int, default=2000)
    args = a.parse_args()
    for name, program in (("C", args.reference), ("R", args.ours)):
        print(name, end=": ", flush=True)
        run(os.path.abspath(program), args)


if __name__ == "__main__":
    main()
