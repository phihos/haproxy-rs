#!/usr/bin/env python3
"""What a peer can make the reference and ours hold: each way of behaving for
some seconds, and the growth of the resident memory of each.

  leak.py <reference haproxy> <our haproxy> [--seconds S] [--only reconnect]
"""
import argparse, os, random, resource, socket, sys, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hostile import Instance, case, hello, lessons  # noqa: E402

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))


def memory(instance):
    for line in open(f"/proc/{instance.proc.pid}/status"):
        if line.startswith("VmRSS"):
            return int(line.split()[1])


def connect(instance):
    s = socket.create_connection(("127.0.0.1", instance.port), 2)
    s.settimeout(2)
    return s


def drain(s, wait):
    s.settimeout(wait)
    try:
        while s.recv(65536):
            pass
    except OSError:
        pass


def reconnect(instance, corpus, rng):
    """Connects, says hello and something, and goes."""
    with connect(instance) as s:
        s.sendall(hello() + b"\0\0")
        if rng.random() < 0.5:
            drain(s, 0.005)


def damaged(instance, corpus, rng):
    with connect(instance) as s:
        s.sendall(case(corpus, rng))
        drain(s, 0.01)


def abandoned(instance, corpus, rng):
    """Cut hellos and resets."""
    s = connect(instance)
    s.sendall(hello()[:rng.randrange(1, 20)])
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
    s.close()


def deaf(instance, corpus, rng):
    """Asks for the lesson over and over and reads nothing."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    s.connect(("127.0.0.1", instance.port))
    s.settimeout(0.5)
    end = time.time() + 7
    try:
        s.sendall(hello())
        while time.time() < end:
            s.sendall(b"\0\0" * 200)
            time.sleep(0.05)
    except OSError:
        pass
    s.close()


def flood(instance, corpus, rng):
    """One session which sends lessons without end."""
    with connect(instance) as s:
        s.sendall(hello())
        whole = b"".join(bytes([k, w]) + (b"" if b is None else bytes([len(b)]) + b)
                         for k, w, b in corpus if b is None or len(b) < 240)
        end = time.time() + 2
        while time.time() < end:
            s.sendall(whole * 20)
            s.setblocking(False)
            try:
                s.recv(65536)
            except OSError:
                pass
            s.setblocking(True)


def held(instance, corpus, rng):
    """Many connections which say part of a hello and wait."""
    open_ones = []
    try:
        for _ in range(40):
            s = connect(instance)
            s.sendall(hello()[:rng.randrange(0, 15)])
            open_ones.append(s)
        time.sleep(1)
    except OSError:
        pass
    for s in open_ones:
        s.close()


WAYS = {f.__name__: f for f in (reconnect, damaged, abandoned, deaf, flood, held)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference")
    ap.add_argument("ours")
    ap.add_argument("--seconds", type=float, default=15)
    ap.add_argument("--only")
    args = ap.parse_args()
    reference, ours = os.path.abspath(args.reference), os.path.abspath(args.ours)
    corpus = lessons(reference)
    for name, way in WAYS.items():
        if args.only and name not in args.only.split(","):
            continue
        row = []
        for program in (reference, ours):
            instance = Instance(program)
            try:
                time.sleep(0.3)
                for i in range(50):
                    instance.cli(f"set table str key k{i} data.gpc0 {i}")
                rng = random.Random(1)
                before, count = memory(instance), 0
                end = time.time() + args.seconds
                failed = 0
                while time.time() < end:
                    try:
                        way(instance, corpus, rng)
                        count += 1
                    except OSError:
                        failed += 1
                        time.sleep(0.05)
                time.sleep(1)
                if not instance.alive():
                    sys.exit(f"{program} ended: {open(instance.d + '/log').read()[-2000:]}")
                alive = b""
                with connect(instance) as s:
                    s.sendall(hello())
                    alive = s.recv(4)
                row.append(f"{count} times ({failed} refused), {before}->{memory(instance)} kB, then {alive!r}")
            finally:
                instance.stop()
        print(f"{name}:\n  C {row[0]}\n  R {row[1]}", flush=True)


if __name__ == "__main__":
    main()
