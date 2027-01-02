#!/usr/bin/env python3
"""Random steps over the idle pools with connections of many keys: which server connection each request gets,
which ones the proxy closes and when (purge, `pool-max-conn`, `pool-low-conn`), on the reference and ours.

    python3 -B reuse_random.py SEED N [OURS] [-v]

The path is the key (`pool-conn-name path`). Server, clients and comparison are those of reuse.py; one thread.
A case of which the reference runs differ among themselves is timing: run with OURS as the reference to see.
"""
import random
import sys
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reuse


def case(seed):
    r = random.Random(seed)
    keys = r.choice([1, 2, 3, 5, 9, 30])
    clients = "abcdefghij"[: r.choice([2, 4, 10])]
    delay = r.choice([None, None, None, 0, 500])
    lines = [f"http-reuse {r.choice(['safe', 'aggressive', 'always', 'always'])}"]
    options = ["pool-conn-name path"]
    if r.random() < 0.3:
        options.append(f"pool-max-conn {r.choice([1, 2, 4, 8])}")
    if r.random() < 0.3:
        options.append(f"pool-low-conn {r.choice([1, 3, 10, 50])}")
    if delay is not None:
        options.append(f"pool-purge-delay {delay}")

    def path():
        k = r.randrange(keys)
        kind = r.random()
        if kind < 0.04:
            return f"/bye{k}"
        if kind < 0.07:
            return "/die"
        return f"/k{k}"

    steps = []
    for _ in range(r.randint(10, 50)):
        x = r.random()
        if x < 0.62:
            steps.append(("req", r.choice(clients), path()))
        elif x < 0.80:
            # Several connections of one key at once, whose answers are slow: a key of their own.
            k = r.randrange(keys)
            who = r.sample(clients, r.randint(2, len(clients)))
            steps.append(("burst", who, f"/slow{r.choice([500, 700])}-{k}"))
        elif x < 0.85:
            steps.append(("stat",))
        elif x < 0.90:
            steps.append(("close", r.choice(clients)))
        elif x < 0.93 and delay == 500:
            # Looked at half a period after a purge is due.
            steps += [("sleep", 1.25), ("stat",)]
        else:
            steps.append(("req", r.choice(clients), path()))
    steps.append(("stat",))
    # A client which is closed must exist.
    known, made = [], set()
    for step in steps:
        if step[0] == "req":
            made.add(step[1])
        elif step[0] == "burst":
            made.update(step[1])
        elif step[0] == "close":
            if step[1] not in made:
                continue
            made.discard(step[1])
        known.append(step)
    return (f"seed-{seed}", [], lines, " ".join(options), known)


def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    seed, count = int(args[0]), int(args[1])
    ours = args[2] if len(args) > 2 else os.path.join(reuse.ROOT, "target/debug/haproxy")
    theirs = reuse.reference()
    cases = [case(seed * 100000 + i) for i in range(count)]
    with ThreadPoolExecutor(int(os.environ.get("WORKERS", "3"))) as pool:
        results = list(pool.map(lambda c: (c, reuse.run(theirs, c), reuse.run(ours, c)), cases))
    failed = 0
    for c, expected, got in results:
        if expected != got:
            failed += 1
            print("DIFFERENT", c[0], c[2], c[3])
            if "-v" in sys.argv:
                for i in range(max(len(expected), len(got))):
                    a = expected[i] if i < len(expected) else ""
                    b = got[i] if i < len(got) else ""
                    print("   " if a == b else "  C", a)
                    if a != b:
                        print("  R", b)
    print(f"{count - failed} of {count} the same")
    return failed != 0


if __name__ == "__main__":
    sys.exit(main())
