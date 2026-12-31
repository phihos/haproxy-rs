#!/usr/bin/env python3
"""Random sequences of map and ACL commands, with requests whose rules change
and look up the same entries, sent to the reference and to ours; stops at the
first answer that differs.

    python3 -B maps_random.py <reference dir> <our haproxy> [seed [seconds]]

The configuration is cli_compare.py's MAPS_CONFIG. An entry is named by its
place in a listing, since its address is not the same on both sides."""

import json
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cli_compare as c

KEYS = ["k1", "k2", "/x", "/x/y", "a", "B", "1", "7", "10.1.2.3", "10.0.0.0/8", "::1", "::ffff:10.0.0.1", "zz", ".php",
        "^/a(.*)", "3:9", "100", "1.0.0.9", "a\\ b", ""]
# Few keys, so that a file has many entries of each: what deleting by key and clearing a version do with them.
if os.environ.get("DUPLICATES"):
    KEYS = ["k1", "a", "B", "/x", "10.0.0.0/8"]
VALUES = ["v", "12", "-5", "zz", "v\\ w", "x.example", "1.2.3.4", "007", ""]
MAPS = ["{dir}/a.map", "virt@int", "virt@reg", "virt@end", "{dir}/ip.map", "{dir}/b.map", "#2", "nope"]
ACLS = ["{dir}/a.acl", "virt@ins", "virt@found", "virt@flag", "{dir}/b.map", "#2", "#0", "nope"]
QUERIES = ["k1", "k2", "/x", "a", "B", "1", "7", "10.1.2.3", "::1", "/i.php", "/ab", "zz", "200"]


def generate(rng):
    """One step: ("cli", text), ("ref", map, entry, text) or ("http", path)."""
    is_map = rng.random() < 0.65
    kind = "map" if is_map else "acl"
    name = rng.choice(MAPS if is_map else ACLS)
    key = rng.choice(KEYS) if rng.random() < 0.85 else rng.choice(QUERIES)
    value = rng.choice(VALUES)
    version = f"@{rng.randrange(0, 5)} " if rng.random() < 0.25 else ""
    what = rng.choices(
        ["add", "payload", "del", "set", "get", "show", "list", "prepare", "commit", "clear", "ref", "http"],
        [14, 6, 8, 8, 8, 14, 5, 6, 6, 3, 8, 14],
    )[0]
    if what == "add":
        pair = f"{key} {value}" if is_map else key
        return ("cli", f"add {kind} {version}{name} {pair}\n")
    if what == "payload":
        lines = []
        for _ in range(rng.randrange(0, 6)):
            k = rng.choice(KEYS).replace("\\ ", " ")
            lines.append(k + (" " + rng.choice(VALUES) if rng.random() < 0.9 else ""))
        extra = "" if is_map else " x"
        return ("cli", f"add {kind} {version}{name}{extra} <<\n" + "".join(l + "\n" for l in lines if l) + "\n")
    if what == "del":
        return ("cli", f"del {kind} {name} {key}\n")
    if what == "set":
        return ("cli", f"set map {rng.choice(MAPS)} {key} {value}\n")
    if what == "get":
        return ("cli", f"get {kind} {name} {rng.choice(QUERIES)}\n")
    if what == "show":
        return ("cli", f"show {kind} {version}{name}\n")
    if what == "list":
        return ("cli", f"show {kind}\n")
    if what == "prepare":
        return ("cli", f"prepare {kind} {name}\n")
    if what == "commit":
        return ("cli", f"commit {kind} @{rng.randrange(0, 6)} {name}\n")
    if what == "clear":
        return ("cli", f"clear {kind} {version}{name}\n")
    if what == "ref":
        # There is no `set acl`.
        verb = rng.choice(["del", "set"]) if is_map else "del"
        other = name if rng.random() < 0.8 else rng.choice(MAPS if is_map else ACLS)
        tail = f" {value}" if verb == "set" else ""
        return ("ref", f"show {kind} {version}{name}\n", rng.randrange(0, 8), f"{verb} {kind} {other} {{}}{tail}\n")
    query = rng.choice(QUERIES).replace(":", "%3a")
    params = [f"q={query}", f"ip={query}", f"n={rng.choice(['1', '4', '200'])}"]
    for names in (["add"], ["del"], ["k", "v"], ["unk"], ["ik", "iv"]):
        if rng.random() < 0.15:
            values = [rng.choice(KEYS[:14]), rng.choice(VALUES)]
            params += [f"{n}={v.replace(chr(92) + ' ', '%20').replace(':', '%3a')}" for n, v in zip(names, values)]
    path = rng.choice(["/x", "/y", "/x/y", "/by/id", "/b"])
    return ("http", f"{path}?{'&'.join(params)}")


def apply(run, step):
    if step[0] == "http":
        request = f"GET {step[1]} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"
        data = b""
        with c.socket.create_connection(("127.0.0.1", run.ports["fe"]), 5) as s:
            s.sendall(request.encode())
            while more := s.recv(65536):
                data += more
        return data.decode("latin1")
    sent = step[-1]
    if step[0] == "ref":
        listing = run.talk("adm", [step[1].replace("{dir}", run.dir).encode()])
        found = re.findall(rb"(?m)^(0x[0-9a-f]+) ", listing)
        named = found[step[2]].decode() if step[2] < len(found) else "0x1"
        sent = sent.replace("{}", "#" + named)
    out = run.talk("adm", [sent.replace("{dir}", run.dir).encode()])
    out = c.mask(out, run, {})
    return out


def report(seed, cases, changed, differ, runs):
    if cases:
        # The point: the reference changed an entry.
        print("SAMPLE " + json.dumps({"cases": [seed], "reached": [seed] if changed else [], "differ": differ,
                                      "crashed": [seed] if runs and (runs[0].process.poll() or 0) < 0 else []}))


def main():
    reference, ours = sys.argv[1] + "/haproxy", os.path.abspath(sys.argv[2])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    seconds = float(sys.argv[4]) if len(sys.argv) > 4 else 50
    end, total, rounds = time.time() + seconds, 0, 0
    server = c.backend()
    # One case of a sample: one round.
    cases = int(os.environ.get("ROUNDS", "0"))
    changed = 0
    while rounds < cases if cases else time.time() < end:
        rng = random.Random(f"{seed}/{rounds}")
        # A port each: both would take connections on a shared one.
        runs = [c.Run(b, dict(fe=fe, s1=server), 16384, c.MAPS_CONFIG)
                for b, fe in zip((reference, ours), c.free_ports(2))]
        done = []
        try:
            for _ in range(250):
                step = generate(rng)
                done.append(step)
                theirs, mine = (apply(run, step) for run in runs)
                total += 1
                if step[0] == "cli" and step[1].split()[0] in ("add", "del", "set", "commit", "clear") and not theirs.strip():
                    changed += 1
                if theirs != mine:
                    print(f"seed {seed}/{rounds}, step {len(done)} differs: {step!r}")
                    for earlier in done[-int(os.environ.get("HISTORY", 30)):]:
                        print("   ", repr(earlier)[:160])
                    print("--- reference", theirs[-1500:], "--- ours", mine[-1500:], sep="\n")
                    report(seed, cases, changed, [seed], runs)
                    return 1
        finally:
            for run in runs:
                run.stop()
        rounds += 1
    print(f"seed {seed}: {total} steps in {rounds} rounds, no difference")
    report(seed, cases, changed, [], [])
    return 0


sys.exit(main())
