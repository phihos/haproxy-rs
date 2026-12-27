#!/usr/bin/env python3
"""Damaged PEM as payloads of `set ssl cert`, `ca-file` and `crl-file`, each
committed, through both binaries until the time is up.
A difference counts if processes which did nothing else show it too.

    python3 -B ssl_fuzz.py <reference dir> <our haproxy> [seed [seconds [limit]]]

The damage is that of compare-certificates/scripts/fuzz_pem.py."""

import ast
import os
import random
import re
import sys
import time
from pathlib import Path

import cli_compare
from ssl_cases import SSL_CONFIG, files

source = Path(__file__).resolve().parents[2] / "compare-certificates/scripts/fuzz_pem.py"
wanted = ("KINDS", "BODIES", "LINES", "mutate")
tree = ast.parse(source.read_text())
tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in wanted
             or isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in wanted]
damage = {"random": random}
exec(compile(tree, str(source), "exec"), damage)

reference, ours = sys.argv[1] + "/haproxy", os.path.abspath(sys.argv[2])
seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
seconds = int(sys.argv[4]) if len(sys.argv) > 4 else 60
# How many differences end the run.
limit = int(sys.argv[5]) if len(sys.argv) > 5 else 8
content = files()
damage["SEEDS"] = [content[n].encode() for n in ("a.pem", "d.pem", "b.pem", "root.crt", "empty.crl", "c.key")]

TARGETS = [("cert", "a.pem", ""), ("cert", "a.pem", ".key"), ("cert", "a.pem", ".issuer"),
           ("ca-file", "root.crt", ""), ("crl-file", "c.crl", "")]


def start():
    """A process of each binary."""
    runs = []
    for binary in (reference, ours):
        fe, li = cli_compare.free_ports(2)
        runs.append(cli_compare.Run(binary, dict(fe=fe, li=li, s1=1), 16384, SSL_CONFIG))
    for run in runs:
        run.talk("adm", [b"new ssl crl-file " + run.dir.encode() + b"/c.crl\n"])
    return runs


def answer(run, command):
    out = run.talk("adm", [command.replace(b"{dir}", run.dir.encode())]).decode("latin1")
    return out.replace(run.dir, "DIR")


def alone(commands):
    """Whether new processes differ too. What OpenSSL says of a damaged PEM
    block depends on what the process did before (its queue of errors)."""
    fresh = start()
    try:
        for command in commands:
            theirs, mine = (answer(run, command) for run in fresh)
            if theirs != mine:
                return theirs, mine
        return None
    finally:
        for run in fresh:
            run.stop()


runs = start()

r = random.Random(seed)
end = time.time() + seconds
cases = differ = history = 0
try:
    while time.time() < end and differ < limit:
        cases += 1
        kind, name, suffix = r.choice(TARGETS)
        body = damage["mutate"](r.choice(damage["SEEDS"]), r)
        # An empty line ends a payload.
        body = b"\n".join(line for line in body.split(b"\n") if line)
        path = b"{dir}/" + name.encode()
        commands = [b"set ssl %s %s%s <<\n%s\n\n" % (kind.encode(), path, suffix.encode(), body),
                    b"commit ssl %s %s\n" % (kind.encode(), path),
                    b"abort ssl %s %s\n" % (kind.encode(), path)]
        for command in commands:
            theirs, mine = (answer(run, command) for run in runs)
            if theirs != mine:
                confirmed = alone(commands)
                if confirmed is None:
                    history += 1
                    for run in runs:
                        answer(run, commands[2])
                    break
                theirs, mine = confirmed
                differ += 1
                print(f"--- seed {seed} case {cases} {kind}{suffix}: {command[:60]!r}\n{body!r}")
                print(f"reference: {theirs!r}\nours: {mine!r}")
                for run in runs:
                    answer(run, commands[2])
                break
    print(f"seed {seed}: {cases} cases, {differ} differ, {history} more only in the long-lived processes")
finally:
    for run in runs:
        run.stop()
