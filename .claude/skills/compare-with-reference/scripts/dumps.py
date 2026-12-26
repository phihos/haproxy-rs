#!/usr/bin/env python3
"""Compare the dumps: -dK of one configuration line by line, and -dC with several keys over many files.

usage: dumps.py <reference haproxy> <our haproxy> [configuration ...]
"""
import concurrent.futures
import os
import subprocess
import sys

KEYS = ("", "1", "9999,line")


def run(binary, args, path):
    # Both are started in the file's directory, so that relative file names work.
    try:
        done = subprocess.run([binary, *args, "-c", "-f", path], capture_output=True, timeout=10,
                              cwd=os.path.dirname(path) or ".")
    except subprocess.TimeoutExpired:
        return None
    return done.returncode, done.stdout


def keywords(binary):
    """The -dKall lines, each with the heading of its list."""
    done = subprocess.run([binary, "-dKall", "-q", "-c", "-f", "/dev/null"], capture_output=True, timeout=10, text=True)
    section, lines = "", []
    for line in done.stdout.splitlines():
        if line.startswith("# List of"):
            section = line.split()[-2]
        lines.append(f"{section}: {line}")
    return lines


def main():
    reference, ours = (os.path.abspath(p) for p in sys.argv[1:3])
    theirs, mine = keywords(reference), keywords(ours)
    missing = [line for line in theirs if line not in set(mine)]
    print(f"-dK: {len(missing)} lines of the reference are missing")
    for line in missing:
        print("  ", " ".join(line.split()))
    # What is left must be in the reference's order, byte for byte.
    rest = iter(theirs)
    for line in mine:
        if line not in rest:
            print("-dK: not in the reference, or out of order:", repr(line))
            break
    cases = [(os.path.abspath(f), key) for f in sys.argv[3:] for key in KEYS]

    def differs(case):
        path, key = case
        expected = run(reference, ["-dC" + key], path)
        return expected is not None and expected != run(ours, ["-dC" + key], path)

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        bad = [case for case, b in zip(cases, pool.map(differs, cases)) if b]
    print(f"-dC: {len(bad)} of {len(cases)} cases differ")
    for path, key in bad[:20]:
        print(f"   -dC{key} {path}")


if __name__ == "__main__":
    main()
