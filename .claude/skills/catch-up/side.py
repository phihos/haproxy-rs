#!/usr/bin/env python3
"""Runs comparisons side by side which do not depend on each other: seeds, the reference against itself, the old build, the new one.

    side.py [-j 4] [-t 120] [-n 3] DIR LABEL='COMMAND' ...

Each command is a line of shell and writes to DIR/LABEL.txt; the last N lines of each are printed with its time. Such scripts mostly
wait: three runs of random_h2_ends.py took 32 s so, 94 s in turn, with the same results. Commands whose script has a port of its own
written down take turns, unless BASE= is given. `-t` ends a command with everything it started. Exit status 1 if one ran out of time.
"""
import argparse
import os
import re
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FIXED = re.compile(r'(?:port|base)\w* *= *(?:int\()?(?:os\.environ\.get\([^)]*)?"?[1-6]\d{3,4}\b|127\.0\.0\.1:[1-9]\d{3,4}\b', re.I)
turns = threading.Lock()


def fixed(command):
    if re.search(r"\bBASE=", command):
        return False
    # The scripts, and the modules beside them which they import.
    left = [Path(w) for w in command.split() if w.endswith((".py", ".sh"))]
    seen = set()
    while left:
        script = left.pop()
        if script in seen or not script.is_file():
            continue
        seen.add(script)
        text = script.read_text(errors="replace")
        if FIXED.search(text):
            return True
        left += [script.with_name(f"{name}.py") for name in re.findall(r"^\s*(?:import|from) (\w+)", text, re.M)]
    return False


def run(label, command, out, limit):
    held = fixed(command)
    if held:
        turns.acquire()
    try:
        began = time.time()
        with open(out / f"{label}.txt", "w") as log:
            child = subprocess.Popen(["bash", "-c", command], stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                status = child.wait(limit)
            except subprocess.TimeoutExpired:
                status = "OUT OF TIME"
            finally:
                # What it left behind goes too.
                for how in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(child.pid, how)
                    except ProcessLookupError:
                        break
                    time.sleep(0.5)
                child.wait()
        return label, status, time.time() - began, held
    finally:
        if held:
            turns.release()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-j", type=int, default=4)
    p.add_argument("-t", type=float, default=120)
    p.add_argument("-n", type=int, default=3)
    p.add_argument("dir", type=Path)
    p.add_argument("jobs", nargs="+", metavar="LABEL=COMMAND")
    a = p.parse_args()
    a.dir.mkdir(parents=True, exist_ok=True)
    jobs = [j.split("=", 1) for j in a.jobs]
    if any(len(j) != 2 or "/" in j[0] for j in jobs) or len({j[0] for j in jobs}) != len(jobs):
        p.error("each job is LABEL=COMMAND, with labels that differ")
    began = time.time()
    late = False
    with ThreadPoolExecutor(a.j) as pool:
        for done in pool.map(lambda j: run(j[0], j[1], a.dir, a.t), jobs):
            label, status, took, held = done
            late |= status == "OUT OF TIME"
            print(f"== {label}: {took:.0f} s, status {status}{', took turns (fixed port)' if held else ''}")
            lines = (a.dir / f"{label}.txt").read_text(errors="replace").splitlines()
            print("\n".join(line[:300] for line in lines[-a.n:]), flush=True)
    print(f"all in {time.time() - began:.0f} s")
    return late


if __name__ == "__main__":
    raise SystemExit(main())
