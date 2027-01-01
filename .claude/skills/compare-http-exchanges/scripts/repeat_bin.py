#!/usr/bin/env python3
"""Runs test binaries many times side by side, to find the tests which hang or fail on a busy machine.

    cargo test -p haproxy --no-run                          # names the binaries under target/debug/deps
    python3 -B .claude/skills/compare-http-exchanges/scripts/repeat_bin.py 400 12 target/debug/deps/upload-<hash> ...

The 12 runs of one binary go side by side. A run of more than two minutes counts as a hang. Each different panic is
printed once with its count. Copy the binaries aside first where the tree is built again meanwhile; the proxy they run
is `target/debug/haproxy` all the same."""
import os, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

runs, jobs = int(sys.argv[1]), int(sys.argv[2])


def once(path):
    child = subprocess.Popen([os.path.abspath(path), "-q"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
    try:
        out = child.communicate(timeout=120)[0]
        how = "pass" if child.returncode == 0 else "FAIL"
    except subprocess.TimeoutExpired:
        how = "HANG"
        os.killpg(child.pid, signal.SIGKILL)
        out = child.communicate()[0]
    try:
        os.killpg(child.pid, signal.SIGKILL)  # a proxy which the test left behind
    except ProcessLookupError:
        pass
    return how, out.decode(errors="replace")


for path in sys.argv[3:]:
    began = time.time()
    with ThreadPoolExecutor(jobs) as pool:
        got = list(pool.map(once, [path] * runs))
    counts = {k: sum(how == k for how, _ in got) for k in ("pass", "FAIL", "HANG")}
    print(os.path.basename(path), counts, f"{time.time() - began:.0f}s", flush=True)
    seen = {}
    for how, out in got:
        if how == "pass":
            continue
        lines = out.splitlines()
        at = next((i for i, line in enumerate(lines) if "panicked" in line), None)
        key = " | ".join(lines[at:at + 2])[:300] if at is not None else out[-300:]
        seen[key] = seen.get(key, 0) + 1
    for key, number in list(seen.items())[:5]:
        print("   ", number, key)
