#!/usr/bin/env python3
"""Is a test flaky or are we? Runs one VTC in turn on several binaries under the same load and counts the failures.

flaky.py TEST SECONDS WORKERS NAME=BINARY...    e.g.
flaky.py reg-tests/proxy/cli_purge_backend.vtc 60 4 ref=/home/user/upstream/ref/haproxy main=/tmp/x/main new=target/debug/haproxy

Copy the binaries first, a build would replace them; use builds of one profile. Tests which mostly wait bear 20 workers.
At least 100 runs each before a difference, or none, means anything.
"""
import collections
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

UPSTREAM = "/home/user/upstream"
test, seconds, workers = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
binaries = {n: os.path.abspath(p) for n, p in (a.split("=", 1) for a in sys.argv[4:])}
path = f"{UPSTREAM}/ref/{test}"
runs, failed, reasons = collections.Counter(), collections.Counter(), collections.Counter()
end = time.time() + seconds


def end_leftovers(tmp):
    """vtest gives up on a proxy which does not end in time. One left behind kept a fixed port and spoilt other people's runs."""
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if tmp.encode() + b"/" in open(f"/proc/{pid}/cmdline", "rb").read():
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass


# Runs side by side meet on it, and both binaries fail alike: that says nothing.
if workers > 1 and (fixed := re.findall(r"^\s*(?:bind|server \S+) \S*?(?:127\.0\.0\.1|\*)?:(\d+)\b.*$", open(path).read(), re.M)):
    print(f"the test uses the fixed ports {sorted(set(fixed))}: one worker instead of {workers}")
    workers = 1


def once(name):
    tmp = tempfile.mkdtemp(prefix="flaky-")
    try:
        ran = subprocess.run([f"{UPSTREAM}/bin/vtest", "-l", "-k", "-t", "10", "-b", "10M", path], cwd=os.path.dirname(path),
                             capture_output=True, text=True, errors="replace", env=dict(os.environ, HAPROXY_PROGRAM=binaries[name], TMPDIR=tmp))
    finally:
        end_leftovers(tmp)
        shutil.rmtree(tmp, ignore_errors=True)
    runs[name] += 1
    if ran.returncode:
        failed[name] += 1
        first = next((l for l in ran.stdout.splitlines() if l.startswith("----")), f"exit {ran.returncode}")
        reasons[name, re.sub(r"\d{3,}", "N", first)[:120]] += 1


def loop(_):
    while time.time() < end:
        for name in binaries:
            once(name)


with ThreadPoolExecutor(workers) as pool:
    list(pool.map(loop, range(workers)))
for name in binaries:
    print(f"{name}: {failed[name]} of {runs[name]} failed")
for (name, why), n in reasons.most_common(8):
    print(f"  {n} {name}: {why}")
