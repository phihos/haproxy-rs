#!/usr/bin/env python3
"""Is a reference test that sometimes fails broken, or does it fail as often with the reference?

    python3 -B .claude/skills/catch-up/repeat_test.py <our binary> reg-tests/connection/http_reuse_safe.vtc [rounds of 50, default 3] [jobs]

Runs it with both binaries in turns under the same load, with the time limit of the gates, and counts. The number is of rounds: 40 are 2000 runs a side,
some two minutes for a short test. Many jobs bring out races: a test
that passes 40 times alone may fail once in 50 with 8 jobs. Only counts far apart say something: 5 against 9 of 450 is no difference.
A test with a fixed port (log/log_backend.vtc: 1514) blocks its own copies: 1 job.
"""
import os
import re
import signal
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".claude/skills/catch-up/scripts"))
import vtc  # noqa: E402

UPSTREAM = (ROOT / "../upstream/ref").resolve()
if not UPSTREAM.exists():
    UPSTREAM = Path("/home/user/upstream/ref")
ours, test = Path(sys.argv[1]).resolve(), sys.argv[2]
rounds, jobs = int((sys.argv[3:4] or ["3"])[0]), int((sys.argv[4:5] or ["8"])[0])
binaries = {"reference": UPSTREAM / "haproxy", "ours": ours}
counts, details = {n: Counter() for n in binaries}, {n: Counter() for n in binaries}
with tempfile.TemporaryDirectory() as logs, ThreadPoolExecutor(jobs) as pool:
    for number in range(rounds):
        for name, binary in binaries.items():
            def once(i: int) -> vtc.Result:
                place = Path(logs) / f"{number}-{name}-{i}"
                place.mkdir()
                return vtc._run_one(test, UPSTREAM, binary, UPSTREAM / "../bin/vtest", place, 10)

            for result in pool.map(once, range(50)):
                counts[name][result.status] += 1
                if result.status != "pass":
                    details[name][result.detail.split("\n")[0][:110]] += 1
# A test which runs out of its time leaves its haproxy behind, which keeps its port: log_backend then fails for everybody.
for entry in Path("/proc").glob("[0-9]*"):
    try:
        command = (entry / "cmdline").read_bytes().decode(errors="replace").split("\0")
        orphan = (entry / "stat").read_text().rsplit(")", 1)[1].split()[1] == "1"
        made = re.search(r"/tmp/vtc-[^/]+", " ".join(command))
        if orphan and command[0] in map(str, binaries.values()) and made and not Path(made[0]).exists():
            os.kill(int(entry.name), signal.SIGKILL)
            print("ended a process which a test had left:", entry.name)
    except (OSError, IndexError):
        pass
for name in binaries:
    print(name, dict(counts[name]), *(f"\n    {n}x {d}" for d, n in details[name].most_common(4)))
