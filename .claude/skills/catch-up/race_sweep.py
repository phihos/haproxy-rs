#!/usr/bin/env python3
"""Which reference tests fail only now and then with ours, and not with the reference? The gates repeat a failing test, which hides them.

    python3 -B .claude/skills/catch-up/race_sweep.py <our binary, a stripped copy> [rounds=8] [jobs=12]

Runs every test that passes `rounds` times under load, once each and without repeating, then the ones which ever failed 100 times with each
binary. More jobs than cores are meant: they bring races out. For a test where ours fails clearly more often, find the change with the
binaries of earlier commits and `repeat_test.py`. To be run every ten merges or so, as nothing else shows such a regression.
"""
import subprocess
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
if len(sys.argv) < 2 or not Path(sys.argv[1]).is_file():
    sys.exit(__doc__)
ours = Path(sys.argv[1]).resolve()
rounds, jobs = int((sys.argv[2:3] or ["8"])[0]), int((sys.argv[3:4] or ["12"])[0])
tests = (ROOT / "port/parity/passing.txt").read_text().split()
failed, details = Counter(), {}
with ThreadPoolExecutor(jobs) as pool, tempfile.TemporaryDirectory() as logs:
    for number in range(rounds):
        def once(job: tuple[int, str]) -> vtc.Result:
            place = Path(logs) / f"{number}-{job[0]}"
            place.mkdir()
            return vtc._run_one(job[1], UPSTREAM, ours, UPSTREAM / "../bin/vtest", place, 10)

        for result in pool.map(once, enumerate(tests)):
            if result.status not in ("pass", "skip"):
                failed[result.test] += 1
                details[result.test] = result.detail.split("\n")[0][:140]
        print(f"round {number + 1}: {len(failed)} tests failed so far", flush=True)
for test, count in failed.most_common():
    print(f"\n{test}: {count} of {rounds}  {details[test]}", flush=True)
    subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("repeat_test.py")), str(ours), test, "2", str(jobs)], check=False)
