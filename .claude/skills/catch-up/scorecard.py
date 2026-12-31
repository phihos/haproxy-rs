#!/usr/bin/env python3
"""What is left until this branch is matched, in numbers which still move. Reads what `port.py parity` left; measures nothing.

    python3 -B .claude/skills/catch-up/scorecard.py [hours to look back, default 24]
"""
import fnmatch
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REFERENCE = ROOT.parent / "upstream/ref"
hours = int(sys.argv[1]) if len(sys.argv) > 1 else 24


def sh(*argv):
    return subprocess.run(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout


def load(name):
    return json.loads((ROOT / name).read_text())


def items(commit):
    count = {}
    for line in sh("git", "grep", "-hE", '^status = "', commit, "--", "port/items").splitlines():
        status = line.split('"')[1]
        count[status] = count.get(status, 0) + 1
    return count.get("done", 0), sum(count.get(s, 0) for s in ("ready", "active", "blocked"))


done, left = items("HEAD")
print(f"work items          {done} of {done + left} done, {left} open")
before = sh("git", "rev-list", "-1", f"--before={hours} hours ago", "HEAD").strip()
if before:
    old_done, old_left = items(before)
    print(f"  in {hours} hours       {done - old_done} finished, {done - old_done + left - old_left} newly found, open {old_left} -> {left}")

missing = load("port/parity/missing-keywords.json")
lines = sh(str(REFERENCE / "haproxy"), "-dKall", "-q", "-c", "-f", "/dev/null").splitlines()
every, section = set(), ""  # counted as port.py does
for line in lines:
    if line.startswith("# List of registered"):
        section = line
    elif line.strip() and section:
        every.add((section, " ".join(line.split())))
print(f"registered keywords {len(every) - len(missing)} of {len(every)}")

reasons = tomllib.loads((ROOT / "port/unreachable-messages.toml").read_text())["unreachable"]
silent = [m for m in load("port/parity/uncompared-messages.json") if not any(fnmatch.fnmatchcase(m, p) for p in reasons)]
print(f"messages of C       {len(silent)} neither compared nor explained")

subsystems = load("docs/analysis/subsystems.json")
status = sh(sys.executable, "-B", ".claude/skills/catch-up/scripts/port.py", "status")
open_ones = re.search(r"(\d+) subsystems without finished work", status)
print(f"subsystems          {len(subsystems) - int(open_ones[1] if open_ones else 0)} of {len(subsystems)} finished")
features = load("port/parity/feature-differences.json")["reference"]
print(f"-vv features        {len(features)} missing")
last = json.loads((ROOT / "port/parity/progress.jsonl").read_text().splitlines()[-1])
print("stay complete       " + ", ".join(f"{k} {last[k][0]}/{last[k][1]}" for k in ("configs", "test_suite_configs", "tests")))
samples = ROOT / "port/runtime-samples.jsonl"  # lines of compare-with-reference's sample_runtime.py
if samples.exists():
    taken = json.loads(samples.read_text().splitlines()[-1])
    low = {name: a["figure"] for name, a in taken["areas"].items() if a["figure"] is not None and a["figure"] < 95}
    print(f"running proxy       {taken['total']}% of new random cases as C ({taken['time'][:16]}, {taken['commit']})"
          + "".join(f", {name} {figure}" for name, figure in sorted(low.items(), key=lambda x: x[1])))
speed = ROOT / "port/performance.jsonl"
if speed.exists():
    last = json.loads(speed.read_text().splitlines()[-1])
    print(f"performance         ours against C ({last['time']}, machine load {last['load']:.0f}), 1.0 is the aim")
    for kind, row in last.items():
        if isinstance(row, dict) and "ref" in row and isinstance(row["ref"], dict):
            factors = {key: row["ours"][key] / row["ref"][key] for key in ("p50", "p99", "cpu") if key in row["ref"]}
            print(f"  {kind:17} " + ", ".join(f"{key} {value:.2f}" for key, value in factors.items()))
    print(f"  idle connection   {last['idle_kb']['ref']:.1f} kB in C, {last['idle_kb']['ours']:.1f} in ours")
