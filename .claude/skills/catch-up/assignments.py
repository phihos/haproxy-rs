#!/usr/bin/env python3
"""What do the tests in the `vtc` of items not started yet still lack on main?

    python3 -B .claude/skills/catch-up/assignments.py <our binary> [item...]

Runs them and prints, for each item, the causes our binary names. A cause the item and its dependencies do not bring means that
the test is assigned wrongly: such a test blocks the item's gate at the very end. Only what shows today is listed; more may be behind it.
"""
import re
import sys
import tomllib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".claude/skills/catch-up/scripts"))
import vtc  # noqa: E402

UPSTREAM = (ROOT / "../upstream/ref").resolve()
binary, only = Path(sys.argv[1]).resolve(), sys.argv[2:]
items = {f.stem: tomllib.loads(f.read_text()) for f in sorted((ROOT / "port/items").glob("*.toml"))}
wanted = {n: d for n, d in items.items() if d["status"] == "ready" and d["vtc"] and (not only or n in only)}
tests = sorted({t for d in wanted.values() for t in d["vtc"]})
found = vtc.run(tests, UPSTREAM, binary, UPSTREAM / "../bin/vtest", jobs=3, retry=False)
for name, item in wanted.items():
    by_cause = defaultdict(list)
    for test in item["vtc"]:
        result = found.get(test)
        for cause in (result.causes or [result.status]) if result else ["not run"]:
            by_cause[cause].append(Path(test).stem)
    print(f"\n{name} (after {', '.join(d for d in item['depends_on'] if items[d]['status'] != 'done') or 'nothing'})")
    # Commands are only sent once the process runs, so no cause names them today.
    for test in item["vtc"]:
        text = (UPSTREAM / test).read_text(errors="replace")
        for name in re.findall(r"^include \$\{testdir\}/(\S+)", text, re.M):
            text += (UPSTREAM / test).parent.joinpath(name).read_text(errors="replace")
        verbs = "abort|add|clear|commit|del|disable|dump|enable|get|kill|new|prepare|publish|purge|set|show|shutdown|unpublish|update"
        sent = set(re.findall(rf"\b((?:{verbs}) (?:ssl )?[a-z][a-z-]+)", "\n".join(re.findall(r"^.*(?:socat|send|echo|printf|-cli).*$", text, re.M))))
        if re.search(r"^haproxy \w+ .*-(?:W|Ws|S)\b", text, re.M):
            print(f"  runs with a master process: {Path(test).stem}")
        if sent:
            print(f"  sends in {Path(test).stem}: {', '.join(sorted(sent))[:170]}")
    for cause, names in sorted(by_cause.items(), key=lambda c: -len(c[1])):
        print(f"  {cause[:110]}: {' '.join(names)[:150]}")
