#!/usr/bin/env python3
"""Why do strictness cases differ? Buckets the differences of strict.py by cause.

    strict_causes.py [PREFIX]      cases whose name starts with PREFIX (default: all)

Cases that stop at a keyword, fetch or action we do not have are only counted; the rest are grouped by the first
message that differs, with one case name each: those are the ones to read (`strict.py REFERENCE --show NAME`).
Also lists the groups without any difference (for `strict` in the item) in target/strict-full-groups.txt.
"""
import collections
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[4]
sys.path.insert(0, str(root / ".claude/skills/catch-up/scripts"))
import strict  # noqa: E402

where = subprocess.run([sys.executable, "-B", str(root / ".claude/skills/catch-up/scripts/port.py"), "where"],
                       capture_output=True, text=True, check=True, cwd=root).stdout
reference = pathlib.Path(re.search(r"C reference.*: (\S+)", where).group(1))
prefix = sys.argv[1] if len(sys.argv) > 1 else ""
names = {n for n in strict.expected(reference)[1] if n.startswith(prefix)}
result = strict.compare(names, reference, root / "target/debug/haproxy")

missing, causes = collections.Counter(), collections.defaultdict(list)
for name, difference in result.items():
    if not difference:
        continue
    theirs, ours = difference.split("--- reference\n")[1].split("--- ours\n")
    skip = ("exit=", "---")
    new = [l for l in ours.splitlines() if l not in theirs.splitlines() and "NOTICE" not in l and not l.startswith(skip)]
    lost = [l for l in theirs.splitlines() if l not in ours.splitlines() and not l.startswith(skip)]
    first = new[0] if new else ""
    unknown = re.search(r"unknown (keyword|fetch method|converter) '([^']*)'|expects .*, but got '([^']*)'", first)
    if unknown:
        missing[unknown[2] or unknown[3]] += 1
        continue
    text = first or "MISSING " + (lost[0] if lost else "(order or exit code)")
    causes[re.sub(r"\d+", "N", re.sub(r"'[^']*'|\[[^\]]*\]", "X", text))[:150]].append(name)

print(f"{sum(missing.values())} stop at something we do not have:", ", ".join(f"{k} {n}" for k, n in missing.most_common(30)))
for text, found in sorted(causes.items(), key=lambda c: -len(c[1])):
    print(len(found), found[0], "\n   ", text)
total = collections.Counter(map(strict.group, result))
bad = collections.Counter(strict.group(n) for n, d in result.items() if d)
full = sorted(g for g in total if not bad[g])
(root / "target/strict-full-groups.txt").write_text("".join(g + "\n" for g in full))
print(f"{len(result) - sum(bad.values())} of {len(result)} identical, {len(full)} groups completely")
