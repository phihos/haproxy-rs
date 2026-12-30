#!/usr/bin/env python3
"""cork_compare.py REF.txt OURS.txt: of two outputs of cork.py, the cases where ours has less at the server than the
reference had by some moment (`later`), and those where only the cuts or an earlier arrival differ (`other`)."""
import ast, sys

def load(path):
    return {name: ast.literal_eval(got) for name, got in (line.split(" ", 1) for line in open(path).read().splitlines() if " [" in line)}

ref, ours = load(sys.argv[1]), load(sys.argv[2])
later, other = [], []
for name, want in ref.items():
    got = ours.get(name, [])
    if want == got:
        continue
    # A tenth of a second of slack for the clock.
    behind = any(sum(n for t, n in got if t <= at + 0.11) < sum(n for t, n in want if t <= at) for at, _ in want)
    (later if behind else other).append(name)
for name in later:
    print("later", name, "\n  ref ", ref[name], "\n  ours", ours.get(name))
for name in other:
    print("other", name, "\n  ref ", ref[name], "\n  ours", ours.get(name))
print(len(later), "later,", len(other), "other,", len(ref), "cases")
