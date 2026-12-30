#!/usr/bin/env python3
"""Instructions a request by function, from the two dumps of `rules_cost.py --prof`.

    rules_prof.py OUT.LABEL [--minus OUT2.LABEL] [--requests N] [--top 30]

`--minus` takes away what another kind (the base one) spends, function by function; `--requests` is what
rules_cost.py was given (the second run has twice as many)."""
import argparse, re, subprocess

ap = argparse.ArgumentParser()
ap.add_argument("dump")
ap.add_argument("--minus")
ap.add_argument("--requests", type=int, default=20000)
ap.add_argument("--top", type=int, default=30)
A = ap.parse_args()


def functions(path):
    out = subprocess.run(["callgrind_annotate", "--threshold=100", "--auto=no", path], capture_output=True,
                         text=True, check=True).stdout
    found = {}
    for line in out.splitlines():
        m = re.match(r"\s*([\d,]+) \(\s*[\d.]+%\)\s+(.*)", line)
        if m and "PROGRAM" not in m.group(2):
            name = re.sub(r" \[.*", "", m.group(2))
            if name.startswith(("???:", "/", "./")):
                name = name.split(":", 1)[-1]
            found[name] = found.get(name, 0) + int(m.group(1).replace(",", ""))
    return found


def per_request(prefix):
    once, twice = functions(prefix + ".1"), functions(prefix + ".2")
    return {n: (v - once.get(n, 0)) / A.requests for n, v in twice.items()}


spent = per_request(A.dump)
if A.minus:
    for name, v in per_request(A.minus).items():
        spent[name] = spent.get(name, 0) - v
for name, v in sorted(spent.items(), key=lambda x: -x[1])[: A.top]:
    print(f"{v:8.0f}  {name[:200]}")
