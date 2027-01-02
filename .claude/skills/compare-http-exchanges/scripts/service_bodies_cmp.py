#!/usr/bin/env python3
"""service_bodies_cmp.py ref1,ref2 ours1[,ours2] [-v [filter]]: cases of service_bodies(_h2).py where no run of ours
equals a run of the reference. The length of the statistics and Prometheus pages is masked."""
import json, sys, collections
def mask(d):
    import re
    for k,v in d.items():
        if k.split()[0] in ('stats','statspost','prom'):
            d[k]=[re.sub(r'(total|open) \d+', r'\1 *', x) for x in v]
    return d
refs = [mask(json.load(open(p))) for p in sys.argv[1].split(",")]
ours = [mask(json.load(open(p))) for p in sys.argv[2].split(",")]
bad, unstable = [], 0
for name in [n for n in refs[0] if n in ours[0]]:
    r = [x.get(name) for x in refs]
    o = [x.get(name) for x in ours]
    if any(v != r[0] for v in r): unstable += 1
    if all(v not in r for v in o): bad.append((name, r[0], o[0]))
print(len(bad), "of", len(ours[0]), "differ;", unstable, "unstable in the reference")
print(dict(collections.Counter(n.split()[0] for n, _, _ in bad)))
print(dict(collections.Counter(n.split()[1] for n, _, _ in bad)))
for name, r, o in bad:
    if "-v" in sys.argv:
        if all(w in name for w in sys.argv[4:]): print("==", name); print("  C   ", r); print("  ours", o)
    else: print(" ", name)
