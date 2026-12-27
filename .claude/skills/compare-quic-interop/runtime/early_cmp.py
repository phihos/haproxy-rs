"""early_cmp.py A B: the cases of early.py whose output differs."""
import re, sys
def read(f):
    out, cur = {}, None
    for l in open(f):
        if l.startswith("== "): cur = l.strip(); out[cur] = []; continue
        if cur is None or re.search(r'NOTICE|WARNING|<BADREQ>', l): continue
        out[cur].append(l.rstrip())
    return out
a, b = read(sys.argv[1]), read(sys.argv[2])
n = 0
for k in a:
    if a[k] != b.get(k):
        n += 1
        import difflib
        print(k); print("\n".join(list(difflib.unified_diff(a[k], b.get(k, []), lineterm="", n=0))[2:]))
print(n, "of", len(a), "differ")
