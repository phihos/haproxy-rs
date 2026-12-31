#!/usr/bin/env python3
"""atomics.py BINARY perf.data [| c++filt]: of the samples in BINARY, how many sit on or just behind a locked instruction,
and in which functions. BINARY is the one which was recorded (saturate.py RECORD=DIR). Atomics which threads contend for
make this share rise with the threads; one which is the same with one thread and four costs what it costs uncontended."""
import subprocess, sys, re, collections, bisect
P = "/usr/lib/linux-tools/6.8.0-163-generic/perf"
binary, data = sys.argv[1], sys.argv[2]
syms = {}
for l in subprocess.run(["nm", "--defined-only", binary], capture_output=True, text=True).stdout.splitlines():
    a = l.split()
    if len(a) == 3 and a[1] in "tTwW": syms[a[2]] = int(a[0], 16)
locked = set(); after = {}
prev = None
dis = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", binary], stdout=subprocess.PIPE, text=True).stdout
for l in dis:
    m = re.match(r"\s+([0-9a-f]+):\s+(.*)", l)
    if not m: continue
    a, ins = int(m[1], 16), m[2]
    if ins.startswith("lock ") or (ins.startswith("xchg ") and "(" in ins):
        locked.add(a); prev = a
    elif prev is not None:
        after[a] = prev; prev = None
total = hits = 0; by = collections.Counter()
for l in subprocess.run([P, "script", "-i", data, "-F", "ip,sym,symoff,dso", "--no-demangle"], capture_output=True, text=True).stdout.splitlines():
    a = l.split()
    if len(a) < 3 or not a[-1].strip("()").endswith(binary.rsplit("/", 1)[1]): continue
    name, _, off = a[1].rpartition("+")
    if name not in syms: continue
    at = syms[name] + int(off, 16); total += 1
    if at in locked or at in after: hits += 1; by[name] += 1
print(f"{data.rsplit('/',1)[1]}: {hits} of {total} samples ({100*hits/total:.1f}%)")
for n, c in by.most_common(12): print(f"  {c:5} {100*c/total:4.1f}%  {n[:200]}")
