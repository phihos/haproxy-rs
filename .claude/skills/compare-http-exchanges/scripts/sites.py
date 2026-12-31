#!/usr/bin/env python3
"""The call sites of the functions which match, calls a request, each with its inline chain: who reads the clock,
who wakes a task, who takes a lock which is not inlined.

    VALGRIND=--dump-instr=yes CONNS=40 MAXC=2000 icount.py BINARY keep ir 4000 DUMP
    sites.py DUMP BINARY 4000 'CALLEE-REGEX' [DEPTH]

BINARY with line tables, as for locked.py. `icount.py sum ... calls` cannot read such a dump, and names only the
function a call was inlined into."""
import collections, re, subprocess, sys
dump, binary, n, pattern = sys.argv[1], sys.argv[2], int(sys.argv[3]), re.compile(sys.argv[4])
depth = int(sys.argv[5]) if len(sys.argv) > 5 else 8
names, objects, sites = {}, {}, collections.Counter()
def name(table, text):
    m = re.match(r"\((\d+)\)\s*(.*)", text)
    if not m: return text
    if m[2]: table[m[1]] = m[2]
    return table[m[1]]
current, callee, last, pending = "", "", 0, 0
for line in open(dump):
    line = line.rstrip("\n")
    if not line: continue
    if line[0].isdigit() or line[0] in "+-*":
        a = line.split()[0]
        last = last if a == "*" else last + int(a, 0) if a[0] in "+-" else int(a, 0)
        if pending:
            if pattern.search(callee) and current.endswith(binary.rsplit("/", 1)[-1]):
                sites[last] += pending
            pending = 0
    elif line.startswith(("ob=", "cob=")):
        o = name(objects, line.split("=", 1)[1])
        if line[0] == "o": current = o
    elif line.startswith("fn="): name(names, line[3:])
    elif line.startswith("cfn="): callee = name(names, line[4:])
    elif line.startswith("calls="): pending = int(line[6:].split()[0])
for address, calls in sites.most_common():
    if calls / n < 0.05: continue
    out = subprocess.run(["addr2line", "-i", "-f", "-C", "-p", "-e", binary, hex(address)], capture_output=True, text=True).stdout
    out = re.sub(r"/\S*?/(crates|library|registry/src/[^/]+)/", "", out)
    chain = [l.replace(" (inlined by) ", "") for l in out.splitlines()]
    print(f"{calls / n:.2f}  {address:#x}")
    for l in chain[:depth]:
        print("     ", l[:170])
