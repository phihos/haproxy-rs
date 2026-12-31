#!/usr/bin/env python3
"""How many locked instructions (`lock` prefix, and `xchg` with memory) and indirect calls a request executes, and where.

    VALGRIND=--dump-instr=yes CONNS=40 MAXC=2000 icount.py BINARY keep ir 4000 DUMP
    locked.py DUMP BINARY 4000 [LINES]

The counts are exact and hold still under any load, so they show what a change took away when the CPU time does not.
By function; with a binary which has line tables, by the source line of the innermost frame of our crates besides
(`CARGO_PROFILE_QUICK_DEBUG=line-tables-only CARGO_PROFILE_QUICK_STRIP=none cargo build --profile quick` in a target
directory of its own). Indirect calls of a build without a profile are several times those of the shipped one."""
import collections, re, subprocess, sys

if len(sys.argv) < 4:
    sys.exit(__doc__)
dump, binary, requests = sys.argv[1], sys.argv[2], int(sys.argv[3])
shown = int(sys.argv[4]) if len(sys.argv) > 4 else 40

locked, indirect, function = {}, set(), None
listing = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", binary], capture_output=True, text=True).stdout
for line in listing.splitlines():
    if line.endswith(">:"):
        function = line.split(" ", 1)[1][1:-2]
        continue
    found = re.match(r"\s*([0-9a-f]+):\s+(\S.*)", line)
    if not found:
        continue
    address, instruction = int(found[1], 16), found[2]
    if instruction.startswith("lock ") or (instruction.startswith("xchg") and "(" in instruction):
        locked[address] = function
    elif re.match(r"(call|jmp)\s+\*", instruction):
        indirect.add(address)

# callgrind --dump-instr=yes: a line is `address line count`, the address relative to the one before.
hits, calls, objects, current, last, call = collections.Counter(), 0, {}, "", 0, False
for line in open(dump):
    if line[0].isdigit() or line[0] in "+-*":
        fields = line.split()
        a = fields[0]
        last = last if a == "*" else last + int(a, 0) if a[0] in "+-" else int(a, 0)
        if call:
            call = False
        elif len(fields) > 2 and current.endswith(binary.rsplit("/", 1)[-1]):
            if last in locked:
                hits[last] += int(fields[2])
            if last in indirect:
                calls += int(fields[2])
    elif line.startswith(("ob=", "cob=")):
        found = re.match(r"c?ob=\((\d+)\)\s*(.*)", line.rstrip())
        if found:
            if found[2]:
                objects[found[1]] = found[2]
            if line[0] == "o":
                current = objects[found[1]]
    elif line.startswith("calls="):
        call = True

print(f"locked instructions a request {sum(hits.values()) / requests:.1f}; indirect calls and jumps {calls / requests:.1f}")
by_function = collections.Counter()
for address, count in hits.items():
    by_function[locked[address]] += count
for name, count in by_function.most_common(shown):
    print(f"{count / requests:6.1f} {name[:150]}")

found = subprocess.run(["addr2line", "-a", "-i", "-C", "-f", "-e", binary],
                       input="\n".join(map(hex, hits)), capture_output=True, text=True).stdout.splitlines()
frames = []
for line in found:
    if line.startswith("0x"):
        frames.append([])
    else:
        frames[-1].append(line)
by_line = collections.Counter()
for address, frame in zip(hits, frames):
    places = [place.split(" (disc")[0] for place in frame[1::2]]
    ours = [p.split("crates/")[1].replace("/src", "") for p in places if "/crates/hap" in p][:2]
    by_line[" <- ".join(ours) or places[-1][-70:]] += hits[address]
if any("?" not in where for where in by_line):
    print("by source line:")
    for where, count in by_line.most_common(shown):
        print(f"{count / requests:6.1f} {where}")
