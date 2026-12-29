#!/usr/bin/env python3
"""Who holds what at the peak of a massif file, by the allocation and the frames of ours above it.

    massif_peak.py FILE [MIN_KB]       (of `MASSIF=FILE idle_memory.py BINARY active 500`; default 100)"""
import re
import sys

snapshots = open(sys.argv[1]).read().split("#-----------\nsnapshot=")
smallest = int(sys.argv[2]) if len(sys.argv) > 2 else 100
peak = [s for s in snapshots if "heap_tree=peak" in s]
peak = peak[0] if peak else max(snapshots[1:], key=lambda s: int(re.search(r"mem_heap_B=(\d+)", s).group(1)))
print("heap at the peak: %d kB" % (int(re.search(r"mem_heap_B=(\d+)", peak).group(1)) // 1000))
tree = []
for line in peak.split("heap_tree=")[1].split("\n")[1:]:
    found = re.match(r"( *)n\d+: (\d+) (.*)", line)
    if found:
        tree.append((len(found.group(1)), int(found.group(2)), re.sub(r"0x\w+: ", "", found.group(3))))
for at, (depth, size, where) in enumerate(tree):
    if depth != 1 or size < smallest * 1000:
        continue
    print("%6d kB  %s" % (size // 1000, where[:120]))
    frames, seen = [], at + 1
    while seen < len(tree) and tree[seen][0] > 1 and len(frames) < 3:
        if tree[seen][0] < 14 and "hap" in tree[seen][2] and "tokio" not in tree[seen][2]:
            frames.append(tree[seen][2][:150])
        seen += 1
    for frame in frames:
        print("             " + frame)
