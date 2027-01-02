#!/usr/bin/env python3
"""What each further connection holds: the live bytes of two dhat runs, with ONE connection and with N, by
allocation site and block size. What the process holds anyway (certificates, tables) drops out, which
`dhat_live.py` counts in.

    dhat_diff.py FILE_ONE FILE_N N [FRAMES]

FILE_ONE and FILE_N are the files of two runs of the same script and configuration. FRAMES of ours above the
allocation are printed (default 4); sites below 60 bytes a connection are only in the total."""
import collections
import json
import re
import sys


def sites(path):
    data = json.load(open(path))
    table, found = data["ftbl"], collections.defaultdict(lambda: [0, 0])
    for point in data["pps"]:
        names = [re.sub(r"^0x\w+: | \(in .*\)$| \(\S+:\d+\)$", "", table[at]) for at in point["fs"]]
        ours = tuple(n for n in names if "hap_" in n or "haproxy::" in n)
        size = point["eb"] // point["ebk"] if point.get("ebk") else 0
        found[size, ours][0] += point.get("eb", 0)
        found[size, ours][1] += point.get("ebk", 0)
    return found


one, many = sites(sys.argv[1]), sites(sys.argv[2])
more = int(sys.argv[3]) - 1
frames = int(sys.argv[4]) if len(sys.argv) > 4 else 4
rows = [((bytes_ - one.get(key, [0, 0])[0]) / more, (blocks - one.get(key, [0, 0])[1]) / more, key)
        for key, (bytes_, blocks) in many.items()]
for by, blocks, (size, ours) in sorted(rows, reverse=True):
    if by >= 60:
        print("%7.0f bytes a connection, %5.2f blocks of %d" % (by, blocks, size))
        for name in ours[:frames]:
            print("        " + name[:170])
print("%7.0f bytes a connection in all" % sum(row[0] for row in rows))
