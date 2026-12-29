#!/usr/bin/env python3
"""What is live at the end of a dhat run, by allocation site and block size.

    dhat_live.py FILE CONNECTIONS [MIN_BLOCKS] [FRAMES]

`DHAT=FILE idle_memory.py BINARY h1 500` writes FILE; it holds 520 connections (20 of the warm-up).
Sites with fewer than MIN_BLOCKS blocks (default CONNECTIONS/2) are what the process holds anyway and
are left out. FRAMES of ours above the allocation are printed (default 3)."""
import json
import re
import sys

data = json.load(open(sys.argv[1]))
count = int(sys.argv[2])
fewest = int(sys.argv[3]) if len(sys.argv) > 3 else count // 2
frames = int(sys.argv[4]) if len(sys.argv) > 4 else 3
table = data["ftbl"]
sites = [p for p in data["pps"] if p.get("ebk", 0) >= fewest]
total = 0
for p in sorted(sites, key=lambda p: -p["eb"]):
    total += p["eb"]
    print("%7.0f bytes a connection, %5.2f blocks of %d" % (p["eb"] / count, p["ebk"] / count, p["eb"] // p["ebk"]))
    shown = 0
    for at in p["fs"]:
        name = re.sub(r"^0x\w+: | \(in .*\)$| \(\S+:\d+\)$", "", table[at])
        if re.search(r"\bhap_|haproxy::", name):
            print("        " + name[:170])
            shown += 1
            if shown == frames:
                break
print("%7.0f bytes a connection in all" % (total / count))
