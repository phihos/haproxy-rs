#!/usr/bin/env python3
"""Lists haproxy processes a test left behind: their parent and their folder are gone.

One of them held port 1514 for seven hours and made log_backend.vtc fail at every hand-in. Only lists: whoever ends
one makes sure first that it is of this session's tests, and ends it by its number.
"""
import os
import time
from pathlib import Path

LISTEN = "0A"


def ports(pid):
    sockets = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            link = os.readlink(fd)
        except OSError:
            continue
        if link.startswith("socket:["):
            sockets.add(link[8:-1])
    rows = (line.split() for line in Path("/proc/net/tcp").read_text().splitlines()[1:])
    return sorted({int(r[1].split(":")[1], 16) for r in rows if r[9] in sockets and r[3] == LISTEN})


for entry in Path("/proc").iterdir():
    if not entry.name.isdigit():
        continue
    try:
        words = (entry / "cmdline").read_bytes().split(b"\0")
        stat = (entry / "stat").read_text().rsplit(")", 1)[1].split()
        folder = os.readlink(entry / "cwd")
        if not words[0].endswith(b"haproxy") or stat[1] != "1" or not folder.endswith("(deleted)"):
            continue
        age = time.time() - entry.stat().st_mtime
        held = ports(entry.name)
    except OSError:
        continue
    note = "  HOLDS 1514 (log_backend.vtc)" if 1514 in held else ""
    print(f"left over: {entry.name}, {age / 3600:.1f} h, {words[0].decode()}, {folder}{note}")
