#!/usr/bin/env python3
"""Frees the slots of the shared counters files which the strictness cases of `shm-stats-file` use.

Each -c with such a file takes one of 64 slots and never gives it back, in the reference too, so after 64 runs of the gate they warn that
all are occupied. The files must stay: other cases name `0`, `1` and `-1` as certificates or maps, and the reference's answers were recorded
with them there. One that is missing is made again by the reference."""
import subprocess
from pathlib import Path

SLOTS, SIZE = 24, 64 * 8  # stats-file-t.h: struct shm_stats_file_hdr
REFERENCE = Path(__file__).resolve().parents[3] / "../upstream/ref"

for cases in (REFERENCE.parent / "ref-strict").glob("*/cases"):
    for name in ("-1", "0", "1", "bogus"):
        path = cases / name
        if not path.exists():
            subprocess.run([REFERENCE.resolve() / "haproxy", "-c", "-f", "/dev/stdin"], cwd=cases, capture_output=True,
                           input=f"global\n\tshm-stats-file {name}\n".encode())
        if path.stat().st_size >= SLOTS + SIZE:
            with path.open("r+b") as file:
                file.seek(SLOTS)
                file.write(bytes(SIZE))
