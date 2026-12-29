#!/usr/bin/env python3
"""The chunks in use in glibc's arenas of a running process, by size: what each connection holds as the
system allocator sees it, at full speed (dhat and massif slow the proxy, so other things are held).

    arena_chunks.py PID        (as root; hold the connections first, and compare with the reference's)

Free chunks are told apart by the next chunk's bit, so those of the thread caches count as in use.
`[heap]` is the main arena, the aligned blocks of 64 MB those of the other threads."""
import collections
import struct
import sys

HEAP = 64 << 20
pid = int(sys.argv[1])
memory = open("/proc/%d/mem" % pid, "rb", 0)


def word(at):
    memory.seek(at)
    return struct.unpack("<Q", memory.read(8))[0]


def walk(start, end):
    """The chunks from `start` on, None unless one follows the other to the end."""
    at, found = start, []
    while at + 16 <= end:
        size = word(at + 8) & ~7
        if size < 32 or size % 16 or at + size > end:
            return found if end - at < 64 else None
        found.append((size, at + size + 16 <= end and bool(word(at + size + 8) & 1)))
        at += size
    return found


used, free = collections.Counter(), 0
for line in open("/proc/%d/maps" % pid):
    fields = line.split()
    low, high = (int(x, 16) for x in fields[0].split("-"))
    name = fields[5] if len(fields) > 5 else ""
    if not fields[1].startswith("rw") or name not in ("", "[heap]"):
        continue
    if not name:
        if low % HEAP or not 0 < word(low + 16) <= HEAP:
            continue
        high = low + word(low + 16)
    # A heap begins with its header, and the first of an arena with the arena.
    for offset in range(0 if name else 0x20, 0x2000, 16):
        chunks = walk(low + offset, high)
        if chunks and len(chunks) > 50:
            break
    else:
        print("not walked: %x, %d kB" % (low, (high - low) // 1024))
        continue
    for size, in_use in chunks:
        if in_use:
            used[size] += size
        else:
            free += size
print("in use %d kB, free %d kB" % (sum(used.values()) // 1024, free // 1024))
for size, held in sorted(used.items(), key=lambda x: -x[1])[:16]:
    print("%8d kB %7d x %d" % (held // 1024, held // size, size))
