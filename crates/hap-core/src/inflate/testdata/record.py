#!/usr/bin/env python3
"""Records and compares what the reference's uslz decoder does with damaged and
split streams, and what ours does.

    record.py compare HARNESS OURS SEED SECONDS
    record.py record HARNESS > cases.txt

HARNESS is the C side (not kept here: a program which reads `u8 format, u32
chunks, (u32 length, bytes)*` from stdin, feeds each chunk to uslz_decode() as
decomp_uslz_add_data() does, and prints per call `status:length:crc32` of the
output, the total consumed behind a status which wants more input, `E` for an
error, then a newline). OURS is the same program over `hap_core::inflate`.
"""
import random, resource, struct, subprocess, sys, time, zlib
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))

def payload(r):
    k = r.randrange(7)
    n = r.choice([0, 1, 2, 3, 10, 100, 1000, 32767, 32768, 32769, 65535, 65536, 65537, 100000, r.randrange(200000)])
    if k == 0: return bytes([r.randrange(256)]) * n
    if k == 1: return bytes(r.getrandbits(8) for _ in range(min(n, 70000)))
    if k == 2: return (b"the quick brown fox %d " % r.randrange(9)) * (n // 22 + 1)
    if k == 3: return bytes(r.choice(b"ab") for _ in range(min(n, 70000)))
    if k == 4:
        block = bytes(r.getrandbits(8) for _ in range(r.choice([258, 32767, 32768, 32769, 1000])))
        return (block * (n // len(block) + 2))[:n + len(block)]
    if k == 5: return b"".join(bytes([r.randrange(256)]) * r.randrange(1, 600) for _ in range(r.randrange(1, 100)))
    return bytes(int(r.expovariate(0.1)) % 256 for _ in range(min(n, 50000)))

def one(r, wbits, data):
    c = zlib.compressobj(r.randrange(10), zlib.DEFLATED, wbits, r.randrange(1, 10),
                         r.choice([0, 0, 0, zlib.Z_FILTERED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED]))
    out = b""
    at = 0
    while at < len(data) and r.random() < 0.5:
        n = r.randrange(1, 40000)
        out += c.compress(data[at:at+n]); at += n
        out += c.flush(r.choice([zlib.Z_SYNC_FLUSH, zlib.Z_FULL_FLUSH, zlib.Z_PARTIAL_FLUSH, zlib.Z_BLOCK]))
    return out + c.compress(data[at:]) + c.flush()

def gz(r, data):
    body = one(r, -15, data)
    flg = r.randrange(32) if r.random() < 0.7 else 0
    head = bytearray([0x1f, 0x8b, 8, flg, 0, 0, 0, 0, 0, 3])
    if flg & 4:
        x = bytes(r.getrandbits(8) for _ in range(r.choice([0, 1, 2, 5, 300])))
        head += struct.pack("<H", len(x)) + x
    if flg & 8: head += b"name" * r.randrange(3) + b"\0"
    if flg & 16: head += b"comment" * r.randrange(3) + b"\0"
    if flg & 2: head += b"hh"
    return bytes(head) + body + struct.pack("<II", zlib.crc32(data), len(data) & 0xffffffff)

def stream(r):
    k = r.randrange(5)
    data = payload(r)
    if k == 0: return 1, one(r, -15, data)
    if k == 1: return 3, one(r, 15, data)
    if k == 2: return 3, one(r, r.randrange(9, 16), data)
    s = gz(r, data)
    while r.random() < 0.3:
        s += gz(r, payload(r)[:r.choice([0, 10, 40000])])
    return 2, s

def mutate(r, s):
    s = bytearray(s)
    for _ in range(r.randrange(1, 4)):
        k = r.randrange(9)
        at = r.randrange(len(s) + 1)
        if r.random() < 0.6: at = r.randrange(min(len(s) + 1, 60))
        if k == 0 and at < len(s): s[at] ^= 1 << r.randrange(8)
        elif k == 1: del s[at:]
        elif k == 2: s[at:at] = bytes(r.getrandbits(8) for _ in range(r.randrange(1, 5)))
        elif k == 3: del s[at:at + r.randrange(1, 5)]
        elif k == 4: s += bytes(r.getrandbits(8) for _ in range(r.randrange(1, 40)))
        elif k == 5: s += r.choice([b"\x1f", b"\x1f\x8b", b"\x1f\x8b\x08\x00", b"\0" * 10])
        elif k == 6: s[at:at+2] = bytes([r.getrandbits(8), r.getrandbits(8)])
        elif k == 7: s[:0] = r.choice([b"\x78\x9c", b"\x1f\x8b\x08\x00\0\0\0\0\0\0", bytes([r.getrandbits(8)])])
        else: s = bytearray(bytes(r.getrandbits(8) for _ in range(r.randrange(1, 300))))
    return bytes(s)

def split(r, s):
    mode = r.randrange(6)
    if not s: return [b""]
    if mode == 0: cuts = []
    elif mode == 1 and len(s) < 3000: cuts = range(1, len(s))
    elif mode == 2: cuts = sorted(r.sample(range(len(s) + 1), min(len(s), r.randrange(1, 5))))
    elif mode == 3: cuts = [c for c in [1, 2, 3, 4, 10, 11, 12, 13] if c < len(s)]
    elif mode == 4: cuts = [max(0, len(s) - r.randrange(1, 12))]
    else: cuts = range(r.randrange(1, 50), len(s), max(1, len(s) // r.randrange(1, 200)))
    out, last = [], 0
    for c in cuts:
        out.append(s[last:c]); last = c
    out.append(s[last:])
    while r.random() < 0.3: out.insert(r.randrange(len(out) + 1), b"")
    out.append(b""); out.append(b"")
    return out

def case(seed):
    r = random.Random(seed)
    f, s = stream(r)
    if r.random() < 0.55: s = mutate(r, s)
    if r.random() < 0.25: f = 0
    elif r.random() < 0.1: f = r.randrange(4)
    chunks = split(r, s)
    return struct.pack("<BI", f, len(chunks)) + b"".join(struct.pack("<I", len(c)) + c for c in chunks)

def norm(line):
    words = line.split()
    # How often an end without output is asked for depends on how far ahead a
    # side has read.
    return [w for i, w in enumerate(words)
            if not (i and w == b"0:0:00000000" and words[i - 1].startswith(b"0:"))]


def start(program):
    return subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def ask(process, data):
    process.stdin.write(data)
    process.stdin.flush()
    return process.stdout.readline()


def compare(harness, ours, seed, seconds):
    processes = [start(harness), start(ours)]
    end = time.time() + seconds
    count = differences = 0
    while time.time() < end and differences < 4:
        number = seed * 10**7 + count
        got = [ask(p, case(number)) for p in processes]
        if not got[0] or not got[1]:
            print("died on case", number)
            break
        if norm(got[0]) != norm(got[1]):
            differences += 1
            print("differs on case", number, got[0][:200], got[1][:200])
        count += 1
    print("seed", seed, "cases", count, "differences", differences)


def record(harness):
    process = start(harness)
    wanted, number = 160, 0
    while wanted:
        data = case(number)
        number += 1
        answer = ask(process, data)
        if len(data) < 700 and len(answer) < 400:
            print(data.hex(), answer.decode().strip(), sep="\t")
            wanted -= 1


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2])
    else:
        compare(sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5]))
