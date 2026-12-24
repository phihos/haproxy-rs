#!/usr/bin/env python3
"""Records what libslz of the reference gives, and compares random cases.

    python3 -B record.py record <harness>                writes recorded.txt
    python3 -B record.py fuzz <harness> <ours> <batches>

`<harness>` is a C program built outside the repository (see the skill
compare-with-c-internals; it links src/slz.o and src/slz_common.o only).
`<ours>` is a cargo binary speaking the same protocol. Both read cases on
stdin until its end:

    u32 data length, data, u8 format (gzip, zlib, raw), u8 level,
    u8 content type, u8 ring, u32 operations, each u8 kind, u8 argument,
    u32 length

The kinds are 0 encode the next `length` bytes (argument: `more`), 1 flush,
2 finish, 3 set the level, 4 set the content type, which first answers u32 1
if accepted. After each operation a program writes u32 output length and the
output. Integers are little-endian.
"""
import random, struct, subprocess, sys, zlib
from multiprocessing import Pool

PIECES = 6
WORDS = [b"the", b"of", b"<div class=\"item\">", b"</div>\n", b"return", b"static", b" ",
         b"{\"id\":", b"},", b"haproxy", b"compression", b"algo", b"\r\n", b"data: ", b"0123"]


def generate(kind, seed, length, data):
    """The bytes of a segment, the same as `segment()` of ../tests.rs."""
    state = [seed * 2654435761 % 2**64 or 1]

    def rand(limit):
        x = state[0]
        x ^= x << 13 & 2**64 - 1
        x ^= x >> 7
        x ^= x << 17 & 2**64 - 1
        state[0] = x
        return x % limit

    out = bytearray()
    while len(out) < length:
        if kind == 0:    # random
            out.append(rand(256))
        elif kind == 1:  # words
            out += WORDS[rand(len(WORDS))]
            if rand(5) == 0:
                out.append(97 + rand(26))
        elif kind == 2:  # printable, hardly repeating
            out.append(32 + rand(95))
        elif kind == 3:  # one byte
            out.append(seed % 256)
        elif kind == 4:  # high bytes
            out.append(144 + rand(112))
        else:            # copies of what was before
            have = len(data) + len(out)
            if have < 8 or rand(8) == 0:
                out.append(rand(256))
                continue
            back = 1 + rand(min(have, 40000))
            for _ in range(3 + rand(300)):
                i = len(data) + len(out) - back
                out.append(data[i] if i < len(data) else out[i - len(data)])
    return bytes(out[:length])


def size(r):
    x = r.random()
    if x < .3:
        return r.randrange(20)
    if x < .6:
        return r.randrange(400)
    if x < .9:
        return r.randrange(5000)
    return r.choice([r.randrange(20000), 66000, 70000])


def case(seed):
    r = random.Random(seed)
    fmt, level = r.randrange(3), r.choice([0, 1, 1, 2, 2, 3, 3, 4, 4, 9])
    event = r.random() < .25
    ct = 2 if event else r.choice([0, 0, 1])
    ring = int(event and r.random() < .9)
    data, ops = bytearray(), []
    chunks = r.choice([2, 5, 20, 60]) if event else r.choice([0, 1, 1, 2, 3, 6])
    shared = r.randrange(1000)
    for c in range(chunks):
        segments = []
        for _ in range(r.choice([1, 1, 2, 4])):
            if event and r.random() < .7:
                seg = (1, shared + r.randrange(3), r.randrange(150))
            else:
                seg = (r.randrange(PIECES), r.randrange(100000), size(r))
            segments.append(seg)
            data += generate(*seg, data)
        more = 0 if c == chunks - 1 and r.random() < .3 else 1
        ops.append((0, more, segments))
        if r.random() < (.8 if event else .3):
            ops.append((1, 0, []))
        if r.random() < .08:
            ops.append((3, r.choice([0, 1, 2, 3, 4]), []))
        if r.random() < .05:
            ops.append((4, r.randrange(3 if event else 2), []))
    ops.append((2, 0, []))
    return fmt, level, ct, ring, bytes(data), ops


def encode(c):
    fmt, level, ct, ring, data, ops = c
    body = b"".join(bytes([k, a]) + struct.pack("<I", sum(s[2] for s in segs)) for k, a, segs in ops)
    return (struct.pack("<I", len(data)) + data + bytes([fmt, level, ct, ring])
            + struct.pack("<I", len(ops)) + body)


def answers(program, cases):
    out = subprocess.run([program], input=b"".join(map(encode, cases)), capture_output=True,
                         check=True).stdout
    p, result = 0, []
    for c in cases:
        got = []
        for k, _, _ in c[5]:
            if k == 4:
                got.append(out[p:p + 4])
                p += 4
            n = struct.unpack_from("<I", out, p)[0]
            got.append(out[p:p + 4 + n])
            p += 4 + n
        result.append(b"".join(got))
    assert p == len(out)
    return result


def check(c, answer):
    """Decodes C's output with zlib; every flush must give all the input."""
    fmt, data, ops = c[0], c[4], c[5]
    d = zlib.decompressobj([31, 15, -15][fmt])
    p, fed, got = 0, 0, bytearray()
    for k, _, segs in ops:
        if k == 4:
            p += 4
        n = struct.unpack_from("<I", answer, p)[0]
        got += d.decompress(answer[p + 4:p + 4 + n])
        p += 4 + n
        fed += sum(s[2] for s in segs)
        if k in (1, 2):
            assert got == data[:fed], "decoded %d of %d" % (len(got), fed)
    assert d.eof, "no end"


def record(harness):
    cases = [case(seed) for seed in range(600)]
    lines = []
    for c, answer in zip(cases, answers(harness, cases)):
        check(c, answer)
        ops = " ".join(
            "%d,%d,%s" % (k, a, "+".join("%d:%d:%d" % s for s in segs))
            for k, a, segs in c[5])
        lines.append("%d %d %d %d %s\t%d %08x\n" % (*c[:4], ops, len(answer), zlib.crc32(answer)))
    with open(__file__.rsplit("/", 1)[0] + "/recorded.txt", "w") as f:
        f.writelines(lines)


def batch(args):
    harness, ours, n = args
    cases = [case(1000000 + n * 100 + i) for i in range(100)]
    bad = []
    for i, (c, a, b) in enumerate(zip(cases, answers(harness, cases), answers(ours, cases))):
        check(c, a)
        if a != b:
            bad.append(1000000 + n * 100 + i)
    return bad


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2])
    else:
        with Pool(2) as pool:
            jobs = [(sys.argv[2], sys.argv[3], n) for n in range(int(sys.argv[4]))]
            bad = [s for b in pool.imap_unordered(batch, jobs) for s in b]
        print(len(jobs) * 100, "cases,", len(bad), "differ:", sorted(bad)[:10])
