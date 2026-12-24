#!/usr/bin/env python3
"""Compares HPACK and HTTP/2 conversion with the C functions, and records cases.

    python3 -B record_h2.py compare <harness> <tool> [seed [count]]
    python3 -B record_h2.py record <harness>                  writes h2.txt

The harness calls hpack-dec.c, hpack-huff.c, hpack-enc.h, h2.c and
http_trailers_to_htx (see the skill compare-with-c-internals); the tool reads
the same case lines and prints what `../support/h2.rs` dumps.
"""
import os, random, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def hx(b):
    return b.hex() or "-"


def lengths():
    """The code lengths, from the Rust table (they are the RFC's)."""
    src = open(os.path.join(HERE, "../../src/hpack/huffman.rs")).read()
    body = src.split("const LENGTHS: [u8; 257] = [")[1].split("];")[0]
    return [int(n) for n in body.replace("\n", " ").split(",") if n.strip()]


CODES = {}
_code, _prev = 0, 0
for _len, _sym in sorted((l, s) for s, l in enumerate(lengths())):
    _code <<= _len - _prev
    _prev = _len
    CODES[_sym] = (_code, _len)
    _code += 1


def huff(data):
    acc = bits = 0
    for b in data:
        c, l = CODES[b]
        acc, bits = acc << l | c, bits + l
    pad = -bits % 8
    acc = acc << pad | (1 << pad) - 1
    return acc.to_bytes((bits + pad) // 8, "big")


def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.choice([1, 1, 1, 2, 4])):
        op = r.randrange(6)
        at = r.randrange(len(b) + 1)
        if op == 0 and b:
            b[at % len(b)] ^= 1 << r.randrange(8)
        elif op == 1:
            del b[at:]
        elif op == 2:
            b.insert(at, r.choice([0, 0x0f, 0x1f, 0x3f, 0x7f, 0x80, 0xff, r.randrange(256)]))
        elif op == 3 and b:
            del b[at % len(b)]
        elif op == 4:
            b[at:at] = bytes([0xff] * r.randrange(1, 7))
        elif b:
            b[at % len(b)] = r.randrange(256)
    return bytes(b)


def rand_text(r, alphabet=None, most=12):
    n = r.choice([0, 1, 1, 2, 3, 5, r.randrange(most + 1)])
    if alphabet is None:
        return bytes(r.randrange(256) if r.random() < 0.2 else r.choice(b"abcdef-:/. 019AZ_") for _ in range(n))
    return bytes(r.choice(alphabet) for _ in range(n))


def huff_case(r):
    data = huff(rand_text(r, most=40))
    if r.random() < 0.6:
        data = mutate(r, data)
    if r.random() < 0.15:
        data = bytes(r.randrange(256) for _ in range(r.randrange(12)))
    return "H %s %d" % (hx(data), r.choice([0, 1, 2, 3, 5, 10, 40, 1000, 1000]))


def integer(value, bits, first, r):
    top = (1 << bits) - 1
    if value < top:
        return bytes([first | value])
    out = [first | top]
    value -= top
    while value >= 128:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    if r.random() < 0.05:
        out[-1] |= 128
        out += [128] * r.randrange(6) + [r.choice([0, 0, 1, 16])]
    return bytes(out)


def string(text, r):
    if r.random() < 0.4:
        text = huff(text)
        return integer(len(text), 7, 0x80, r) + text
    return integer(len(text), 7, 0, r) + text


def block(r, entries):
    """A header block; `entries` is about how many the table holds."""
    out = bytearray()
    if r.random() < 0.2:
        out += integer(r.choice([0, 1, 31, 64, 4096, 4097, r.randrange(1 << 16)]), 5, 0x20, r)
    for _ in range(r.randrange(1, 8)):
        kind = r.randrange(9)
        index = r.choice([1, 2, 4, 6, 8, 14, 15, 16, 32, 61, 62, 63, 64, r.randrange(1, 70)])
        if index > 61 and r.random() < 0.6 and entries[0]:
            index = 62 + r.randrange(entries[0])
        name = r.choice([b"a", b"x-long-name", b":path", b":status", b":x", rand_text(r, most=20)])
        value = r.choice([b"", b"v", b"0123456789" * r.randrange(1, 8), rand_text(r, most=30)])
        if kind == 0:
            out += integer(index, 7, 0x80, r)
        elif kind in (1, 2, 3):
            first, bits = [(0, 4), (0x10, 4), (0x40, 6)][kind - 1]
            out += integer(index, bits, first, r) + string(value, r)
            entries[0] += kind == 3
        elif kind in (4, 5, 6, 7):
            first = [0, 0x10, 0x40, 0x40][kind - 4]
            out += bytes([first]) + string(name, r) + string(value, r)
            entries[0] += first == 0x40
        else:
            out += integer(index, 7, 0x80, r)
    return bytes(out)


def decode_case(r):
    entries = [0]
    table = r.choice([64, 100, 128, 256, 4096])
    scratch = r.choice([2, 4, 8, 20, 50, 120, 300, 16384, 16384, 16384])
    size = r.choice([1, 2, 3, 5, 202, 202, 202])
    blocks = []
    for _ in range(r.randrange(1, 5)):
        b = block(r, entries)
        if r.random() < 0.15:
            b = mutate(r, b)
        blocks.append(hx(b))
    return "D %d %d %d %s" % (table, scratch, size, " ".join(blocks))


METHODS = [b"GET", b"POST", b"HEAD", b"PUT", b"OPTIONS", b"DELETE", b"TRACE", b"CONNECT", b"PATCH",
           b"QUERY", b"get", b"Ge T", b"", b"FOO"]
SCHEMES = [b"http", b"https", b"HTTP", b"HtTpS", b"ftp", b"a+b-c.1", b"1a", b"", b"h_t"]
PATHS = [b"/", b"*", b"/a?b#c", b"//x", b"", b"a", b"/a b", b"/\x7f", b"/\xff", b"/\t", b"/!\"", b" /", b"/index.html"]
AUTHS = [b"a", b"host:80", b"host:443", b"HOST:8080", b"[::1]", b"[::1]:80", b"a@b", b"a/b", b"", b"a,b", b"[a", b"a]", b"a b"]
STATUS = [b"200", b"101", b"100", b"103", b"204", b"304", b"404", b"600", b"099", b"2000", b"20", b"2x0", b"", b"999"]
NAMES = [b"host", b"content-length", b"cookie", b"te", b"connection", b"proxy-connection", b"keep-alive",
         b"upgrade", b"transfer-encoding", b"x-a", b"x_a", b"a_b", b"accept", b"Host", b"a b", b"a{", b"x-", b"X-b",
         b":path", b":status", b":authority", b":method", b":scheme", b":protocol", b":", b":bad", b":Path"]
LENGTHS = [b"0", b"1", b"5", b"05", b"00", b"5,5", b"5, 6", b"", b" 5 ", b"5,", b"-1", b"18446744073709551615",
           b"18446744073709551616", b"a"]
VALUES = [b"a", b"", b" a ", b"\ta\t", b"a\r", b"a\n", b"a\x00", b"a\x01", b"a\x7f", b"trailers", b"gzip", b"b=2",
          b"a; b", b" ", b"\xc3\xa9", b"v" * 40]
PROTOCOLS = [b"websocket", b"WebSocket", b"webtransport", b"h2c", b"H2", b"foo", b""]
PSEUDO = {b":authority": (1, AUTHS), b":method": (2, METHODS), b":path": (3, PATHS), b":scheme": (4, SCHEMES),
          b":status": (5, STATUS), b":protocol": (7, PROTOCOLS)}


def pick(r, pool):
    # mostly the first, well formed values, so that many lists get through
    v = r.choice(pool[:2] if r.random() < 0.6 else pool)
    if r.random() < 0.03:
        v = mutate(r, v)
    return v


def pair(r, name):
    if name in PSEUDO:
        number, pool = PSEUDO[name]
        value = pick(r, pool)
        if number < 7 and r.random() < 0.6:
            return "#%d=%s" % (number, hx(value))
    elif name == b"content-length":
        value = pick(r, LENGTHS)
    elif name == b"host":
        value = pick(r, AUTHS)
    else:
        value = pick(r, VALUES)
    return "%s=%s" % (hx(name), hx(value))


def list_of(r, pseudo):
    items = []
    if pseudo:
        names = list(pseudo)
        if r.random() < 0.3:
            names.remove(r.choice(names))
        if r.random() < 0.15:
            names.append(r.choice(list(PSEUDO)))
        if r.random() < 0.3:
            r.shuffle(names)
        items = [pair(r, n) for n in names]
    tidy = r.random() < 0.5
    for _ in range(r.choice([0, 1, 2, 3, 5, 9])):
        name = r.choice(NAMES if r.random() < 0.3 else NAMES[:18])
        if tidy:
            name = r.choice([b"host", b"content-length", b"cookie", b"cookie", b"x-a", b"a_b", b"accept", b"te"])
        if r.random() < 0.02:
            name = mutate(r, name) or b"a"
        item = pair(r, name)
        if r.random() < 0.02:
            # the limit on names, and long values
            long = b"n" * r.choice([255, 256, 300])
            item = "%s=%s" % (hx(long), item.split("=")[1])
        items.append(item)
    if r.random() < 0.05 and len(items) > 1:
        r.shuffle(items)
    return ",".join(items) or "-"


def settings(r):
    rules = r.choice([0, 0, 0, 1 << r.randrange(19), 1 << r.randrange(19), r.getrandbits(19),
                      r.getrandbits(19) & r.getrandbits(19) & r.getrandbits(19)])
    accept = r.choice([0, 1, 0xffffffff])
    max_headers = r.choice([101, 101, 101, 1, 2, 4, 7])
    bufsize = r.choice([16384, 16384, 16384, r.randrange(80, 400)])
    return "%x %x %d %d %d" % (rules, accept, r.random() < 0.3, max_headers, bufsize)


def request_case(r):
    flags = r.choice([0, 1]) | r.choice([0x80, 0x80, 0])
    pseudo = r.choice([(b":method", b":scheme", b":path", b":authority")] * 3
                      + [(b":method", b":scheme", b":path"), (b":method", b":authority"),
                         (b":method", b":scheme", b":path", b":authority", b":protocol")])
    text = list_of(r, pseudo)
    if b":protocol" in pseudo and r.random() < 0.8:
        text = text.replace("#2=" + hx(b"GET"), "#2=" + hx(b"CONNECT"), 1)
        text = "#2=%s,#4=%s,#3=2f,#1=61,%s=%s" % (hx(b"CONNECT"), hx(b"https"), hx(b":protocol"), hx(pick(r, PROTOCOLS)))
    return "Q %s %x 0 ~ %s" % (settings(r), flags, text)


def response_case(r):
    # END_STREAM or not, and what the request leaves: tunnel, extended CONNECT
    flags = r.choice([0, 1, 1, 1]) | r.choice([0, 0, 0, 4, 0x40, 0x44]) | r.choice([0, 0, 0x20])
    upgrade = r.choice(["~", "~", hx(b"websocket"), "-"])
    return "S %s %x 0 %s %s" % (settings(r), flags, upgrade, list_of(r, (b":status",)))


def trailer_case(r):
    return "T %s 0 0 ~ %s" % (settings(r), list_of(r, ()))


def encode_case(r):
    ops = []
    for _ in range(r.randrange(1, 6)):
        k = r.choice("hhhhsmcp")
        value = r.choice([b"", b"a", b"v" * r.choice([2, 126, 127, 128, 254, 255, 256, 16510, 16511]), rand_text(r)])
        if k == "s":
            ops.append("s:%d" % r.choice([200, 204, 206, 304, 400, 404, 500, 100, 101, 201, 999]))
        elif k == "h":
            name = r.choice(NAMES + [b"age", b"via", b"user-agent", b"access-control-allow-origin",
                                     b"strict-transport-security", b"n" * 126, b"n" * 127, b"n" * 300, rand_text(r) or b"q"])
            ops.append("h:%s:%s" % (hx(name), hx(value)))
        elif k == "m":
            ops.append("m:%s" % hx(r.choice([b"GET", b"POST", b"PUT", b"HEAD", b"X" * 130, b"Y"])))
        elif k == "c":
            ops.append("c:%s" % hx(r.choice([b"http", b"https", b"ftp", b"HTTP"])))
        else:
            ops.append("p:%s" % hx(r.choice([b"/", b"/index.html", b"/x", value or b"*"])))
    return "E %d %s" % (r.choice([1, 2, 3, 5, 10, 40, 130, 300, 60000]), " ".join(ops))


GENERATORS = [(huff_case, 2), (decode_case, 4), (request_case, 5), (response_case, 3), (trailer_case, 1),
              (encode_case, 1)]


def cases(seed, count):
    r = random.Random(seed)
    kinds = [g for g, weight in GENERATORS for _ in range(weight)]
    return [r.choice(kinds)(r) for _ in range(count)]


def run(program, lines):
    out = subprocess.run([program], input="".join(l + "\n" for l in lines), capture_output=True, text=True)
    dumps = out.stdout.split(".\n")
    dumps = dumps[:-1]
    if len(dumps) != len(lines):
        raise SystemExit("%s stopped (%s) at: %s\n%s" % (program, out.returncode, lines[len(dumps)], out.stderr[-2000:]))
    return dumps


def compare(harness, tool, seed=1, count=100000):
    lines = cases(seed, count)
    bad = {}
    for at in range(0, len(lines), 500):
        batch = lines[at:at + 500]
        for line, c, rust in zip(batch, run(harness, batch), run(tool, batch)):
            if c != rust:
                key = (line[0], c.split("\n")[0], rust.split("\n")[0])
                if key not in bad or len(line) < len(bad[key][0]):
                    bad[key] = (line, c, rust)
    for line, c, rust in list(bad.values())[:8]:
        print("case:", line[:600], "\nC:\n" + c[:800], "Rust:\n" + rust[:800])
    print("seed %d: %d cases, %d kinds of difference" % (seed, count, len(bad)))


def record(harness):
    r = random.Random(7)
    lines = []
    for gen, weight in GENERATORS:
        kept, seen = [], {}
        for _ in range(4000):
            line = gen(r)
            if len(line) < 700:
                kept.append(line)
        # a few of every kind of outcome
        for line, dump in zip(kept, run(harness, kept)):
            first = dump.split("\n")[0]
            if line[0] == "H":
                first = first.startswith("ret -")
            key = (first, dump.count("\n") > 4)
            seen.setdefault(key, []).append(line)
        per = max(2, 40 * weight // max(1, len(seen)))
        for group in seen.values():
            lines += group[:per]
    dumps = run(harness, lines)
    with open(os.path.join(HERE, "h2.txt"), "w") as f:
        for line, dump in zip(lines, dumps):
            f.write("== %s\n%s" % (line, dump))


if __name__ == "__main__":
    if sys.argv[1] == "compare":
        compare(sys.argv[2], sys.argv[3], *map(int, sys.argv[4:]))
    else:
        record(sys.argv[2])
