#!/usr/bin/env python3
"""Compares HTTP/3 and QPACK with the C functions, and records cases.

    python3 -B record_h3.py compare <harness> <tool> [seed [count]]
    python3 -B record_h3.py record <harness>                  writes h3.txt

The harness includes h3.c, leaves its object out and replaces the multiplexer:
`-Wl,--wrap` for qcc_set_error, _qcc_report_glitch, qcc_report_term_evt,
qcc_abort_stream_read, qcc_reset_stream, qcc_send_stream, qcs_attach_sc,
qcc_stream_can_send and the qcc_*_stream_{rx,tx}buf functions (see the skill
compare-with-c-internals). Every stream has its pending bytes and its receive
buffer, and the loop of qcc_decode_qcs() calls h3_rcv_buf(). The tool reads the
same case lines and prints what `../support/h3.rs` dumps:

    H client hardening accept relaxed maxhdr bufsize maxrewrite op...
        o<id> opens a stream, d<id>:<hex>:<fin> gives it bytes, r<id> empties
        its receive buffer, h<id> says that it carries a HEAD, s and g write
        SETTINGS and GOAWAY
    T q|s|t maxhdr room pending drop block...    h3_*_send()
    E capacity field...                          qpack_encode_*()
    D list scratch section                       qpack_decode_fs()
"""
import os, random, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from record_h2 import (AUTHS, LENGTHS, METHODS, NAMES, PATHS, SCHEMES, STATUS, VALUES, hx, huff,
                       integer, mutate, pick, rand_text, run)


def varint(value, r=None):
    """Mostly the shortest encoding."""
    size = 0 if value < 64 else 1 if value < 1 << 14 else 2 if value < 1 << 30 else 3
    if r and r.random() < 0.05:
        size = r.randrange(size, 4)
    return (value | size << (8 * (1 << size) - 2)).to_bytes(1 << size, "big")


def frame(kind, payload, r):
    return varint(kind, r) + varint(len(payload), r) + payload


def static_names():
    src = open(os.path.join(HERE, "../../src/h3/qpack/table.rs")).read()
    out = {}
    body = src.split("= [\n", 1)[1].split("\n];")[0]
    pairs = re.findall(r'\(\s*b"(.*?)",\s*b"(.*?)",?\s*\)', body)
    assert len(pairs) == 99
    for index, (name, value) in enumerate(pairs):
        out.setdefault(name.encode(), []).append((index, value.encode()))
    return out


STATIC = static_names()


def string(text, r, bits, first):
    if r.random() < 0.3:
        text = huff(text)
        return integer(len(text), bits, first | 1 << bits, r) + text
    return integer(len(text), bits, first, r) + text


def field(name, value, r):
    entries = STATIC.get(name)
    if entries:
        for index, known in entries:
            if known == value and r.random() < 0.7:
                return integer(index, 6, 0xc0, r)
        if r.random() < 0.7:
            return integer(r.choice(entries)[0], 4, r.choice([0x50, 0x70]), r) + string(value, r, 7, 0)
    return string(name, r, 3, r.choice([0x20, 0x30])) + string(value, r, 7, 0)


def section(fields, r):
    prefix = bytes([0, 0])
    if r.random() < 0.04:
        prefix = integer(r.choice([0, 0, 1, 300]), 8, 0, r) + integer(r.choice([0, 5, 200]), 7, r.choice([0, 128]), r)
    out = bytearray(prefix)
    for name, value in fields:
        out += field(name, value, r)
    if r.random() < 0.08:
        out = bytearray(mutate(r, bytes(out)))
    if r.random() < 0.02:
        out += bytes([r.choice([0, 0x10, 0x80, 0xff])])
    return bytes(out)


def regular(r, names):
    name = r.choice(names)
    if r.random() < 0.02:
        name = mutate(r, name)
    if name == b"content-length":
        return name, pick(r, LENGTHS)
    if name == b"host":
        return name, pick(r, AUTHS)
    if name == b"te":
        return name, r.choice([b"trailers", b"trailers,", b"xtrailers", b"trailers x", b"gzip", b""])
    return name, pick(r, VALUES)


TIDY = [b"host", b"content-length", b"cookie", b"cookie", b"x-a", b"a_b", b"accept", b"te", b"user-agent"]


def field_list(r, pseudo):
    items = []
    names = list(pseudo)
    if names and r.random() < 0.15:
        names.remove(r.choice(names))
    if names and r.random() < 0.08:
        names.append(r.choice([b":method", b":path", b":status", b":authority", b":scheme", b":protocol", b":x"]))
    if names and r.random() < 0.1:
        r.shuffle(names)
    pools = {b":method": METHODS + [b"CONNECTX"], b":path": PATHS, b":scheme": SCHEMES,
             b":authority": AUTHS, b":status": STATUS}
    for name in names:
        items.append((name, pick(r, pools.get(name, VALUES))))
    tidy = r.random() < 0.7
    for _ in range(r.choice([0, 0, 1, 1, 2, 3, 5, 9])):
        items.append(regular(r, TIDY if tidy else NAMES))
    return items


def request_fields(r):
    return field_list(r, [b":method", b":scheme", b":path", b":authority"])


def response_fields(r):
    return field_list(r, [b":status"])


def headers_frame(r, fields):
    return frame(1, section(fields, r), r)


def message_stream(r, client):
    """What a peer sends on a request stream."""
    out = bytearray()
    if client:
        for _ in range(r.choice([0, 0, 0, 1, 2])):
            out += headers_frame(r, [(b":status", r.choice([b"100", b"103", b"199"]))] + field_list(r, []))
    head = response_fields(r) if client else request_fields(r)
    out += headers_frame(r, head)
    for _ in range(r.choice([0, 0, 1, 1, 2, 4])):
        out += frame(0, bytes(r.choice(b"abc") for _ in range(r.choice([0, 1, 3, 5, 5, 40, 300, 2000]))), r)
    if r.random() < 0.3:
        out += headers_frame(r, field_list(r, []) if r.random() < 0.9 else [(b":status", b"200")])
    if r.random() < 0.25:
        parts = bytes(out)
        extra = frame(r.choice([0x21, 0x40, 0xa, 0xc, 0xe, 0x1f * 7 + 0x21, (1 << 32), (1 << 32) + 1, (1 << 62) - 1]),
                      bytes(r.choice([0, 1, 5, 40, 3000])), r)
        at = r.choice([0, len(parts)])
        out = bytearray(parts[:at] + extra + parts[at:])
    if r.random() < 0.08:
        out += frame(r.choice([2, 3, 4, 5, 6, 7, 8, 9, 0xd, 0, 1]), bytes(r.randrange(256) for _ in range(r.randrange(4))), r)
    if r.random() < 0.08:
        out = bytearray(mutate(r, bytes(out)))
    return bytes(out)


def settings_frame(r):
    out = bytearray()
    for _ in range(r.choice([0, 1, 3, 3, 6])):
        ident = r.choice([1, 6, 7, 1, 6, 7, 0, 2, 3, 4, 5, 8, 33, 63, 64, 100, r.randrange(1 << 20)])
        out += varint(ident, r) + varint(r.choice([0, 1, 100, 4096, (1 << 62) - 1]), r)
    if r.random() < 0.08:
        out = bytearray(mutate(r, bytes(out)))
    return frame(4, bytes(out), r)


def control_stream(r):
    out = bytearray(varint(0, r))
    if r.random() < 0.9:
        out += settings_frame(r)
    for _ in range(r.choice([0, 0, 1, 2, 4])):
        kind = r.choice([7, 7, 7, 0xd, 0xd, 3, 0x21, 4, 0, 1, 5, 2, 9, 0xe, (1 << 32) + 7])
        if kind == 4:
            out += settings_frame(r)
            continue
        payload = varint(r.choice([0, 4, 8, 12, 100, 1 << 20]), r)
        if r.random() < 0.15:
            payload = r.choice([b"", payload + b"\0", payload[:-1], bytes(r.choice([0, 5000, 20000]))])
        out += frame(kind, payload, r)
    if r.random() < 0.08:
        out = bytearray(mutate(r, bytes(out)))
    return bytes(out)


def qpack_stream(r, encoder):
    out = bytearray(varint(2 if encoder else 3, r))
    for _ in range(r.choice([0, 1, 2, 3])):
        if encoder:
            out.append(r.choice([0x20, 0x20, 0x60, 0xa0, 0xe0, 0x21, 0x3f, 0x40, 0x80, 0x00, r.randrange(256)]))
        else:
            first, bits = r.choice([(0x80, 7), (0x40, 6), (0x80, 7), (0x40, 6), (0, 6)])
            value = r.choice([0, 4, 62, 63, 64, 127, 128, 1 << 30, (1 << 62) - 1, 1 << 62, 1 << 70])
            item = integer(value, bits, first, r)
            if r.random() < 0.2:
                item = bytes([first | (1 << bits) - 1]) + b"\x80" * r.randrange(12) + r.choice([b"", b"\0", b"\x7f"])
            out += item
    return bytes(out)


def other_stream(r):
    kind = r.choice([1, 4, 0x21, 33, 1 << 20, 0, 2, 3])
    return varint(kind, r) + rand_text(r, most=20)


def cuts(r, data):
    if not data:
        return [b""]
    if len(data) < 400 and r.random() < 0.04:
        return [data[i:i + 1] for i in range(len(data))]
    points = sorted(r.randrange(len(data) + 1) for _ in range(r.choice([0, 0, 1, 2, 3, 6])))
    return [data[a:b] for a, b in zip([0] + points, points + [len(data)])]


def connection_case(r):
    client = r.random() < 0.35
    rules = r.choice([0, 0, 0, 1 << r.randrange(19), 1 << r.randrange(19), r.getrandbits(19),
                      r.getrandbits(19) & r.getrandbits(19) & r.getrandbits(19)])
    bufsize = r.choice([16384] * 6 + [r.randrange(200, 600), 1100, 4096])
    head = "H %d %x %x %d %d %d %d" % (client, rules, r.choice([0, 1, 0xffffffff]), r.random() < 0.3,
                                      r.choice([101, 101, 101, 1, 2, 4, 7]), bufsize,
                                      r.choice([0, 0, 40, 100, bufsize // 2]))
    plans = []
    bidi = 0
    uni = 3 if client else 2
    for _ in range(r.choice([1, 1, 2, 3])):
        kind = r.choice([0, 0, 0, 0, 1, 1, 2, 3, 4])
        if kind == 0:
            ident, data = bidi, message_stream(r, client)
            bidi += 4
        else:
            ident, data = uni, [control_stream(r), qpack_stream(r, r.random() < 0.5), other_stream(r),
                               control_stream(r)][kind - 1]
            uni += 4
        parts = cuts(r, data)
        fin = r.random() < (0.6 if kind == 0 else 0.1)
        ops = ["d%d:%s:%d" % (ident, hx(p), fin and i == len(parts) - 1) for i, p in enumerate(parts)]
        if fin and r.random() < 0.3:
            ops = ["d%d:%s:0" % (ident, hx(p)) for p in parts] + ["d%d:-:1" % ident]
        if r.random() < 0.3:
            for _ in range(r.randrange(1, 4)):
                ops.insert(r.randrange(1, len(ops) + 1), "r%d" % ident)
                if r.random() < 0.6:
                    ops.append("d%d:-:0" % ident)
        if client and kind == 0 and r.random() < 0.3:
            ops.insert(0, "h%d" % ident)
        plans.append(["o%d" % ident] + ops)
    ops = []
    while plans:
        plan = r.choice(plans)
        ops.append(plan.pop(0))
        if not plan:
            plans.remove(plan)
    if r.random() < 0.15:
        # the side which said GOAWAY opens no further request
        ops.insert(len(ops) if client else r.randrange(len(ops) + 1), r.choice(["g", "g", "s"]))
    return head + " " + " ".join(ops)


def block(kind, *parts):
    return ":".join([kind] + [p if isinstance(p, str) else hx(p) for p in parts])


TARGETS = PATHS + [b"http://a/b", b"https://u@h:80/x?y", b"ftp://a?q", b"h://@x/", b"host:443", b"?a", b"x://",
                   b"://a", b"a:/b", b"http://a", b"http://u@v@w/#f"]
SENT = NAMES[:18] + [b"te", b"te", b"host", b"x-" + b"n" * 130, b"a" * 7]
SENT_VALUES = VALUES + [b"trailers", b"trailers, deflate", b"xtrailers,", b"trailersx", b"v" * 126, b"v" * 127,
                        b"v" * 130, b"v" * 255]


def send_case(r):
    kind = r.choice("qsst")
    max_headers = r.choice([101, 101, 2, 3, 5])
    room = r.choice([16384, 16384, r.randrange(3, 40), r.randrange(20, 300), r.randrange(100, 900)])
    pending = kind != "q" and r.random() < 0.2
    blocks = []
    if kind == "q":
        flags = "%x" % r.choice([0x22, 0x2a, 0xa2 | 0x100, 0x2a2, 0x80, 0x1a2, 0])
        blocks.append(block("Q", r.choice(METHODS[:6] + [b"CONNECT", b"TRACE", b"PATCH", b"X" * 130]),
                            r.choice(TARGETS[:1] * 3 + TARGETS) or b"/", flags))
    elif kind == "s":
        status = r.choice([200, 200, 204, 304, 404, 503, 100, 103, 206, 302, 400, 403, 421, 425, 500, 201, 999,
                           101, 99, 1000])
        blocks.append(block("S", str(status), "%x" % r.choice([0x22, 0x20])))
    mark = "t" if kind == "t" else "h"
    for _ in range(r.choice([0, 1, 1, 2, 3, 6])):
        name = r.choice(SENT)
        blocks.append(block(mark, name, r.choice(SENT_VALUES)))
    blocks.append("z" if kind == "t" else "e")
    return "T %s %d %d %d %d %s" % (kind, max_headers, room, pending, kind == "t" and r.random() < 0.1,
                                    " ".join(blocks))


def encode_case(r):
    ops = []
    for _ in range(r.randrange(1, 6)):
        k = r.choice("hhhhsmcpax")
        value = r.choice([b"", b"a", b"v" * r.choice([2, 7, 126, 127, 128, 254, 255, 256, 16510, 16511]),
                          rand_text(r)])
        if k == "s":
            ops.append("s:%d" % r.choice([200, 204, 206, 304, 400, 404, 500, 100, 101, 201, 999]))
        elif k == "h":
            name = r.choice(NAMES + [b"n" * 6, b"n" * 7, b"n" * 134, b"n" * 300, rand_text(r) or b"q"])
            ops.append(block("h", name, value))
        elif k == "m":
            ops.append(block("m", r.choice([b"GET", b"POST", b"PUT", b"HEAD", b"X" * 130, b"PATCH"])))
        elif k == "c":
            ops.append(block("c", r.choice([b"http", b"https", b"ftp", b"HTTP"])))
        elif k == "x":
            ops.append("x:-")
        elif k == "a":
            ops.append(block("a", value or b"h"))
        else:
            ops.append(block("p", r.choice([b"/", b"/index.html", b"/x", value or b"*"])))
    return "E %d %s" % (r.choice([1, 2, 3, 4, 5, 6, 7, 10, 40, 130, 132, 135, 300, 60000]), " ".join(ops))


def decode_case(r):
    data = section(field_list(r, r.choice([[], [b":status"], [b":method", b":path"]])), r)
    if r.random() < 0.3:
        data = bytes([0, 0]) + bytes(r.choice([r.randrange(256), 0xff, 0x80, 0x7f, 0x27, 0x0f, 0, 0x5f, 0xc0 | 62])
                                     for _ in range(r.randrange(14)))
    if r.random() < 0.1:
        data = data[:r.randrange(len(data) + 1)]
    return "D %d %d %s" % (r.choice([1, 2, 3, 5, 202, 202]),
                           r.choice([1, 2, 3, 5, 10, 20, 50, 16384, 16384]), hx(data))


GENERATORS = [(connection_case, 12), (send_case, 4), (encode_case, 1), (decode_case, 4)]


def cases(seed, count):
    r = random.Random(seed)
    kinds = [g for g, weight in GENERATORS for _ in range(weight)]
    return [r.choice(kinds)(r) for _ in range(count)]


def compare(harness, tool, seed=1, count=100000):
    bad = {}
    done = 0
    r = random.Random(seed)
    kinds = [g for g, weight in GENERATORS for _ in range(weight)]
    while done < count:
        batch = [r.choice(kinds)(r) for _ in range(min(500, count - done))]
        done += len(batch)
        for line, c, rust in zip(batch, run(harness, batch), run(tool, batch)):
            if c != rust:
                first = next((a, b) for a, b in zip(c.split("\n") + ["-"] * 99, rust.split("\n") + ["-"] * 99)
                             if a != b)
                key = (line[0], first[0].split(" ")[0], first[1].split(" ")[0])
                if key not in bad or len(line) < len(bad[key][0]):
                    bad[key] = (line, c, rust, first)
    for line, c, rust, first in list(bad.values())[:6]:
        print("case:", line[:700], "\nfirst difference: C %s / Rust %s" % (first[0][:300], first[1][:300]),
              "\nC:\n" + c[:600], "Rust:\n" + rust[:600])
    print("seed %d: %d cases, %d kinds of difference" % (seed, count, len(bad)))


def record(harness):
    r = random.Random(7)
    lines = []
    for gen, weight in GENERATORS:
        kept, seen = [], {}
        for _ in range(12000):
            line = gen(r)
            if len(line) < 500:
                kept.append(line)
        # a few of every kind of outcome
        for line, dump in zip(kept, run(harness, kept)):
            words = [l.split(" ")[0] + (l.split(" ")[1] if l.startswith(("close", "reset", "ret", "stop")) else "")
                     for l in dump.split("\n")]
            seen.setdefault((line[:3], tuple(sorted(set(words)))), []).append(line)
        per = max(1, 60 * weight // max(1, len(seen)))
        for group in list(seen.values())[:400]:
            lines += sorted(group, key=len)[:per]
    dumps = run(harness, lines)
    with open(os.path.join(HERE, "h3.txt"), "w") as f:
        for line, dump in zip(lines, dumps):
            f.write("== %s\n%s" % (line, dump))


if __name__ == "__main__":
    if sys.argv[1] == "compare":
        compare(sys.argv[2], sys.argv[3], *map(int, sys.argv[4:]))
    else:
        record(sys.argv[2])
