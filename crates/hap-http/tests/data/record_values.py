#!/usr/bin/env python3
"""Compares hap-http with the C functions, and records values.txt.

    record_values.py record HARNESS
    record_values.py compare HARNESS DUMPER m|f|x COUNT SEED

HARNESS is a C program linked with the reference (see the compare-with-c-internals
skill) that reads one case per line and prints what `../support/values.rs` prints
for it, followed by a line with `.`; DUMPER is the Rust program doing the same.
A case is `bufsize op;op;...`, an operation a letter and arguments in hex:
Q flags method uri version / R flags version code reason (start lines), H name
value, E, D data, M (end of message), o (drop the first block): the message;
a name value authority, f kind name full continue, v data authority, r name value
authority, d, A data, P data: header operations (kind e exact, p prefix, s suffix,
b substring), with htx_* results and the context's value printed; m u p q s n N:
start line operations; X raw (http_str_to_htx); C K U L G I: the value helpers.
"""

import random
import re
import subprocess
import sys

def h(b):
    return b.hex() or "-"

def op(name, *args):
    return ",".join([name] + [h(a if isinstance(a, bytes) else str(a).encode()) for a in args])

R = random

NAMES = [b"host", b"a", b"ab", b"x-a", b"cookie", b"Host", b"xa", b""]
def name():
    return R.choice(NAMES[:-1])

def pad(n):
    return R.choice([b"v", b"w"]) * n

def value(big):
    k = R.random()
    if k < 0.08:
        return pad(R.randrange(big))
    parts = []
    for _ in range(R.randrange(0, 5)):
        parts.append(R.choice([b"x", b"yy", b",", b", ", b" ", b"\t", b'"', b'"a,b"', b"\\", b"h:80", b"a.b", b"", b"zzzzzzzz"]))
    return b"".join(parts)

def uri(big):
    u = R.choice([b"/", b"/p?q=1", b"*", b"", b"h:443", b"http://h", b"http://h:80/p", b"https://u@h:443?x", b"HTTP://a.b:81/", b"ftp://h/x",
                  b"http:///x", b"foo:bar", b"x://", b"http://h:", b"/a?b?c", b"?x", b"httpx://h#f", b"h", b"http://host"])
    if R.random() < 0.08:
        u += pad(R.randrange(big))
    return u

def host_value(big):
    return R.choice([b"h", b"h:80", b"h:443", b"a.b:81", b"u@h", b"", value(big)])

def message_case():
    size = R.choice([R.randrange(100, 260), R.randrange(150, 450), R.randrange(300, 900), 16384])
    big = min(size, 600)
    ops = []
    if R.random() < 0.75:
        meth = R.choice([b"GET", b"GET", b"CONNECT", b"OPTIONS", b"PATCH"])
        flags = R.choice([0, 0x22, 0x5a2, 0x582, 0xc22, 0x400, 0x480])
        ops.append(op("Q", "%x" % flags, meth, uri(big), b"HTTP/1.1"))
    else:
        ops.append(op("R", "21", b"HTTP/1.1", R.choice([b"200", b"404"]), b"OK"))
    for _ in range(R.randrange(0, 7)):
        n = name()
        ops.append(op("H", n, host_value(big) if n.lower() == b"host" else value(big)))
    if R.random() < 0.9:
        ops.append("E")
    for _ in range(R.choice([0, 0, 0, 1, 2])):
        ops.append(op("D", pad(R.randrange(1, big))))
    if R.random() < 0.2:
        ops.append("M")
    popped = False
    for _ in range(R.randrange(1, 40)):
        k = R.choice("aaaffffffvvvrrdddddAAPPmupqsnNDo")
        if k in ("mupqN" if ops[0][0] == "R" else "sn") or (k in "mupqsnN" and popped):
            continue
        if k == "a":
            n = name()
            ops.append(op("a", n, host_value(big) if n.lower() == b"host" else value(big), R.choice("001")))
        elif k == "f":
            kind = R.choice("eeeeepsb")
            n = R.choice([name(), name(), b"", b"-a", b"a", b"X-", b"oo"])
            ops.append(op("f", kind, n, R.choice("001"), R.choice("011")))
        elif k == "v":
            ops.append(op("v", R.choice([value(big), host_value(big), value(big)]), R.choice("01")))
        elif k == "r":
            n = name()
            v = host_value(big) if n.lower() == b"host" else value(big)
            ops.append(op("r", n, v, R.choice("001")))
        elif k == "d":
            ops.append("d")
        elif k in "AP":
            ops.append(op(k, value(big)))
        elif k == "m":
            ops.append(op("m", R.choice([b"GET", b"POST", b"CONNECT", b"X" * R.randrange(1, big)])))
        elif k == "u":
            ops.append(op("u", uri(big)))
        elif k == "p":
            ops.append(op("p", R.choice([b"/", b"/new/path", b"", b"/x?y", pad(R.randrange(big))]), R.choice("01")))
        elif k == "q":
            ops.append(op("q", R.choice([b"?", b"?a=1", b"??", b"?" + pad(R.randrange(big))])))
        elif k == "s":
            ops.append(op("s", R.choice([b"200", b"999", b"65537", b"3xx", b"302"]), R.choice([b"", b"Found", pad(R.randrange(big))]), R.choice("01")))
        elif k == "n":
            ops.append(op("n", R.choice([b"", b"Fine", pad(R.randrange(big))])))
        elif k == "N":
            ops.append("N")
        elif k == "D":
            ops.append(op("D", pad(R.randrange(1, big))))
        elif k == "o":
            if R.random() < 0.3:
                ops.append("o")
                popped = True
    return "%d %s" % (size, ";".join(ops))

def function_case():
    def text(alpha, n):
        return b"".join(R.choice(alpha) for _ in range(R.randrange(n)))
    k = R.choice("CKULGI")
    if k == "C":
        t = text([b"a", b"b", b"=", b";", b",", b" ", b"\t", b'"', b"\\", b"$", b"c"], 16)
        o = op("C", t, R.choice([b"", b"a", b"ab", b"b"]), R.choice("01"))
    elif k == "K":
        t = text([b"a", b"b", b"=", b";", b",", b" ", b"\t", b'"', b"\\", b"$"], 16)
        o = op("K", t, R.choice("01"))
    elif k == "U":
        t = text([b"a", b"b", b"=", b"=", b"&", b";", b"?", b"A", b"#", b"1"], 18)
        o = op("U", t, R.choice([b"", b"a", b"ab", b"A", b"b", b"a&", b"="]), R.choice([b"?", b"#", b"="]), R.choice("01"))
    elif k == "L":
        t = text([b"a", b"H", b":", b" ", b"\t", b"/", b"1", b"2", b"{", b"\x80", b"x"], 16)
        if R.random() < 0.2:
            t = R.choice([b"200 OK", b"65535 x", b"4294967296 y", b" 99999999999 z", b"302"])
        o = op("L", t)
    elif k == "G":
        a = [b"e", b"n", b"-", b"E"]
        o = op("G", text(a, 6), text(a, 6))
    else:
        o = op("I", R.choice([200, 400, 500, 502, 503, 504, 401, 418, R.randrange(0, 1000), R.randrange(65536)]))
    return "16384 " + o

def raw_case():
    st = R.choice([b"HTTP/1.1", b"HTTP/1.0", b"HTTP/2.0", b"HTTP/0.9", b"ABCDEFGH", b"HTTP/1.11", b"HTTP", b"http/1.1"])
    code = R.choice([b"200", b"200", b"204", b"304", b"100", b"101", b"102", b"503", b"99", b"2000", b""])
    reason = R.choice([b"OK", b"", b"Service  Unavailable"])
    msg = R.choice([b"", b"", b"\r\n"]) + st + b" " + code + (b" " + reason if reason or R.random() < .5 else b"") + R.choice([b"\r\n", b"\n"])
    body = R.choice([b"", b"", b"hello", pad(R.randrange(1, 400))])
    for _ in range(R.randrange(0, 5)):
        n = R.choice([b"Content-Length", b"content-length", b"Transfer-Encoding", b"Connection", b"Upgrade", b"X-A", b"Host", b"a b", b"x_y", b""])
        low = n.lower()
        if low == b"content-length":
            v = R.choice([b"%d" % len(body), b"%d" % len(body), b"0", b"5", b"05", b"5,5", b"5, 6", b"x", b""])
        elif low == b"transfer-encoding":
            v = R.choice([b"chunked", b"gzip", b"gzip, chunked", b"chunked, gzip", b""])
        elif low == b"connection":
            v = R.choice([b"close", b"keep-alive", b"close, x", b"upgrade", b"", b",", b" close , ,x, "])
        elif low == b"upgrade":
            v = R.choice([b"h2c", b"websocket", b"h2c, x", b"a,,b,", b",", b""])
        else:
            v = R.choice([b"1", b"", b" a \t", b"a\r\n b", b"\x00", b"\x01", b"\x80", pad(R.randrange(300))])
        msg += n + b":" + R.choice([b" ", b""]) + v + R.choice([b"\r\n", b"\r\n", b"\n"])
    if R.random() < 0.93:
        msg += R.choice([b"\r\n", b"\r\n", b"\n"])
    msg += body
    if R.random() < 0.1:
        msg = msg[:R.randrange(len(msg) + 1)]
    if R.random() < 0.05:
        msg += b"x: y\r\n" * R.randrange(90, 110)
    size = R.choice([R.randrange(100, 500), 1024, 16384])
    return "%d %s" % (size, op("X", msg))

def run(binary, cases):
    p = subprocess.run([binary], input=("\n".join(cases) + "\n").encode(), stdout=subprocess.PIPE, timeout=120)
    out = p.stdout.decode().split("\n.\n")
    return out, p.returncode


def pack(text):
    """Runs of a byte in hex text as `xx*count;`, as tests/values.rs does."""
    return re.sub(r"([0-9a-f]{2})\1{11,}", lambda m: "%s*%d;" % (m.group(1), len(m.group(0)) // 2), text)


def record(harness):
    R.seed(1)
    lines, total = [], 0
    for gen, count in ((message_case, 260), (function_case, 200), (raw_case, 120)):
        kept = 0
        while kept < count:
            case = gen()
            out, rc = run(harness, [case])
            if rc:
                sys.exit("harness failed on " + case)
            line = pack(case) + "\t" + pack(out[0].rstrip(".\n").replace("\n", "|") + "|")
            if len(line) < 3000:
                lines.append(line)
                kept += 1
    path = __file__.rsplit("/", 1)[0] + "/values.txt"
    with open(path, "w") as f:
        f.write("".join(line + "\n" for line in lines))
    print(len(lines), "cases in", path)


def compare(harness, dumper, which, total, seed):
    gen = {"m": message_case, "f": function_case, "x": raw_case}[which]
    R.seed(seed)
    worst, bad = {}, 0
    for _ in range(total // 500):
        cases = [gen() for _ in range(500)]
        a, rc = run(harness, cases)
        b, _ = run(dumper, cases)
        if rc:
            print("harness died", rc, "at", cases[len(a) - 1][:600])
        for case, x, y in zip(cases, a, b):
            if x == y:
                continue
            bad += 1
            xl, yl = x.split("\n"), y.split("\n")
            i = next((i for i, (p, q) in enumerate(zip(xl, yl)) if p != q), min(len(xl), len(yl)) - 1)
            size, ops = case.split(" ", 1)
            ops = ops.split(";")
            if which == "m":
                ops = ops[: i + 1]
            key = xl[i][:1] + ops[-1][:1]
            found = (size + " " + ";".join(ops), xl[i], yl[i])
            if key not in worst or len(found[0]) < len(worst[key][0]):
                worst[key] = found
    print("differences:", bad)
    for key, (case, x, y) in list(worst.items())[:6]:
        n = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
        print("==", key, pack(case)[:700])
        print(" C :", x[max(0, n - 100) : n + 150])
        print(" Rs:", y[max(0, n - 100) : n + 150])


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2])
    else:
        compare(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]))
