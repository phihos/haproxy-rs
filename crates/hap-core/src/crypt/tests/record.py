#!/usr/bin/env python3
"""crypt(3) of the system's libcrypt (libxcrypt, what the reference links) as the judge of ours.

  record.py fuzz <probe> [seed] [seconds]   random and damaged settings, compared with a program that
                                            reads `<hex phrase> <hex setting>` lines and answers each
                                            with the hex hash or `-`
  record.py record                          writes vectors.txt, which `cargo test` checks

The probe is a dozen lines around hap_core::crypt::crypt. Costs are kept small; METHODS=large (or 7,y,...) narrows the methods. Only made-up
passwords and hashes go in here.
"""
import ctypes, errno, os, random, resource, subprocess, sys, time

# A setting may ask for any amount of memory: neither side gets more than this.
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))

lib = ctypes.CDLL("libcrypt.so.1", use_errno=True)
lib.crypt.restype = ctypes.c_char_p
lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]


out_of_memory = 0


def reference(phrase, setting):
    global out_of_memory
    ctypes.set_errno(0)
    r = lib.crypt(phrase, setting)
    out_of_memory += ctypes.get_errno() == errno.ENOMEM
    return None if r is None or r.startswith(b"*") else r


A = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
R = random.Random()


def chars(n, of=A):
    return bytes(R.choice(of) for _ in range(n))


def var(value, low):
    """yescrypt's variable length integers."""
    value -= low
    start, end, count, bits = 0, 47, 1, 0
    while value >= (end + 1 - start) << bits:
        value -= (end + 1 - start) << bits
        start = end + 1
        end = start + (62 - end) // 2
        count += 1
        bits += 6
    out = [A[start + (value >> bits)]]
    for _ in range(count - 1):
        bits -= 6
        out.append(A[(value >> bits) & 63])
    return bytes(out)


def fixed(v):
    return bytes(A[(v >> s) & 63] for s in range(0, 30, 6))


def b64(data):
    out = b""
    for i in range(0, len(data), 3):
        g = data[i : i + 3]
        v = int.from_bytes(g, "little")
        out += bytes(A[(v >> 6 * k) & 63] for k in range((8 * len(g) + 5) // 6))
    return out


def salt(most):
    if R.random() < 0.8:
        return chars(R.randrange(most + 1))
    return bytes(R.randrange(0x21, 0x7F) for _ in range(R.randrange(most + 3)))


def yescrypt_setting():
    flavour = R.choice([0, 1, 47, 47, 47, 2, 46, 48, 3])
    s = var(flavour, 0) + var(R.choice([1, 2, 3, 4, 6, 8, 10]), 1) + var(R.choice([1, 2, 4, 8]), 1)
    have = R.choice([0] * 6 + [1, 2, 3, 4, 8, 16, 31])
    if have:
        s += var(have, 1)
        if have & 1:
            s += var(R.choice([2, 3, 4, 5, 8]), 2)
        if have & 2:
            s += var(R.choice([1, 2, 3, 4]), 1)
        if have & 4:
            s += var(1, 1)
        if have & 8:
            s += var(R.choice([1, 4]), 1)
    r = R.random()
    if r < 0.7:
        raw = bytes(R.randrange(256) for _ in range(R.choice([0, 1, 2, 3, 8, 16, 32, 63, 64, 65])))
        return s + b"$" + b64(raw)
    return s + b"$" + chars(R.randrange(12))


def large_yescrypt_setting():
    """Large enough for the smaller run which yescrypt makes first."""
    log2_n, r = R.choice([(8, 512), (9, 256), (10, 128), (11, 64), (12, 32), (12, 40), (13, 16)])
    flavour = R.choice([47, 47, 47, 1, 0])
    s = var(flavour, 0) + var(log2_n, 1) + var(r, 1)
    p, t = R.choice([1, 1, 2, 3, 4, 8, 17]), R.choice([0, 0, 1, 2, 3]) if flavour else 0
    have = (p > 1) | 2 * (t > 0)
    if have:
        s += var(have, 1) + (var(p, 2) if p > 1 else b"") + (var(t, 1) if t else b"")
    return R.choice([b"$y$", b"$y$", b"$gy$"]) + s + b"$" + b64(bytes(R.randrange(256) for _ in range(12)))


def setting(method):
    if method == "large":
        return large_yescrypt_setting()
    if method == "des":
        return chars(2) + R.choice([b"", chars(11), chars(R.randrange(30))])
    if method == "bsdi":
        count = R.choice([0, 1, 2, 25, 725, R.randrange(3000)])
        return b"_" + fixed(count)[:4] + chars(4) + R.choice([b"", chars(11)])
    if method in ("1", "5", "6"):
        rounds = b""
        if method != "1" and R.random() < 0.4:
            rounds = b"rounds=%s$" % R.choice(
                [b"1000", b"1001", b"5000", b"999", b"0", b"01000", b"1000000000", b"99999999999999999999",
                 b"+1000", b"-1", b"1000x", b""])
        return b"$%s$" % method.encode() + rounds + salt(20) + R.choice([b"", b"$", b"$" + chars(20)])
    if method == "2":
        head = b"$2%s$%s$" % (R.choice([b"a", b"b", b"x", b"y", b"b", b"y", b"c"]),
                              R.choice([b"04"] * 8 + [b"05", b"03", b"00", b"32", b"4", b"40"]))
        return head + R.choice([chars(22), chars(22), chars(22), chars(21), chars(22) + chars(31)])
    if method == "3":
        return b"$3$" + R.choice([b"", salt(30)])
    if method == "sha1":
        n = R.choice([b"1", b"2", b"0", b"", b"100", b"+5", b"-18446744073709551615", b"007", b"12x"])
        return b"$sha1$" + n + b"$" + R.choice([chars(R.randrange(1, 70)), chars(8), b"", salt(12),
                                                chars(R.randrange(330, 350))]) + R.choice([b"", b"$", b"$" + chars(28)])
    if method == "md5":
        rounds = b""
        if R.random() < 0.4:
            rounds = b"rounds=%s$" % R.choice(
                [b"1", b"904", b"4294963200", b"4294963201", b"4294967295", b"4294967296", b"01", b"0"])
        return b"$md5%s" % R.choice([b"$", b",", b"$", b"x"]) + rounds + salt(10) + R.choice(
            [b"", b"$", b"$$", b"$x", b"$$" + chars(22), chars(R.choice([340, 355, 356, 360]))])
    if method == "7":
        s = bytes([A[R.choice([0, 1, 2, 3, 4, 6, 8, 10])]]) + fixed(R.choice([0, 1, 2, 4, 8])) + fixed(
            R.choice([0, 1, 1, 2, 5]))
        return b"$7$" + s + salt(30) + R.choice([b"", b"$", b"$" + chars(43), b"$$x$" + chars(3)])
    if method in ("y", "gy"):
        s = b"$%s$" % method.encode() + yescrypt_setting()
        return s + R.choice([b"", b"$", b"$" + chars(43), b"$" + chars(R.randrange(60))])
    return R.choice([b"", b"$", b"x", b"*0", b"*1", b"!", b"$9$abc", b"{SHA}x", b"$2$05$", b"__",
                     chars(R.randrange(3)), b"$" + salt(20)])


METHODS = ["des", "bsdi", "1", "5", "6", "2", "3", "sha1", "md5", "7", "y", "gy", "other"]


def phrase():
    n = R.choice([0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 55, 64, 71, 72, 73, 128, 129, R.randrange(20),
                  R.randrange(20), 255, 511, 512, 600])
    kind = R.random()
    if kind < 0.4:
        return chars(n)
    if kind < 0.6:
        return bytes(R.choice([0xFF, 0xA3, 0x80, 0x34, 0x7F]) for _ in range(n))
    return bytes(R.randrange(1, 256) for _ in range(n))


def damage(s):
    s = bytearray(s)
    for _ in range(R.randrange(1, 3)):
        at = R.randrange(len(s) + 1)
        k = R.randrange(4)
        if k == 0:
            del s[at:]
        elif k == 1 and at < len(s):
            del s[at]
        elif k == 2:
            s.insert(at, R.choice(b"$./a9z,=_!*: \x7f\xc3"))
        elif at < len(s):
            s[at] = R.choice(b"$./0A9z,=_-+")
    return bytes(s).replace(b"\0", b"")


def digits(s, after, at=0):
    """How long the number after `after` is."""
    part = s.split(after)
    return 0 if len(part) <= at + 1 else len(part[at + 1].split(b"$")[0])


def work(s):
    """N * r * p of a `$y$` or `$gy$` setting, 0 if it cannot be read."""
    text = iter(s[3 if s.startswith(b"$y$") else 4 :])

    def number(low):
        c = A.index(next(text))
        value, start, end, count, bits = low, 0, 47, 0, 0
        while c > end:
            value += (end + 1 - start) << bits
            start = end + 1
            end = start + (62 - end) // 2
            count += 1
            bits += 6
        value += (c - start) << bits
        for _ in range(count):
            bits -= 6
            value += A.index(next(text)) << bits
        return value

    try:
        number(0)
        log2_n, r, p, t = number(1), number(1), 1, 0
        c = next(text)
        if c != ord("$"):
            text = iter(bytes([c]) + bytes(text))
            have = number(1)
            p = number(2) if have & 1 else 1
            t = number(1) if have & 2 else 0
        return (1 << min(log2_n, 40)) * r * p * max(t, 1) if log2_n < 32 else 0
    except (ValueError, StopIteration):
        return 0


def cheap(s):
    """Whether no damage has made a cost which would run for hours or take all memory."""
    if s.startswith((b"$y$", b"$gy$")) and work(s) > 1 << 19:
        return False
    if s.startswith(b"$2") and b"06" < s[4:6] <= b"31":
        return False
    if s[:1] == b"_" and len(s) > 4 and s[3:5] > b"..":
        return False
    if s.startswith(b"$sha1$"):
        fields = s.split(b"$")
        n = fields[2] if len(fields) > 2 else b""
        if n.startswith(b"-"):
            return n == b"-18446744073709551615" or not n[1:].isdigit()
        return not (n.lstrip(b"+").isdigit() and len(n) > 4)
    if s[:4] == b"$md5" and digits(s, b"rounds=") > 4:
        n = s.split(b"rounds=")[1].split(b"$")[0]
        return len(n) >= 10 and n.startswith(b"42949")  # these wrap around to little
    if s.startswith(b"$7$") and len(s) >= 14 and (s[5:9] != b"...." or s[10:14] != b"...."):
        return False
    return not (s[:3] in (b"$5$", b"$6$") and 4 < digits(s, b"rounds=") < 10 and s.split(b"rounds=")[1][4:5].isdigit())


def case():
    s = setting(R.choice(os.environ.get("METHODS", ",".join(METHODS)).split(",")))
    if R.random() < 0.25:
        s = damage(s)
    return (phrase(), s) if cheap(s) else case()


def fuzz(probe, seed, seconds):
    R.seed(seed)
    ours = subprocess.Popen([probe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    total = accepted = differences = 0
    seen = {}
    start = time.time()
    while time.time() - start < seconds and differences < 20:
        p, s = case()
        if os.environ.get("TRACE"):
            print("case", len(p), s, flush=True)  # the last line names a case which takes for ever
        if R.random() < 0.15:
            # the hash as the setting, as a login does, or a damaged one
            h = reference(p, s)
            if h:
                s = h if R.random() < 0.6 else damage(h)
                if not cheap(s):
                    continue
        if os.environ.get("TRACE"):
            print("case", len(p), s, flush=True)  # the last line names a case which takes for ever
        expected = reference(p, s)
        ours.stdin.write(b"%s %s\n" % (p.hex().encode(), s.hex().encode()))
        ours.stdin.flush()
        line = ours.stdout.readline().strip()
        if not line and ours.poll() is not None:
            print("the probe died on", p, s)
            sys.exit(1)
        got = None if line == b"-" else bytes.fromhex(line.decode())
        total += 1
        accepted += expected is not None
        kind = s[:3] if s[:1] == b"$" else s[:1] == b"_"
        seen[kind] = seen.get(kind, 0) + (expected is not None)
        if got != expected and not (got == b"" and expected is not None and len(expected) > 370):
            differences += 1
            print("differs: phrase", p[:40], len(p), "setting", s, "\n  C   ", expected, "\n  ours", got)
    print(f"seed {seed}: {total} cases, {accepted} hashed, {out_of_memory} without memory, {differences} differences")
    print(" ", sorted(seen.items(), key=str))
    sys.exit(1 if differences else 0)


def record():
    """A few hundred answers, and refusals, for `cargo test`."""
    R.seed(1)
    lines, count = [], {}
    while len(lines) < 520:
        p, s = case()
        if len(p) > 80 and len(p) not in (511, 512):
            continue
        h = reference(p, s)
        kind = (s[:3] if s[:1] == b"$" else s[:1] == b"_", h is None)
        if len(s) > 120 or count.get(kind, 0) >= (8 if h is None else 24):
            if sum(count.values()) > 400 and R.random() < 0.02:
                break
            continue
        count[kind] = count.get(kind, 0) + 1
        lines.append(f"{p.hex()} {s.hex()} {'-' if h is None else h.hex()}")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.txt"), "w") as f:
        f.write("# <hex phrase> <hex setting> <hex hash or ->, from record.py\n" + "\n".join(lines) + "\n")
    print(len(lines), "vectors")


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record()
    else:
        fuzz(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 1, float(sys.argv[4]) if len(sys.argv) > 4 else 60)
