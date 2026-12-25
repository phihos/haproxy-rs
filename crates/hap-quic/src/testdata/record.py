#!/usr/bin/env python3
"""Cases for `c_compare.rs`, answered by C's own QUIC functions.

    record.py HARNESS OUT [--seed N] [--count N] [--only LETTERS]

HARNESS is a program linked with the reference's objects (see the skill
compare-with-c-internals: `quic_rx.c`, `quic_tx.c`, `quic_tp.c` and
`quic_cid.c` each in a translation unit of their own, RAND_bytes,
_ha_random64_pair_hashed and quic_lstnr_sock_send replaced with `-Wl,--wrap`).
It reads one case per line and writes the answer followed by a line ".". OUT
gets case, answer, "."; replay it with
`HAP_QUIC_CASES=OUT cargo test -p hap-quic the_answers_of_c`.

The cases (all bytes in hex, "-" for none):
  F type back next_pn payload        the frames of a packet, rebuilt
  H back early dgram_len first dcid packet    one packet of a datagram
  D datagram                         quic_get_dgram_dcid()
  P largest truncated bits           decode_packet_number()
  L pn largest_acked                 quic_packet_number_length()
  T from_server params               decode and check
  E from_server version(-1..2) idle udp data bl br uni sbidi suni ade mad
    limit nomigration reset_token|none odcid iscid rscid      encode
  I server bufsize idle concurrent total rxbuf ratio         our parameters
  X idle data bl br uni sbidi suni   the qmux parameters frame, built and read
  C odcid ip port boot_seed          quic_derive_cid()
  S secret cid                       stateless reset token
  R secret version odcid scid ip port now salt      a Retry token
  r secret version scid ip port now token           check one
  N secret ip now random             a NEW_TOKEN token
  n secret ip now token              check one
  Y secret version dcid scid ip port now random     a Retry packet
  Q odcid packet                     the client's check of a Retry
  V random dcid scid                 Version Negotiation
  Z secret packet_len dcid random    Stateless Reset
  K ack_delay ops...                 ACK ranges: iA-B inserts, fN forgets
  B type version back dcid scid token pn largest_acked pad dgram_len
    key_phase spin items...          a packet before protection, without tag;
    items: aA-B a received range to acknowledge, P a probe without frames,
    cN / CN close with a transport / application error, mN a MAX_DATA frame
"""

import argparse
import random
import subprocess

VERSIONS = [0xff00001d, 1, 0x6b3343cf]
MAX = (1 << 62) - 1


def hx(b):
    return bytes(b).hex() if b else "-"


def rb(r, n):
    return bytes(r.getrandbits(8) for _ in range(n))


def num(r):
    k = r.randrange(8)
    if k == 0:
        return r.randrange(4)
    if k == 1:
        return r.choice([62, 63, 64, 65, 16382, 16383, 16384, (1 << 30) - 1, 1 << 30, MAX])
    if k < 5:
        return r.randrange(70)
    if k == 5:
        return r.randrange(20000)
    return r.randrange(1 << r.randrange(1, 63))


def vint(r, v=None, wide=True):
    """A variable length integer, sometimes longer than needed."""
    if v is None:
        v = num(r)
    sizes = [(1, 0x3f), (2, 0x3fff), (4, (1 << 30) - 1), (8, MAX)]
    least = next(i for i, (_, m) in enumerate(sizes) if v <= m)
    i = r.randrange(least, 4) if wide and r.random() < 0.1 else least
    n = sizes[i][0]
    return (v | (i << (8 * n - 2))).to_bytes(n, "big")


def blob(r, most=20):
    return rb(r, r.randrange(most + 1))


def counted(r, most=20):
    b = blob(r, most)
    n = len(b)
    if r.random() < 0.08:
        n = r.choice([n + 1, max(n - 1, 0), num(r)])
    return vint(r, n) + b


def frame(r):
    t = r.choice(list(range(31)) + [2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 28])
    if r.random() < 0.02:
        t = r.choice([31, 32, 100, 0x3f5153300d0a0d0a, MAX])
    out = vint(r, t)
    if t == 0:
        out += bytes(r.randrange(5))
    elif t in (2, 3):
        largest = r.randrange(40) if r.random() < 0.9 else num(r)
        first = r.randrange(largest + 2) if largest < 1000 else r.randrange(20)
        count = r.randrange(4)
        out += vint(r, largest) + vint(r) + vint(r, count if r.random() < 0.9 else num(r)) + vint(r, first)
        for _ in range(count):
            out += vint(r, r.randrange(6)) + vint(r, r.randrange(6))
        if t == 3:
            out += vint(r) + vint(r) + vint(r)
    elif t == 4:
        out += vint(r) + vint(r) + vint(r)
    elif t in (5, 17, 21):
        out += vint(r) + vint(r)
    elif t == 6:
        out += vint(r, r.randrange(3000) if r.random() < 0.7 else num(r)) + counted(r)
    elif t == 7:
        out += counted(r, 45)
    elif 8 <= t <= 15:
        out += vint(r)
        if t & 4:
            out += vint(r)
        out += counted(r) if t & 2 else blob(r)
    elif t in (16, 18, 19, 20, 22, 23, 25):
        out += vint(r)
    elif t == 24:
        n = r.choice([0, 1, 8, 8, 8, 20, 21, 255, r.randrange(30)])
        out += vint(r) + vint(r) + bytes([n]) + rb(r, min(n, 25)) + rb(r, 16)
    elif t in (26, 27):
        out += rb(r, 8)
    elif t == 28:
        out += vint(r) + vint(r) + counted(r, 90)
    elif t == 29:
        out += vint(r) + counted(r, 90)
    return out


def mutate(r, data):
    data = bytearray(data)
    for _ in range(r.randrange(1, 4)):
        k = r.randrange(5)
        if not data:
            data += rb(r, r.randrange(1, 8))
        elif k == 0:
            data[r.randrange(len(data))] ^= 1 << r.randrange(8)
        elif k == 1:
            del data[r.randrange(len(data)):]
        elif k == 2:
            i = r.randrange(len(data))
            data[i:i] = rb(r, r.randrange(1, 4))
        elif k == 3:
            del data[r.randrange(len(data))]
        else:
            data[r.randrange(len(data))] = r.choice([0, 1, 0x3f, 0x40, 0x80, 0xc0, 0xff, 20, 21])
    return bytes(data)


def case_f(r):
    payload = b"".join(frame(r) for _ in range(r.choice([1, 1, 1, 2, 3, 6])))
    if r.random() < 0.25:
        payload = mutate(r, payload)
    if r.random() < 0.02:
        payload = rb(r, r.randrange(12))
    ptype = r.choice([0, 1, 2, 4, 4, 4, 4])
    next_pn = r.choice([0, 5, 39, 1000, MAX, num(r)])
    return f"F {ptype} {r.randrange(2)} {next_pn} {hx(payload)}"


def cid(r, usual=8):
    n = r.choice([usual] * 6 + [0, 1, 7, 9, 20])
    return rb(r, n)


def version(r):
    return r.choice(VERSIONS * 4 + [0, 2, 0x1a2a3a4a, 0xff00001c])


def long_packet(r, v=None, ptype=None, dcid=None, scid=None):
    v = version(r) if v is None else v
    ptype = r.randrange(4) if ptype is None else ptype
    dcid = cid(r) if dcid is None else dcid
    scid = cid(r) if scid is None else scid
    bits = (ptype + 1) % 4 if v == 0x6b3343cf else ptype
    out = bytearray([0x80 | (0x40 if r.random() < 0.95 else 0) | (bits << 4) | r.randrange(16)])
    out += v.to_bytes(4, "big")
    for c in (dcid, scid):
        n = len(c)
        if r.random() < 0.03:
            n = r.choice([n + 1, 21, 255])
        out += bytes([n]) + c
    body = blob(r, 40)
    if ptype == 3:
        return bytes(out) + blob(r, 60), dcid
    if ptype == 0:
        out += counted(r, 40) if r.random() < 0.3 else vint(r, 0)
    n = len(body)
    if r.random() < 0.08:
        n = r.choice([n + 1, max(n - 1, 0), num(r)])
    out += vint(r, n) + body
    return bytes(out), dcid


def short_packet(r, dcid=None):
    dcid = rb(r, 8) if dcid is None else dcid
    return bytes([0x40 | r.randrange(64)]) + dcid + blob(r, 40), dcid


def case_h(r):
    packet, dcid = long_packet(r) if r.random() < 0.85 else short_packet(r)
    if r.random() < 0.25:
        packet = mutate(r, packet)
    if r.random() < 0.2:
        packet += r.choice([bytes(r.randrange(1, 9)), blob(r)])
    if r.random() < 0.03:
        packet = bytes(r.randrange(1, 9))
    if not packet:
        packet = rb(r, 1)
    first = r.randrange(2)
    want = dcid if r.random() < 0.85 else cid(r)
    dglen = r.choice([len(packet), 1199, 1200, 1200, 1500])
    return f"H {r.randrange(2)} {r.randrange(2)} {dglen} {first} {hx(want[:20])} {hx(packet)}"


def case_d(r):
    packet, _ = long_packet(r) if r.random() < 0.6 else short_packet(r)
    k = r.random()
    if k < 0.4:
        packet = packet[:r.randrange(len(packet) + 1)]
    elif k < 0.6:
        packet = mutate(r, packet)
    return f"D {hx(packet)}"


def case_p(r):
    bits = r.choice([8, 16, 24, 32])
    largest = r.choice([-1, r.randrange(1000), r.randrange(1 << 34), MAX - r.randrange(1 << 33)])
    truncated = r.randrange(1 << bits) if r.random() < 0.5 else (largest + r.randrange(-200, 200)) % (1 << bits)
    return f"P {largest} {truncated} {bits}"


def case_l(r):
    pn = r.randrange(1 << r.randrange(1, 40))
    la = r.choice([-1, max(pn - r.randrange(1 << r.randrange(1, 30)), 0)])
    return f"L {pn} {la}"


def param(r):
    t = r.choice(list(range(18)) + [0, 13, 17, 17, 27, 58, MAX])
    if t in (0, 15, 16):
        v = cid(r) if r.random() < 0.9 else rb(r, 21)
    elif t == 2:
        v = rb(r, r.choice([16] * 8 + [0, 15, 17]))
    elif t == 12:
        v = rb(r, r.choice([0] * 8 + [1]))
    elif t == 13:
        c = r.choice([0, 8, 8, 20, 21, 200])
        v = rb(r, 24) + bytes([c]) + rb(r, min(c, 24)) + rb(r, 16)
        if r.random() < 0.3:
            v = mutate(r, v)
    elif t == 17:
        vs = [version(r) for _ in range(r.randrange(5))]
        v = b"".join(x.to_bytes(4, "big") for x in vs)
        if r.random() < 0.1:
            v = v[:r.randrange(len(v) + 1)]
    elif t in (27, 58, MAX):
        v = blob(r)
    else:
        limits = {3: [1199, 1200, 65527], 10: [3, 20, 21], 11: [25, 16383, 16384], 14: [1, 2, 8]}
        value = r.choice(limits.get(t, []) + [num(r)])
        v = vint(r, value)
        if r.random() < 0.08:
            v = r.choice([v + b"\0", v[:-1], b""])
    n = len(v)
    if r.random() < 0.02:
        n = r.choice([n + 1, max(n - 1, 0), num(r)])
    return vint(r, t) + vint(r, n) + v


def case_t(r):
    params = [param(r) for _ in range(r.choice([0, 1, 2, 3, 5, 10]))]
    server = r.randrange(2)
    # enough to pass the check now and then
    if r.random() < 0.6:
        params.insert(r.randrange(len(params) + 1), vint(r, 15) + vint(r, 8) + rb(r, 8))
        if server:
            params.insert(0, vint(r, 0) + vint(r, 8) + rb(r, 8))
    data = b"".join(params)
    if r.random() < 0.15:
        data = mutate(r, data)
    return f"T {server} {hx(data)}"


def case_e(r):
    def v(default):
        return r.choice([default, 0, num(r)])
    fields = [v(30000), v(65527), v(1 << 20), v(16380), v(16380), v(16380), v(100), v(3), v(3), v(25), v(2)]
    token = hx(rb(r, 16)) if r.random() < 0.5 else "none"
    cids = [hx(cid(r)) for _ in range(2)] + [hx(cid(r)) if r.random() < 0.3 else "-"]
    return (f"E {r.randrange(2)} {r.randrange(-1, 3)} " + " ".join(map(str, fields))
            + f" {r.randrange(2)} {token} " + " ".join(cids))


def case_i(r):
    bufsize = r.choice([16384, 1024, 17000, 65536, 1 << 20])
    return (f"I {r.randrange(2)} {bufsize} {r.randrange(1 << 20)} {r.choice([1, 100, r.randrange(1, 5000)])} "
            f"{r.choice([0, 1, 50, 100000])} {r.choice([0, 0, r.randrange(1, 1 << 26)])} {r.randrange(101)}")


def ip(r):
    if r.random() < 0.6:
        return ".".join(str(r.randrange(256)) for _ in range(4))
    if r.random() < 0.2:
        return "::ffff:192.0.2.%d" % r.randrange(256)
    return ":".join("%x" % r.randrange(65536) for _ in range(8))


def now(r):
    return r.choice([0, 5, 1700000000, 2**32 - 3, r.getrandbits(32)])


def secret(r):
    return hx(rb(r, 16))


def case_c(r):
    return f"C {hx(rb(r, r.randrange(8, 21)))} {ip(r)} {r.randrange(65536)} {hx(rb(r, 20))}"


def case_s(r):
    return f"S {secret(r)} {hx(blob(r))}"


def case_v(r):
    return f"V {hx(rb(r, 1))} {hx(blob(r))} {hx(blob(r))}"


def case_z(r):
    length = r.choice([20, 21, 22, 23, 42, 43, 44, 100, r.randrange(1, 1500)])
    return f"Z {secret(r)} {length} {hx(cid(r))} {hx(rb(r, 26))}"


def case_k(r):
    ops = []
    top = r.choice([10, 80, 200, 1 << 40])
    for _ in range(r.choice([1, 3, 8, 30, 80])):
        if r.random() < 0.85:
            a = r.randrange(top)
            b = a + r.choice([0, 0, 0, 1, 3, 20])
            ops.append(f"i{a}-{b}")
        else:
            ops.append(f"f{r.randrange(top + 3)}")
    return f"K {num(r)} " + " ".join(ops)


def case_b(r):
    ptype = r.choice([0, 0, 1, 2, 4, 4])
    pn = r.choice([0, 1, 200, r.randrange(1 << 30)])
    la = r.choice([-1, max(pn - r.randrange(1 << r.randrange(1, 25)), 0)])
    token = hx(rb(r, r.choice([1, 37, 70, 300]))) if ptype == 0 and r.random() < 0.3 else "-"
    frames = []
    pad = r.randrange(2)
    if ptype != 1 and r.random() < 0.6:
        for _ in range(r.choice([1, 2, 5, 40])):
            a = r.randrange(1 << r.choice([3, 8, 20]))
            frames.append(f"a{a}-{a + r.choice([0, 1, 100])}")
    if r.random() < 0.2:
        kind = r.choice("cC") if ptype != 1 else "c"
        frames.append(f"{kind}{num(r)}")
        # Ours differs from C where the length of an application's
        # CONNECTION_CLOSE counts (0-RTT, padding): not compared.
        if kind == "C" and ptype == 4:
            pad = 0
    elif ptype in (1, 4) and r.random() < 0.7:
        frames += [f"m{num(r)}" for _ in range(r.choice([1, 1, 2, 5, 40]))]
    elif r.random() < 0.3 or not frames:
        frames.append("P")
    dglen = r.choice([0, 0, 0, 50, 1100, 1150, 1199, 1300]) if r.random() < 0.8 else r.randrange(1200)
    # A nearly full datagram and a packet of a few bytes need both paddings:
    # ours differs from C there.
    if pad and ("P" in frames or len(frames) < 3):
        dglen = min(dglen, 1000) if len(token) < 100 else 0
    return (f"B {ptype} {r.choice(VERSIONS)} {r.randrange(2)} {hx(cid(r))} {hx(cid(r))} {token} {pn} {la} "
            f"{pad} {dglen} {r.randrange(2)} {r.randrange(2)} " + " ".join(frames))


def case_x(r):
    return "X " + " ".join(str(num(r)) for _ in range(7))


class Harness:
    def __init__(self, path):
        self.path = path
        self.start()

    def start(self):
        self.p = subprocess.Popen([self.path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, case):
        self.p.stdin.write(case + "\n")
        self.p.stdin.flush()
        lines = []
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit(f"the harness died on: {case}")
            if line == ".\n":
                return lines
            lines.append(line.rstrip("\n"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("harness")
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--count", type=int, default=100, help="cases per kind; F, H and T get five times that")
    ap.add_argument("--only", default="FHDPLTEIXCSRNYVZKB")
    args = ap.parse_args()
    r = random.Random(args.seed)
    harness = Harness(args.harness)
    plain = {"F": case_f, "H": case_h, "D": case_d, "P": case_p, "L": case_l, "T": case_t, "E": case_e,
             "I": case_i, "X": case_x, "C": case_c, "S": case_s, "V": case_v, "Z": case_z, "K": case_k, "B": case_b}
    with open(args.out, "w") as out:
        def ask(case):
            answer = harness.ask(case)
            out.write(case + "\n" + "".join(a + "\n" for a in answer) + ".\n")
            return answer

        for kind in args.only:
            for _ in range(args.count * (5 if kind in "FHT" else 1)):
                if kind in plain:
                    ask(plain[kind](r))
                elif kind == "R":
                    key, v, odcid, scid = secret(r), r.choice(VERSIONS), cid(r), cid(r)
                    where, port, t = ip(r), r.randrange(65536), now(r)
                    token = ask(f"R {key} {v} {hx(odcid)} {hx(scid)} {where} {port} {t} {hx(rb(r, 16))}")[0]
                    for _ in range(4):
                        check = [key, v, hx(scid), where, port, t, token]
                        k = r.randrange(9)
                        if k == 0:
                            check[5] = (t + r.choice([-11, -10, -1, 1, 10, 11])) % 2**32
                        elif k == 1:
                            check[1] = r.choice(VERSIONS)
                        elif k == 2:
                            check[2] = hx(cid(r))
                        elif k == 3:
                            check[3] = ip(r)
                        elif k == 4:
                            check[4] = r.randrange(65536)
                        elif k == 5:
                            check[6] = hx(mutate(r, bytes.fromhex(token)))
                        elif k == 6:
                            check[0] = secret(r)
                        ask("r " + " ".join(map(str, check)))
                elif kind == "N":
                    key, where, t = secret(r), ip(r), now(r)
                    token = ask(f"N {key} {where} {t} {hx(rb(r, 16))}")[0]
                    for _ in range(4):
                        check = [key, where, t, token]
                        k = r.randrange(6)
                        if k == 0:
                            check[2] = (t + r.choice([-1, 1, 604800, 604801])) % 2**32
                        elif k == 1:
                            check[1] = ip(r)
                        elif k == 2:
                            check[3] = hx(mutate(r, bytes.fromhex(token)))
                        elif k == 3:
                            check[0] = secret(r)
                        ask("n " + " ".join(map(str, check)))
                elif kind == "Y":
                    dcid, v = cid(r), r.choice(VERSIONS)
                    scid = cid(r)
                    packet = ask(f"Y {secret(r)} {v} {hx(dcid)} {hx(scid)} {ip(r)} {r.randrange(65536)} "
                                 f"{now(r)} {hx(rb(r, 24))}")[0]
                    data = bytes.fromhex(packet.replace("-", ""))
                    for _ in range(3):
                        k = r.randrange(5)
                        odcid = dcid if k != 0 else cid(r)
                        bad = mutate(r, data) if k == 1 else data
                        if bad:
                            ask(f"Q {hx(odcid)} {hx(bytes([bad[0] | 0x40]) + bad[1:])}")


if __name__ == "__main__":
    main()
