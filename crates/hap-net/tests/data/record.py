#!/usr/bin/env python3
"""Random PROXY and NetScaler CIP cases, answered by the C functions.

  record.py compare HARNESS DUMP [N]   diff N cases against the Rust answers
  record.py record HARNESS [N]         rewrite c_results.tsv with N cases

HARNESS is a throwaway C program linked with the reference (compare-with-c-internals
skill). Per case line it prints what tests/support/mod.rs prints, calling
conn_recv_proxy(), conn_recv_netscaler_cip() or make_proxy_line() (v1, v2,
without a stream; custom TLVs with an empty format).
DUMP is a program that reads cases on stdin and prints one answer line each.
"""

import os
import random
import struct
import subprocess
import sys
import zlib

SIG = b"\r\n\r\n\0\r\nQUIT\n"
V4 = ["1.2.3.4", "0.0.0.0", "255.255.255.255", "10.0.0.1", "127.0.0.1"]
V6 = ["::1", "::", "::ffff:1.2.3.4", "2001:db8::1", "::1.2.3.4", "fe80::1:0:0:1"]


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def mutate(r, data, syntax):
    data = bytearray(data)
    for _ in range(r.choice([0, 0, 1, 1, 2, 3, 5])):
        at = r.randrange(len(data) + 1)
        what = r.randrange(6)
        if what == 0:
            data[at:at] = bytes([r.choice(syntax)])
        elif what == 1:
            del data[at : at + r.choice([1, 2, 4])]
        elif what == 2 and data:
            data[at % len(data)] = r.choice(syntax)
        elif what == 3 and data:
            data[at % len(data)] ^= 1 << r.randrange(8)
        elif what == 4:
            del data[at:]
        else:
            data[at:at] = data[r.randrange(len(data) + 1) :][: r.randrange(8)]
    return bytes(data)


def number(r):
    return r.choice(["0", "1", "80", "255", "256", "65535", "65536", "0001", "4294967297", "1234", ""])


def v1(r):
    kind = r.choice(["TCP4", "TCP4", "TCP6", "TCP6", "UNKNOWN", "UDP4"])
    if kind == "TCP4":
        ips = [r.choice(V4 + ["1.2.3", "300.1.1.1", "1111.2.3.4", "1..2", "1.2.3.4.5"]) for _ in "ab"]
    else:
        ips = [r.choice(V6 + ["1.2.3.4", "g::", "::01.2.3.4"]) for _ in "ab"]
    fields = [kind] + ips + [number(r), number(r)]
    if kind == "UNKNOWN" and r.random() < 0.7:
        fields = [kind]
    line = ("PROXY " + " ".join(fields) + "\r\n").encode() + r.choice([b"", b"GET /"])
    return mutate(r, line, b" \r\n.:0129a\0PROXYTCPf")


def tlv(r):
    kind = r.choice([1, 2, 3, 4, 5, 0x20, 0x30, 0xE0, r.randrange(256)])
    size = 4 if kind == 3 and r.random() < 0.8 else r.choice([0, 1, 4, 127, 128, 129, 255, 256, 1024, 1025])
    if r.random() < 0.6:
        size = min(size, 16)
    return bytes([kind]) + struct.pack(">H", size) + bytes(r.randrange(256) for _ in range(size))


def v2(r):
    fam = r.choice([0x11, 0x11, 0x21, 0x21, 0x00, 0x12, 0x31])
    addr = bytes(r.randrange(256) for _ in range({0x11: 12, 0x21: 36, 0x31: 216}.get(fam, 0)))
    tlvs = b"".join(tlv(r) for _ in range(r.choice([0, 0, 1, 2, 3])))
    body = addr + tlvs
    if r.random() < 0.02:
        body += b"\0" * r.choice([2560, 2576, 3000])
    head = SIG + bytes([r.choice([0x21, 0x21, 0x21, 0x20, 0x22, 0x11]), fam])
    data = bytearray(head + struct.pack(">H", len(body)) + body)
    # give most checksum TLVs their right value
    at = 16 + len(addr)
    while at + 3 <= len(data) and r.random() < 0.9:
        size = struct.unpack(">H", data[at + 1 : at + 3])[0]
        if data[at] == 3 and size == 4 and at + 7 <= len(data):
            data[at + 3 : at + 7] = bytes(4)
            data[at + 3 : at + 7] = struct.pack(">I", crc32c(data[: 16 + len(body)]))
        at += 3 + size
    data += r.choice([b"", b"GET /"])
    if r.random() < 0.5:
        return bytes(data)
    return mutate(r, data, b"\0\x01\x03\x11\x21\xff\r\n")


def cip(r):
    magic = r.choice([1, 0x12345678])
    six = r.random() < 0.4
    tcp = struct.pack(">HH", r.randrange(65536), r.randrange(65536)) + bytes(16)
    if six:
        ip = bytes([0x60, 0, 0, 0, 0, 20, r.choice([6, 6, 6, 17]), 64]) + bytes(r.randrange(256) for _ in range(32))
    else:
        ihl = r.choice([5, 5, 5, 4, 6, 15])
        ip = bytes([0x40 | ihl, 0, 0, 40, 0, 0, 0, 0, 64, r.choice([6, 6, 6, 17]), 0, 0])
        ip += bytes(r.randrange(256) for _ in range(8)) + bytes(max(ihl - 5, 0) * 4)
    body = ip + tcp
    size = r.choice([len(body), len(body), len(body) - 1, len(body) + 1, 0, 20, 40, 60, 59, 39])
    if r.random() < 0.5:
        head = struct.pack(">IIHH", magic, 0, 1, size)
    else:
        head = struct.pack(">II", magic, size)
    data = head + body + r.choice([b"", b"abc", bytes(30)])
    if r.random() < 0.5:
        data = mutate(r, data, b"\0\x04\x06\x40\x45\x60\xff")
    return data, r.choice([magic, magic, magic, 1])


def address(r):
    k = r.random()
    if k < 0.45:
        return f"{r.choice(V4)}:{r.randrange(65536)}"
    if k < 0.9:
        return f"[{r.choice(V6)}]:{r.randrange(65536)}"
    return r.choice(["-", "u"])


def build(r):
    def value(limit=20):
        if r.random() < 0.5:
            return "-"
        return "=" + bytes(r.randrange(256) for _ in range(r.randrange(limit))).hex()

    version = r.choice(["v1", "v2", "v2", "v2"])
    limit = r.choice([16384, 16384, r.randrange(1, 130)])
    custom = ",".join(str(r.randrange(224, 240)) for _ in range(r.choice([0, 0, 1, 2]))) or "-"
    fields = [version, str(limit), address(r), address(r), str(int(r.random() < 0.2))]
    fields += [str(int(r.random() < 0.4)), value(), value(), str(int(r.random() < 0.3)), value(), custom]
    return "\t".join(fields)


def cases(n, seed=1):
    r = random.Random(seed)
    for _ in range(n):
        k = r.random()
        if k < 0.3:
            yield f"proxy\t{v1(r).hex() or '-'}"
        elif k < 0.6:
            yield f"proxy\t{v2(r).hex() or '-'}"
        elif k < 0.75:
            data, magic = cip(r)
            yield f"cip\t{data.hex() or '-'}\t{magic}"
        else:
            yield build(r)


def ask(program, batch):
    out = subprocess.run([program], input="".join(c + "\n" for c in batch), capture_output=True, text=True)
    answers = out.stdout.splitlines()
    if len(answers) != len(batch):
        sys.exit(f"{program} died at: {batch[len(answers)]}\n{out.stderr[-2000:]}")
    return answers


def main():
    mode, harness = sys.argv[1], sys.argv[2]
    if mode == "record":
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 1500
        batch = [c for c in cases(n * 2) if len(c) < 700][:n]
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c_results.tsv")
        with open(path, "w") as f:
            f.writelines(f"{c}\t{a}\n" for c, a in zip(batch, ask(harness, batch)))
        return
    dump, n = sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 200000
    found, done, batch = {}, 0, []
    for case in cases(n, seed=zlib.crc32(os.urandom(8))):
        batch.append(case)
        if len(batch) == 1000 or done + len(batch) == n:
            for c, a, b in zip(batch, ask(harness, batch), ask(dump, batch)):
                if a != b:
                    key = (c.split("\t")[0], a.split()[:2][0], a.split()[1][:3], b.split()[1][:3])
                    if key not in found or len(c) < len(found[key][0]):
                        found[key] = (c, a, b)
            done += len(batch)
            batch = []
    for c, a, b in found.values():
        print(f"{c}\n  C    {a}\n  Rust {b}")
    print(f"{done} cases, {len(found)} kinds of difference")


if __name__ == "__main__":
    main()
