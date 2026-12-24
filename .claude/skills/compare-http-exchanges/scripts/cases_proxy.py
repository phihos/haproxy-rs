# The PROXY protocol on both sides: headers split at every byte, broken ones,
# TLVs, send-proxy; see SKILL.md.
import struct

SIG = b"\r\n\r\n\0\r\nQUIT\n"


def crc32c(data):
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 & -(crc & 1))
    return crc ^ 0xffffffff


def v2(tlvs=(), cmd=0x21, fam=0x11, addr=None, crc=False, length=None, ver=None):
    if addr is None:
        addr = bytes([10, 1, 2, 3, 10, 4, 5, 6]) + struct.pack(">HH", 1111, 2222)
        if fam == 0x21:
            addr = bytes(15) + b"\x01" + bytes(15) + b"\x02" + struct.pack(">HH", 3333, 4444)
        if fam == 0:
            addr = b""
    body = addr + b"".join(bytes([k]) + struct.pack(">H", len(v)) + v for k, v in tlvs)
    if crc:
        body += b"\x03\x00\x04\0\0\0\0"
    head = SIG + bytes([ver or cmd, fam]) + struct.pack(">H", len(body) if length is None else length)
    data = head + body
    if crc:
        data = data[:-4] + struct.pack(">I", crc32c(data))
    return data


V1 = b"PROXY TCP4 10.1.2.3 10.4.5.6 1111 2222\r\n"
CASES = []
SERVE = [("until", b"!"), b"ok", CLOSE]
ACC = "    bind 127.0.0.1:{dead} accept-proxy\n"
RULES = """frontend p
    bind 127.0.0.1:{fe2} accept-proxy
"""

CONFIG = """
global
    nbthread 1
defaults
    mode tcp
    timeout client 2s
    timeout server 2s
    timeout connect 1s
    timeout client-hs 600ms
listen li
    bind 127.0.0.1:{fe} accept-proxy
    server s1 127.0.0.1:{s1} send-proxy
"""


def case(name, client, config="", server=SERVE, **more):
    CASES.append(dict(name=name, client=client, config=config, server=server, **more))


case("v1", [V1 + b"hi!"])
case("v1-tcp6", [b"PROXY TCP6 ::1 2001:db8::2 55 66\r\nhi!"])
case("v1-unknown", [b"PROXY UNKNOWN\r\nhi!"])
case("v1-then-data-later", [V1, 0.2, b"hi!"])
for i in range(1, len(V1)):
    if i % 3 == 0 or i < 8 or i > len(V1) - 3:
        case(f"v1-split-{i}", [V1[:i], 0.15, V1[i:] + b"hi!"])
case("v2", [v2() + b"hi!"])
case("v2-6", [v2(fam=0x21) + b"hi!"])
case("v2-local", [v2(cmd=0x20, fam=0) + b"hi!"])
case("v2-unspec-proxy", [v2(fam=0) + b"hi!"])
case("v2-dgram", [v2(fam=0x12) + b"hi!"])
case("v2-bad-version", [v2(ver=0x31) + b"hi!"])
case("v2-bad-command", [v2(cmd=0x22) + b"hi!"])
case("v2-short-addr", [v2(addr=b"\1\2\3") + b"hi!"])
case("v2-long-length", [v2(length=500) + b"hi!"])
case("v2-huge-length", [v2(length=65535) + b"a" * 70000])
case("v2-crc", [v2(crc=True) + b"hi!"])
case("v2-crc-bad", [v2(crc=True)[:-1] + b"\0" + b"hi!"])
case("v2-tlv-over", [v2(length=16, addr=None, tlvs=[(1, b"abcdefg")])[:32] + b"hi!"])
case("v2-authority-long", [v2([(2, b"a" * 256)]) + b"hi!"])
case("v2-uid-long", [v2([(5, b"a" * 129)]) + b"hi!"])
case("v2-tlv-big", [v2([(0xE1, b"a" * 1025)]) + b"hi!"])
case("v2-many-tlvs", [v2([(0xE1, b"x")] * 500) + b"hi!"])
H2 = v2([(2, b"host.example"), (5, b"uid-1")])
for i in range(1, len(H2)):
    if i % 4 == 0 or i < 17:
        case(f"v2-split-{i}", [H2[:i], 0.15, H2[i:] + b"hi!"])
case("not-a-header", [b"GET / HTTP/1.1\r\n\r\n!"])
case("nothing", [], wait=2.0)
case("closed-at-once", [SHUT])
case("partial-then-nothing", [b"PROXY TCP4 1.2"], wait=2.0)
case("late", [1.0, V1 + b"hi!"])
case("v1-no-crlf", [b"PROXY TCP4 1.2.3.4 1.2.3.4 1 2\n!"])
case("v1-loose", [b"PROXY TCP4 1001.2.3.4 1.2.3 65537 2\r\nhi!"])
case("v1-bad-proto", [b"PROXY UDP4 1.2.3.4 1.2.3.4 1 2\r\nhi!"])
case("v1-long", [b"PROXY TCP4 " + b"1" * 20000 + b"\r\nhi!"])

# What is sent to the server.
P = "listen q\n    bind 127.0.0.1:{fe}\n"
for name, options in {
    "send-v2": "send-proxy-v2",
    "send-v2-crc": "send-proxy-v2 proxy-v2-options crc32c",
    "send-v2-authority": "send-proxy-v2 proxy-v2-options authority,crc32c",
    "send-v2-unique": "send-proxy-v2 proxy-v2-options unique-id",
    "send-v2-ssl": "send-proxy-v2-ssl",
    "send-v2-ssl-opt": "send-proxy-v2 proxy-v2-options ssl,cert-cn",
    "send-v2-tlv": "send-proxy-v2 set-proxy-v2-tlv-fmt(0xE1) %[str(foo)] set-proxy-v2-tlv-fmt(0xE2) %[str()] set-proxy-v2-tlv-fmt(0xE3) %[fc_pp_tlv(0xE9),hex]",
    "send-v2-forward": "send-proxy-v2 set-proxy-v2-tlv-fmt(0x02) %[fc_pp_authority] set-proxy-v2-tlv-fmt(5) %[fc_pp_unique_id] set-proxy-v2-tlv-fmt(0xE1) %[fc_pp_tlv(AUTHORITY)]",
    "options-only": "proxy-v2-options crc32c",
    "both": "send-proxy send-proxy-v2",
    "no-send": "send-proxy-v2 no-send-proxy-v2",
}.items():
    config = f"listen q\n    bind 127.0.0.1:{{dead}} accept-proxy\n    server s2 127.0.0.1:{{s1}} {options}\n"
    CASES.append(dict(name=name, client=[v2([(2, b"auth"), (0xE9, b"\0\1")]) + b"hi!"], server=SERVE, port="dead", config=config))

# Rules.
for name, rule in {
    "src": "tcp-request content reject if { src 10.1.2.3 }",
    "dst-port": "tcp-request content reject if { dst_port 2222 }",
    "conn-src-is-real": "tcp-request connection reject if { src 10.1.2.3 }",
    "session-src": "tcp-request session reject if { src 10.1.2.3 }",
    "tlv": "tcp-request content reject if { fc_pp_tlv(0xE1) -m str two }",
    "tlv-first": "tcp-request content reject if { fc_pp_tlv(0xE1) -m str one }",
    "tlv-none": "tcp-request content reject if { fc_pp_tlv(0xE5) -m found }",
    "authority": "tcp-request content reject if { fc_pp_authority -m str auth }",
    "uid": "tcp-request content reject if { fc_pp_unique_id -m str u1 }",
}.items():
    case("rule-" + name, [v2([(0xE1, b"one"), (0xE1, b"two"), (2, b"auth"), (5, b"u1")]) + b"hi!"], "    " + rule)

# expect-proxy by rule
E = "listen q\n    bind 127.0.0.1:{dead}\n    tcp-request connection expect-proxy layer4 %s\n    server s2 127.0.0.1:{s1} send-proxy\n"
for name, cond, send in [
    ("yes", "if LOCALHOST", [V1 + b"hi!"]),
    ("yes-missing", "if LOCALHOST", [b"hi!"]),
    ("no", "if { src 10.0.0.0/8 }", [b"hi!"]),
    ("split", "", [V1[:9], 0.2, V1[9:] + b"hi!"]),
    ("late", "", [1.0, V1 + b"hi!"]),
]:
    CASES.append(dict(name="expect-" + name, client=send, server=SERVE, port="dead", config=E % cond))

# NetScaler client IP insertion.
MAGIC = 0x0100a5a5
IP = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 9, 9, 9, 10, 8, 8, 8]) + struct.pack(">HH", 777, 888) + bytes(16)
CIP = struct.pack(">I", MAGIC) + bytes(6) + struct.pack(">H", 40) + IP
LEGACY = struct.pack(">II", MAGIC, 40) + IP
C = f"listen q\n    bind 127.0.0.1:{{dead}} accept-netscaler-cip {MAGIC}\n    server s2 127.0.0.1:{{s1}} send-proxy\n"
for name, send in [("standard", [CIP + b"hi!"]), ("legacy", [LEGACY + b"hi!"]), ("bad-magic", [b"x" * 60 + b"!"]),
                   ("split", [CIP[:30], 0.2, CIP[30:] + b"hi!"]), ("short", [CIP[:30]]), ("shut", [SHUT])]:
    CASES.append(dict(name="cip-" + name, client=send, server=SERVE, port="dead", config=C, wait=2.0))
