#!/usr/bin/env python3
"""Certificates with random names, dates and serials, for comparing the utility
functions with ssl_utils.c. Usage: record.py SEED COUNT prints one DER in hex per
line. Feed them to a harness that prints what the C functions say (the format is
that of dump() in ../tests.rs) and keep "der answer" lines in c_results.txt."""
import random, sys

def tlv(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    d = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(d)]) + d + body

def oid(text):
    parts = [int(p) for p in text.split('.')]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 127]
        while p > 127:
            p >>= 7
            chunk.append(128 | (p & 127))
        out += bytes(reversed(chunk))
    return tlv(6, bytes(out))

OIDS = ['2.5.4.3', '2.5.4.6', '2.5.4.10', '2.5.4.11', '2.5.4.5', '2.5.4.7', '2.5.4.8', '2.5.4.9',
        '1.2.840.113549.1.9.1', '0.9.2342.19200300.100.1.25', '2.5.4.200', '1.3.6.1.4.1.311.60.2.1.3',
        '2.5.4.4', '2.5.4.42', '2.5.4.12', '0.9.2342.19200300.100.1.1', '2.5.4.97', '2.5.4.17']
P256 = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f2'
                     '77037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406'
                     '837bf51f5')

def value(r):
    alphabet = ['a', 'B', ' ', ',', '+', '"', '\\', '<', '>', ';', '#', '=', '/', 'é', '\x01', '\x7f', '€', '*', '.']
    text = ''.join(r.choice(alphabet) for _ in range(r.choice([0, 1, 2, 3, 5, 12])))
    tag = r.choice([0x0c] * 5 + [0x13] * 3 + [0x16, 0x14, 0x1e, 0x1c, 0x03, 0x12] * 8 + [0x04, 0x02, 0x1a])
    if tag == 0x02:
        return tlv(tag, bytes([r.randint(1, 127)]))
    if tag == 0x03:
        return tlv(tag, b'\0' + text.encode()[:4])
    if tag == 0x1e:
        data = text.encode('utf-16-be')
    elif tag == 0x1c:
        data = text.encode('utf-32-be')
    elif tag == 0x0c:
        data = text.encode()
    else:
        data = text.encode('latin1', 'replace')
    if r.random() < 0.08:
        data += b'\0' * r.randint(1, 2)
    if r.random() < 0.04:
        data = b'a\0b' + data
    return tlv(tag, data)

def name(r):
    sets = []
    for _ in range(r.choice([0, 1, 2, 3, 4, 6])):
        members = [tlv(0x30, oid(r.choice(OIDS[:r.choice([4, len(OIDS)])])) + value(r))
                   for _ in range(r.choice([1, 1, 1, 2]))]
        sets.append(tlv(0x31, b''.join(sorted(members))))
    return tlv(0x30, b''.join(sets))

def time(r):
    two = lambda low, high: '%02d' % r.randint(low, high)
    text = two(1, 12) + two(1, 31) + two(0, 23) + two(0, 59)
    if r.random() < 0.9:
        text += two(0, 59)
    if r.random() < 0.6:
        tag, text = 0x17, two(0, 99) + text
    else:
        tag, text = 0x18, str(r.choice([1969, 1970, 2000, 2024, 2038, 2049, 2050, 2100, 9999])) + text
        if r.random() < 0.15:
            text += '.' + str(r.randint(0, 999))
    text += r.choice(['Z'] * 8 + ['', '+0130', '-1200', 'X'])
    return tlv(tag, text.encode())

def certificate(r):
    algorithm = tlv(0x30, oid('1.2.840.10045.4.3.2'))
    number = r.getrandbits(r.choice([1, 7, 8, 63, 64, 159])) * r.choice([1, 1, 1, -1])
    size = 1
    while not -(1 << (8 * size - 1)) <= number < (1 << (8 * size - 1)):
        size += 1
    serial = tlv(2, number.to_bytes(size, 'big', signed=True))
    tbs = tlv(0xa0, tlv(2, b'\2')) + serial + algorithm + name(r) + tlv(0x30, time(r) + time(r)) + name(r) + P256
    return tlv(0x30, tlv(0x30, tbs) + algorithm + tlv(3, b'\0\x30\x06\x02\x01\x01\x02\x01\x01'))

r = random.Random(int(sys.argv[1]))
for _ in range(int(sys.argv[2])):
    print(certificate(r).hex())
