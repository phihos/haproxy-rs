#!/usr/bin/env python3
"""Cases for the functions of quic_tls.c. Usage: record.py HARNESS SEED COUNT
[MAXPAYLOAD] prints `case => what C says` lines, the content of c_results.txt
(`record.py HARNESS 1 240 64`). QUIC_C_CASES=FILE makes the test `c_functions`
take another file. The harness reads a case per line and prints one line:

  p VERSION SUITE SERVER DCID PN AAD PAYLOAD SAMPLE
      (quic_derive_initial_secret, quic_tls_derive_initial_secrets and
      quic_tls_derive_keys, then seal with quic_aead_iv_build and
      quic_tls_encrypt and, with quic_tls_hp_encrypt, mask a first byte 43 and a
      number 01020304) -> ciphertext+tag, the masked byte and number
  r VERSION ODCID PACKET  (quic_tls_generate_retry_integrity_tag) -> tag
  h SECRET SALT LABEL LENGTH  (quic_hkdf_extract_and_expand, SHA-256) -> bytes

VERSION indexes quic_versions, SUITE is AES-128, AES-256, ChaCha20; `-` is empty.
A harness is built as the compare-with-c-internals skill says."""
import random, subprocess, sys

harness, seed, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
longest = int(sys.argv[4]) if len(sys.argv) > 4 else 1500
r = random.Random(seed)

def data(low, high):
    n = r.randint(low, high)
    return r.randbytes(n).hex() or '-'

def case():
    kind = r.choice('pppppprh')
    if kind == 'p':
        pn = r.choice([0, 1, r.randrange(1 << 8), r.randrange(1 << 32), r.randrange(1 << 62), (1 << 62) - 1])
        sample = r.randbytes(16)
        if r.random() < 0.2:
            sample = r.choice([b'\xff\xff\xff\xff', b'\xfe\xff\xff\xff', bytes(4)]) + sample[4:]
        payload = data(0, r.choice([longest, 64]))
        return f'p {r.randrange(3)} {r.randrange(3)} {r.randrange(2)} {data(0, 20)} {pn} {data(1, 40)} {payload} {sample.hex()}'
    if kind == 'r':
        return f'r {r.randrange(3)} {data(0, 20)} {data(1, min(longest, 200))}'
    return f'h {data(1, 64)} {data(1, 32)} {data(1, 40)} {r.choice([1, 12, 16, 20, 32, 33, 64, 255])}'

cases = [case() for _ in range(count)]
out = subprocess.run([harness], input=''.join(c + '\n' for c in cases), capture_output=True, text=True, check=True).stdout.splitlines()
assert len(out) == len(cases)
for c, o in zip(cases, out):
    print(f'{c} => {o}')
