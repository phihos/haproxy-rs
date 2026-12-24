#!/usr/bin/env python3
"""Random list strings through the reference's OpenSSL and through hap-tls.

usage: fuzz_lists.py <work dir of oracle.py> <seed> <cases per kind> [<record file>]

With a record file, the first 150 cases of each kind and what OpenSSL says of
them are written there, as the tests of hap-tls read them:
  fuzz_lists.py <work> 7 150 crates/hap-tls/src/algorithms/testdata/openssl.txt
"""
import random, subprocess, sys

work, seed, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rnd = random.Random(seed)
tables = subprocess.run([work + '/dump'], capture_output=True, text=True, check=True).stdout.split('\n')
ciphers = [w for l in tables if l.startswith('cipher ') for w in l.split()[2:4] if w != '(null)']
groups = [w for l in tables if l.startswith('group ') for w in l.split()[2:4]]
sigs = [w for l in tables if l.startswith('sigalg ') for w in l.split()[2:4] if w != '-']
ALIASES = '''ALL COMPLEMENTOFALL COMPLEMENTOFDEFAULT DEFAULT kRSA kEDH kDHE DH kEECDH kECDHE ECDH kPSK kRSAPSK
kECDHEPSK kDHEPSK kSRP kGOST kGOST18 aRSA aDSS DSS aNULL aECDSA ECDSA aPSK aGOST01 aGOST12 aGOST aSRP EDH DHE
EECDH ECDHE NULL RSA ADH AECDH PSK SRP 3DES RC4 RC2 IDEA SEED eNULL GOST AES128 AES256 AES AESGCM AESCCM AESCCM8
CAMELLIA128 CAMELLIA256 CAMELLIA CHACHA20 GOST2012-GOST8912-GOST8912 ARIA ARIAGCM ARIA128 ARIA256 CBC MD5 SHA1 SHA
GOST94 GOST89MAC SHA256 SHA384 GOST12 SSLv3 TLSv1 TLSv1.0 TLSv1.2 TLSv1.3 LOW MEDIUM HIGH FIPS
EDH-DSS-DES-CBC3-SHA EDH-RSA-DES-CBC3-SHA SUITEB128 SUITEB128ONLY SUITEB192 SUITEB128C2 STRENGTH SECLEVEL=1
SECLEVEL=5 SECLEVEL=6 SECLEVEL= @STRENGTH bogus'''.split()
SUITES = '''TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_CCM_SHA256
TLS_AES_128_CCM_8_SHA256 TLS_SHA256_SHA256 TLS_SHA384_SHA384 TLS_EMPTY_RENEGOTIATION_INFO_SCSV TLS_FALLBACK_SCSV
TLS_RSA_WITH_SEED_CBC_SHA TLS_RSA_WITH_IDEA_CBC_SHA TLS_GOSTR341001_WITH_NULL_GOSTR3411'''.split()


def pick(words):
    w = rnd.choice(words)
    r = rnd.random()
    if r < 0.04:
        w = w.lower()
    elif r < 0.07:
        w = w[:rnd.randrange(len(w) + 1)]
    elif r < 0.09:
        w = w + rnd.choice(['x', ' ', '-', '?'])
    return w


def noise(s, alphabet):
    s = list(s)
    while rnd.random() < 0.15:
        at = rnd.randrange(len(s) + 1)
        if s and rnd.random() < 0.4:
            del s[min(at, len(s) - 1)]
        else:
            s.insert(at, rnd.choice(alphabet))
    return ''.join(s)


def cipher_list():
    parts = []
    for _ in range(rnd.choice([1, 1, 2, 2, 3, 4, 6, 9])):
        op = rnd.choice(['', '', '', '', '!', '-', '+', '@'])
        word = pick(ALIASES if rnd.random() < 0.7 else ciphers)
        while rnd.random() < 0.25:
            word += '+' + pick(ALIASES if rnd.random() < 0.8 else ciphers)
        parts.append(op + word)
    s = ''.join(p + rnd.choice([':', ':', ':', ',', ' ', ';', '::']) for p in parts)
    if rnd.random() < 0.8:
        s = s[:-1]
    return noise(s, ':,; !+-@=_.*A1')


def group_list():
    s = ''
    for i in range(rnd.choice([1, 2, 3, 4, 6, 8, 12])):
        if i:
            s += rnd.choice([':', ':', ':', '/', ' : ', ' / '])
        prefix = ''.join(rnd.choice('*?-') for _ in range(rnd.choice([0, 0, 0, 1, 1, 2, 3])))
        name = pick(groups if rnd.random() < 0.5 else groups[:9])
        if rnd.random() < 0.15:
            name = rnd.choice(['DEFAULT', 'default', 'DEFAULT_SUITE_B', 'GC256A', 'bogus', 'D', 'x' * 63, 'x' * 64])
        s += prefix + name
    return noise(s, ':/*?- \tdD')


def suite_list():
    s = ':'.join(pick(SUITES if rnd.random() < 0.8 else ciphers) for _ in range(rnd.choice([1, 1, 2, 3, 5])))
    return noise(s, ': ,x')


def sig_list():
    parts = []
    for _ in range(rnd.choice([1, 1, 2, 3, 5])):
        if rnd.random() < 0.5:
            w = pick(sigs)
        else:
            side = ['RSA', 'RSA-PSS', 'PSS', 'DSA', 'ECDSA', 'SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512',
                    'sha256', 'Sha256', 'MD5', 'rsa', 'ecdsa', 'gost2012_256', 'md_gost12_256', 'ED25519', 'x']
            w = rnd.choice(side) + '+' + rnd.choice(side)
        parts.append(rnd.choice(['', '', '', '?']) + w)
    return noise(':'.join(parts), ':+? x')


cases = [(k, f()) for k, f in (('c', cipher_list), ('g', group_list), ('s', suite_list), ('a', sig_list))
         for _ in range(count)]
feed = ''.join(f'{k} {s.encode().hex()}\n' for k, s in cases)
answers = [subprocess.run([work + p], input=feed, capture_output=True, text=True, check=True).stdout.split('\n')
           for p in ('/openssl', '/rust/target/release/lists')]
if len(sys.argv) > 4:
    with open(sys.argv[4], 'w') as record:
        for (kind, s), c in zip(cases, answers[0]):
            record.write(f'{kind} {s.encode().hex()} {c}\n')
wrong = {}
accepted = {k: 0 for k in 'cgsa'}
for (kind, s), c, rust in zip(cases, *answers):
    accepted[kind] += c.startswith('ok')
    if c != rust:
        wrong.setdefault(kind, []).append((s, c, rust))
print(f'{len(cases)} cases, accepted by OpenSSL: {accepted}')
for kind, list_ in wrong.items():
    print(f'{kind}: {len(list_)} differ, shortest:')
    for s, c, rust in sorted(list_, key=lambda x: len(x[0]))[:5]:
        print(f'  {s!r}\n    openssl {c[:200]}\n    hap-tls {rust[:200]}')
sys.exit(1 if wrong else 0)
