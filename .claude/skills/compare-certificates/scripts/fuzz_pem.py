#!/usr/bin/env python3
"""Damaged PEM files through both binaries:
fuzz_pem.py REPO REFERENCE START COUNT [--as POSITION] [--work DIR] [--keep N] [--only N,N]

Without --as each case is a server's `crt` or `ca-file`. POSITION is one of server, server-ca, bind, bind-ca, crl,
sign (`ca-sign-file`), dh (`ssl-dh-param-file`), crt-dh (DH parameters inside a `crt`) and key (the `.key` file beside a certificate). `--seed FILE` damages those files (new key or certificate types) in place of the testdata ones. Differences are sorted into
those where only one binary takes the file, another exit status, and other text. The files of differing cases stay in
DIR (default /tmp/fuzz-pem), one directory per case."""
import argparse, random, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('repo', type=Path)
p.add_argument('reference', type=Path)
p.add_argument('start', type=int)
p.add_argument('count', type=int)
p.add_argument('--as', dest='position', choices=['server', 'server-ca', 'bind', 'bind-ca', 'crl', 'sign', 'dh', 'crt-dh', 'key'])
p.add_argument('--work', type=Path, default=Path('/tmp/fuzz-pem'))
p.add_argument('--keep', type=int)
p.add_argument('--seed', action='append', type=Path, help='damage these files in place of the built-in ones (repeatable)')
p.add_argument('--only', help='case numbers, comma separated, in place of the range')
args = p.parse_args()
repo, reference, work = args.repo.resolve(), args.reference.resolve(), args.work.resolve()
data = repo / 'crates/hap-tls/src/store/testdata'
read = lambda *names: b''.join((data / n).read_bytes() for n in names)
SEEDS = [read('leaf.crt', 'leaf.key'), read('leaf.key', 'leaf.crt', 'ca.crt'), read('rsa.crt', 'rsa.key'),
         read('ca.crt', 'crl.pem'), read('crl.pem'), read('ca.crt'), read('rsa.crt', 'rsa.traditional.key'),
         read('rsa.crt', 'rsa.encrypted.key'), read('ed.crt', 'ed.key'), read('p384.crt', 'p384.key')]
if args.seed:
    SEEDS = [f.read_bytes() for f in args.seed]
KINDS = [b'CERTIFICATE', b'X509 CRL', b'PRIVATE KEY', b'RSA PRIVATE KEY', b'DH PARAMETERS', b'TRUSTED CERTIFICATE',
         b'X509 CERTIFICATE', b'EC PRIVATE KEY', b'ENCRYPTED PRIVATE KEY', b'FOO']
BODIES = [b'MIIB', b'MAMCAQA=', b'aGVsbG8=', b'MA==', b'MIA=']
LINES = [b'', b'a: b', b'====', b' ', b'-', b'Proc-Type: 4,ENCRYPTED', b'-----BEGIN X-----'] + [
    b'-----%s %s-----' % (end, kind) for end in (b'BEGIN', b'END') for kind in (b'CERTIFICATE', b'PRIVATE KEY')]


# DH parameters: `openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048` and `openssl dhparam -dsaparam 1024`.
DH2048 = b"""-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
"""
DH1024 = b"""-----BEGIN DH PARAMETERS-----
MIIBJwKBgQD39bOTxyxeXlkJzsMGDNTGAfrs/Q52uXukkISkq2KRmFbrKvaWxLPu
5EfQCHJY34f5GFscrpOhoBp+gvTyROD4GMiakWCQhujTbLkq2VwXbA6mWrmI51nQ
qFtZ+oRI+E+3YgEOsNPjsYzu7tP32aPZp/3zx9cs6fPNILnd7yjkwQKBgQCGo9ao
4X0mSnVYu7QzzwkFX0VOH16FDPDEREtAK5BEFZIh4U5Ex4i6/GTA62hnLF0/o7D3
xBf/mSzIKsrq2C3+FhsADcBh1QKUo72LW+DLiv1ZMaRSrACBq3iwzK34qZa5X+cN
LnePKBihkchvtfRVmpUbhmtKtIYxlVL81Sri2wIdAKDxsZwofd7p2gvvykii8iNb
vm+4R16ZkrjbcIE=
-----END DH PARAMETERS-----
"""
KEYED = [('leaf.crt', 'leaf.key'), ('rsa.crt', 'rsa.key'), ('rsa.crt', 'rsa.traditional.key'),
         ('rsa.crt', 'rsa.encrypted.key'), ('ed.crt', 'ed.key'), ('p384.crt', 'p384.key')]
DH_SEEDS = [DH2048, DH1024, read('leaf.crt', 'leaf.key') + DH2048, DH1024 + read('rsa.crt', 'rsa.key'), DH2048 + DH1024]

POSITIONS = {
    'server': 'server s 127.0.0.1:1 ssl verify none crt f.pem',
    'server-ca': 'server s 127.0.0.1:1 ssl verify none ca-file f.pem',
    'bind': 'bind :1 ssl crt f.pem',
    'bind-ca': 'bind :1 ssl crt good.pem verify required ca-file f.pem',
    'crl': 'bind :1 ssl crt good.pem verify required ca-file ca.crt crl-file f.pem',
    'sign': 'bind :1 ssl crt good.pem ca-sign-file f.pem generate-certificates',
    'dh': 'bind :1 ssl crt good.pem',
    'crt-dh': 'bind :1 ssl crt f.pem',
    'key': 'bind :1 ssl crt f.pem',
}
ISSUERS = {'bind-ca': [read('ca.crt'), read('ca.crt', 'crl.pem'), read('leaf.crt', 'ca.crt')],
           'crl': [read('crl.pem'), read('ca.crt', 'crl.pem')],
           'sign': [read('ca.crt', 'leaf.key'), read('leaf.crt', 'leaf.key'), read('rsa.crt', 'rsa.key'),
                    read('leaf.key', 'leaf.crt', 'ca.crt'), read('rsa.crt', 'rsa.encrypted.key')],
           'dh': DH_SEEDS, 'crt-dh': DH_SEEDS}


def mutate(content, r):
    lines = content.split(b'\n')
    for _ in range(r.randint(1, 4)):
        kind, i = r.randrange(11), r.randrange(len(lines))
        if kind == 0:
            del lines[i]
        elif kind == 1:
            lines.insert(i, lines[i])
        elif kind == 2:
            lines.insert(i, r.choice(LINES))
        elif kind == 3 and lines[i]:
            s = bytearray(lines[i])
            s[r.randrange(len(s))] = r.choice(b'A=-! \t\r\x00:0z/\x80\x0b')
            lines[i] = bytes(s)
        elif kind == 4:
            lines[i] += r.choice([b' ', b'\r', b'\t', b'=', b'A', b'AAAA', b'\x00x', b'\xff'])
        elif kind == 5:
            lines[i] = lines[i][:r.randrange(len(lines[i]) + 1)]
        elif kind == 6:
            lines = lines[:i + 1]
        elif kind == 7:
            lines[i:i] = r.choice(SEEDS).split(b'\n')
        elif kind == 8:
            name = r.choice(KINDS)
            lines[i:i] = [b'-----BEGIN %s-----' % name, r.choice(BODIES), b'-----END %s-----' % name]
        elif kind == 9 and lines[i] and b'-' not in lines[i]:
            s = bytearray(lines[i])
            s[r.randrange(min(len(s), 16))] = r.choice(b'ABCDEFGHIJKLMNOP0123456789+/')
            lines[i] = bytes(s)
        elif kind == 10:
            lines.insert(0, r.choice([b'\xef\xbb\xbf', b'junk', b'A' * 300]))
        lines = lines or [b'']
    return b'\n'.join(lines)


def run(binary, directory):
    try:
        p = subprocess.run([binary, '-c', '-f', 't.cfg'], cwd=directory, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        return None
    out = re.sub(r'\( *\d+\)', '', (p.stdout + p.stderr).decode('latin1'))
    return '%d\n%s' % (p.returncode, '\n'.join(l for l in out.split('\n') if 'path to' not in l and 'version is' not in l))


def case(n):
    r = random.Random(n)
    directory = work / str(n)
    directory.mkdir(parents=True, exist_ok=True)
    position = args.position
    content = mutate(r.choice(ISSUERS.get(position, SEEDS)), r)
    if position == 'key':
        # The certificate in the file of the line, the damaged one beside it.
        cert, key = r.choice(KEYED)
        (directory / 'f.pem').write_bytes(read(cert))
        (directory / 'f.pem.key').write_bytes(mutate(read(*r.choice([(key,), (cert, key)])), r))
    else:
        (directory / 'f.pem').write_bytes(content)
    if position is None:
        position = r.choice(['server', 'server-ca'])
    line = POSITIONS[position]
    head = ''
    if position == 'dh':
        head = 'global\n ssl-dh-param-file f.pem\n'
    for name, files in (('good.pem', ('leaf.crt', 'leaf.key')), ('ca.crt', ('ca.crt',))):
        if name in line:
            (directory / name).write_bytes(read(*files))
    section = 'frontend f\n default_backend b\n %s\nbackend b\n' % line if line.startswith('bind') else 'backend b\n %s\n' % line
    if position == 'key':
        head = 'global\n ssl-passphrase-cmd %s\n' % (work / 'phrase.sh')
    (directory / 't.cfg').write_text(head + 'defaults\n mode http\n timeout connect 1s\n timeout client 1s\n'
                                     ' timeout server 1s\n' + section)
    theirs, ours = run(reference / 'haproxy', directory), run(binary, directory)
    same = theirs is None or theirs == ours
    if n != args.keep and (same or args.keep is not None):
        shutil.rmtree(directory)
    return None if same else (n, position, theirs, ours)


def difference(theirs, ours):
    if ours is None:
        return 'ours hangs', '', ''
    a, b = theirs.split('\n'), ours.split('\n')
    status = a[0], b[0]
    kind = 'one takes it' if '0' in status and status[0] != status[1] else 'status' if status[0] != status[1] else 'text'
    first = next(((x, y) for x, y in zip(a[1:] + [''] * len(b), b[1:] + [''] * len(a)) if x != y), ('', ''))
    return kind, *(re.sub(r'\d+', 'N', l)[-110:] for l in first)


work.mkdir(parents=True, exist_ok=True)
(work / 'phrase.sh').write_text('#!/bin/sh\nprintf secret\n')
(work / 'phrase.sh').chmod(0o755)
binary = work / 'haproxy-ours'
shutil.copy(repo / 'target/debug/haproxy', binary)
subprocess.run(['strip', binary], check=False)
numbers = [int(n) for n in args.only.split(',')] if args.only else range(args.start, args.start + args.count)
with ThreadPoolExecutor(2) as pool:
    found = [x for x in pool.map(case, numbers) if x]
binary.unlink()
print(len(found), 'of', len(numbers), 'differ')
kinds = {}
for n, position, theirs, ours in found:
    kinds.setdefault((position, *difference(theirs, ours)), []).append(n)
order = ['ours hangs', 'one takes it', 'status', 'text']
for key, cases in sorted(kinds.items(), key=lambda kv: (order.index(kv[0][1]), -len(kv[1]))):
    print(len(cases), cases[:4], key)
if not found and args.keep is None:
    shutil.rmtree(work)
