#!/usr/bin/env python3
"""Damaged PEM files through both binaries: fuzz_pem.py REPO REFERENCE START COUNT [--keep N]"""
import random, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

repo, reference = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
start, count = int(sys.argv[3]), int(sys.argv[4])
keep = int(sys.argv[6]) if sys.argv[5:6] == ['--keep'] else None
work = Path('/tmp/fuzz-pem')
data = repo / 'crates/hap-tls/src/store/testdata'
read = lambda *names: b''.join((data / n).read_bytes() for n in names)
SEEDS = [read('leaf.crt', 'leaf.key'), read('leaf.key', 'leaf.crt', 'ca.crt'), read('rsa.crt', 'rsa.key'),
         read('ca.crt', 'crl.pem'), read('crl.pem'), read('ca.crt'), read('rsa.crt', 'rsa.traditional.key'),
         read('rsa.crt', 'rsa.encrypted.key'), read('ed.crt', 'ed.key'), read('p384.crt', 'p384.key')]
KINDS = [b'CERTIFICATE', b'X509 CRL', b'PRIVATE KEY', b'RSA PRIVATE KEY', b'DH PARAMETERS', b'TRUSTED CERTIFICATE',
         b'X509 CERTIFICATE', b'EC PRIVATE KEY', b'ENCRYPTED PRIVATE KEY', b'FOO']
BODIES = [b'MIIB', b'MAMCAQA=', b'aGVsbG8=', b'MA==', b'MIA=']
LINES = [b'', b'a: b', b'====', b' ', b'-', b'Proc-Type: 4,ENCRYPTED', b'-----BEGIN X-----'] + [
    b'-----%s %s-----' % (end, kind) for end in (b'BEGIN', b'END') for kind in (b'CERTIFICATE', b'PRIVATE KEY')]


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
    (directory / 'f.pem').write_bytes(mutate(r.choice(SEEDS), r))
    option = r.choice(['crt f.pem', 'ca-file f.pem'])
    (directory / 't.cfg').write_text('defaults\n mode http\n timeout connect 1s\n timeout client 1s\n timeout server 1s\n'
                                     'backend b\n server s 127.0.0.1:1 ssl verify none %s\n' % option)
    theirs, ours = run(reference / 'haproxy', directory), run(repo / 'target/debug/haproxy', directory)
    same = theirs is None or theirs == ours
    if n != keep and (same or keep is not None):
        shutil.rmtree(directory)
    return None if same else (n, option, theirs, ours)


with ThreadPoolExecutor(2) as pool:
    found = [x for x in pool.map(case, range(start, start + count)) if x]
print(len(found), 'of', count, 'differ')
kinds = {}
for n, option, theirs, ours in found:
    first = lambda text: next((l for l in (text or 'hang').split('\n') if 'ALERT' in l), 'accepted')
    kinds.setdefault((option, first(theirs)[-90:], first(ours)[-90:]), []).append(n)
for key, cases in sorted(kinds.items(), key=lambda kv: -len(kv[1]))[:12]:
    print(len(cases), cases[:4], key)
if keep is None:
    shutil.rmtree(work)
