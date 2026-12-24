#!/usr/bin/env python3
"""Random bind lines and crt-list files through both binaries:
fuzz_bind.py REPO REFERENCE START COUNT [--keep N]"""
import random, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

repo, reference = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
start, count = int(sys.argv[3]), int(sys.argv[4])
keep = int(sys.argv[6]) if sys.argv[5:6] == ['--keep'] else None
work = Path('/tmp/fuzz-bind')
data = repo / 'crates/hap-tls/src/store/testdata'
read = lambda *names: b''.join((data / n).read_bytes() for n in names)

LEAF, RSA, ED = read('leaf.crt', 'leaf.key'), read('rsa.crt', 'rsa.key'), read('ed.crt', 'ed.key')
FILES = {'a.pem': LEAF, 'b.pem': RSA, 'c.pem': ED, 'weak.pem': read('weak.crt', 'weak.key'),
         'split': read('leaf.crt'), 'split.key': read('leaf.key'), 'bundle.rsa': RSA, 'bundle.ecdsa': LEAF,
         'dir/one.pem': RSA, 'dir/two.pem': LEAF, 'dir/.hidden.pem': b'junk', 'dir/x.key': b'junk', 'dir/x.issuer': b'junk',
         'dir2/bad.pem': b'junk', 'dir2/ok.pem': ED, 'ca.crt': read('ca.crt'), 'crl.pem': read('crl.pem'),
         'junk.pem': b'junk\n', 'nokey.pem': read('rsa.crt'), 'empty.pem': b''}
CERTS = ['a.pem', 'b.pem', 'c.pem', 'split', 'bundle', 'weak.pem', 'junk.pem', 'nokey.pem', 'none', 'dir', 'dir/',
         'dir2', 'emptydir', 'empty.pem', 'bundle.rsa']
CAS = ['ca.crt', 'crl.pem', 'junk.pem', 'none', 'dir', 'emptydir', '@system-ca']
NAMES = ['www.example.com', '*.example.com', '!a.example.com', 'b.test', '*', '!*', '!*.b.test', '*.Example.ORG',
         'www.example.org', '!www.example.com', 'rsa.test', '*.test', '.', '!', 'x']
# (keyword, values): the values are tried whether they fit or not.
OPTIONS = [('alpn', ['h2', 'http/1.1,h2', '', ',']), ('npn', ['h2']), ('verify', ['none', 'optional', 'required', 'no', '']),
           ('ca-file', CAS), ('ca-verify-file', CAS), ('crl-file', CAS), ('ssl-min-ver', ['TLSv1.0', 'TLSv1.2', 'TLSv1.3', 'x', '']),
           ('ssl-max-ver', ['TLSv1.1', 'TLSv1.2', 'TLSv1.3']), ('curves', ['P-256', '']), ('ecdhe', ['secp384r1']),
           ('sigalgs', ['RSA+SHA256']), ('client-sigalgs', ['RSA+SHA256']), ('ciphers', ['HIGH']),
           ('ciphersuites', ['TLS_AES_128_GCM_SHA256']), ('ktls', ['on', 'off', 'x'])]
SWITCHES = ['no-ca-names', 'no-alpn', 'allow-0rtt']
STORE = [('crt', ['a.pem', 'none']), ('key', ['split.key', 'b.pem', 'none', 'junk.pem']), ('issuer', ['ca.crt', 'junk.pem']),
         ('sctl', ['junk.pem', 'none']), ('jwt', ['on', 'off', 'x']), ('alias', ['q']), ('keytype', ['RSA', 'x']),
         ('bits', ['1', '1x', '']), ('curves', ['P-256']), ('domains', ['a,b']), ('ips', ['1.2.3.4']),
         ('generate-dummy', ['on', 'off', 'x'])]


def brackets(r):
    words = []
    for _ in range(r.choice([0, 1, 1, 2, 3])):
        kind = r.random()
        if kind < 0.55:
            name, values = r.choice(OPTIONS)
            words += [name] + ([r.choice(values)] if r.random() < 0.95 else [])
        elif kind < 0.65:
            words.append(r.choice(SWITCHES))
        elif kind < 0.93:
            name, values = r.choice(STORE)
            words += [name] + ([r.choice(values)] if r.random() < 0.95 else [])
        else:
            words.append(r.choice(['bogus', 'strict-sni', 'ssl', 'ocsp-update']))
    return ' '.join(w for w in words if w)


def list_line(r):
    kind = r.random()
    if kind < 0.05:
        return r.choice(['', '# comment', '   ', '  # not a comment', '[a.pem]', 'a.pem ]', 'a.pem [[', 'a.pem [alpn h2'])
    path = r.choice(CERTS[:5] * 4 + CERTS)
    out = [path]
    if r.random() < 0.45:
        opening, closing = r.choice([('[', ']')] * 20 + [('[', ''), ('', ']'), ('[[', ']'), ('[', ']]')])
        out.append(opening + brackets(r) + closing)
    out += [r.choice(NAMES) for _ in range(r.choice([0, 0, 1, 2, 4]))]
    if r.random() < 0.03:
        out.insert(1, r.choice(NAMES))
    return r.choice([' ', ' ', '\t', '  ']).join(out)


def crt_list(r):
    text = '\n'.join(list_line(r) for _ in range(r.choice([0, 1, 1, 2, 3, 5])))
    return text + ('\n' if r.random() < 0.95 else '')


def bind_line(r, port):
    words = ['bind :%d' % port]
    if r.random() < 0.9:
        words.append('ssl')
    for _ in range(r.choice([1, 1, 2, 3, 4])):
        kind = r.random()
        if kind < 0.3:
            words.append('crt ' + r.choice(CERTS))
        elif kind < 0.4:
            words.append('default-crt ' + r.choice(CERTS))
        elif kind < 0.65:
            words.append('crt-list ' + r.choice(['l1', 'l1', 'l2', 'l1/', 'none', 'dir', 'emptydir']))
        elif kind < 0.72:
            words.append('strict-sni')
        elif kind < 0.75:
            words.append('generate-certificates')
        else:
            name, values = r.choice(OPTIONS)
            words.append(name + ' ' + r.choice(values))
    return ' '.join(words)


def run(binary, directory):
    try:
        p = subprocess.run([binary, '-c', '-f', 't.cfg'], cwd=directory, capture_output=True, timeout=2)
    except subprocess.TimeoutExpired:
        return None
    out = re.sub(r'\( *\d+\)', '', (p.stdout + p.stderr).decode('latin1'))
    return '%d\n%s' % (p.returncode, '\n'.join(l for l in out.split('\n') if 'path to' not in l and 'version is' not in l))


def case(n):
    r = random.Random(n)
    directory = work / str(n)
    for name, content in FILES.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(content)
    (directory / 'emptydir').mkdir(exist_ok=True)
    for name in ('l1', 'l2'):
        (directory / name).write_text(crt_list(r))
    binds = '\n '.join(bind_line(r, 8000 + i) for i in range(r.choice([1, 1, 1, 2, 3])))
    (directory / 't.cfg').write_text('global\n expose-experimental-directives\ndefaults\n mode http\n timeout connect 1s\n'
                                     ' timeout client 1s\n timeout server 1s\nfrontend f\n %s\n' % binds)
    theirs, ours = run(reference / 'haproxy', directory), run(repo / 'target/debug/haproxy', directory)
    same = theirs is None or theirs == ours
    if n != keep and (same or keep is not None):
        shutil.rmtree(directory)
    return None if same else (n, theirs, ours)


with ThreadPoolExecutor(2) as pool:
    found = [x for x in pool.map(case, range(start, start + count)) if x]
print(len(found), 'of', count, 'differ')
kinds = {}
for n, theirs, ours in found:
    a, b = theirs.split('\n'), (ours or 'hang').split('\n')
    first = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    line = lambda text: re.sub(r'\S*\.cfg:\d+', '', text[first])[-110:] if first < len(text) else '(end)'
    kinds.setdefault((line(a), line(b)), []).append(n)
for key, cases in sorted(kinds.items(), key=lambda kv: -len(kv[1]))[:14]:
    print(len(cases), cases[:4], '\n    C', key[0], '\n    R', key[1])
if keep is None:
    shutil.rmtree(work)
