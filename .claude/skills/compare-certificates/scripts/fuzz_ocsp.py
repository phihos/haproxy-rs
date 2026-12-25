#!/usr/bin/env python3
"""OCSP responses (well formed, re-encoded in BER, damaged) and the lines that
load them through both binaries: fuzz_ocsp.py REPO REFERENCE WORK SEED COUNT
WORK is a directory of your own; the files of a case that differs are copied to WORK/diff-SEED-CASE (keys and
signatures are not those of a seed, so they cannot be made again). Needs the `cryptography` module."""
import datetime, hashlib, random, re, shutil, subprocess, sys
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, AuthorityInformationAccessOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

repo, reference, work = (Path(p).resolve() for p in sys.argv[1:4])
seed, count = int(sys.argv[4]), int(sys.argv[5])
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
DAY = datetime.timedelta(days=1)


def tlv(tag, content):
    n = len(content)
    if n < 128:
        return bytes([tag, n]) + content
    size = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + content


def seq(*parts):
    return tlv(0x30, b''.join(parts))


def oid(text):
    arcs = [int(x) for x in text.split('.')]
    out = []
    for v in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        digits = [v & 0x7f]
        while v >> 7:
            v >>= 7
            digits.append(0x80 | (v & 0x7f))
        out += digits[::-1]
    return tlv(6, bytes(out))


def integer(v, tag=2):
    n = (v if v >= 0 else ~v).bit_length() // 8 + 1
    return tlv(tag, v.to_bytes(n, 'big', signed=True))


def gentime(r, t):
    text = t.strftime('%Y%m%d%H%M%S')
    zone = 'Z'
    if r.random() < 0.06:
        zone = r.choice(['', 'z', '+0000', '-0100', '+1300', '.5Z', '.Z', 'ZZ', ' Z'])
    if r.random() < 0.04:
        text = r.choice([text[:12], text[:10], text[:4] + '1332' + text[8:], text[:8] + '246060', '20270229000000',
                         '20280229000000', '00000101000000', '99991231235959', text + '00'])
    return tlv(0x18, (text + zone).encode())


# The certificates, made once for a work directory.
HASHES = {'sha1': ('1.3.14.3.2.26', hashlib.sha1), 'sha256': ('2.16.840.1.101.3.4.2.1', hashlib.sha256),
          'sha384': ('2.16.840.1.101.3.4.2.2', hashlib.sha384), 'md5': ('1.2.840.113549.2.5', hashlib.md5)}


def build(cn, key, issuer=None, issuer_key=None, ca=False, url=None, usage=None, serial=None, akid=True, skid=True):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer.subject if issuer else name)
         .public_key(key.public_key()).serial_number(serial or x509.random_serial_number())
         .not_valid_before(NOW - 10 * DAY).not_valid_after(NOW + 3650 * DAY))
    if ca:
        b = b.add_extension(x509.BasicConstraints(True, None), True)
    if skid:
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    if akid:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((issuer_key or key).public_key()), False)
    if usage is not None:
        flags = dict.fromkeys(['digital_signature', 'content_commitment', 'key_encipherment', 'data_encipherment',
                               'key_agreement', 'key_cert_sign', 'crl_sign', 'encipher_only', 'decipher_only'], False)
        flags.update(dict.fromkeys(usage, True))
        b = b.add_extension(x509.KeyUsage(**flags), True)
    if url is not None:
        b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(url))]), False)
    return b.sign(issuer_key or key, hashes.SHA256())


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def keypem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def public_bits(cert):
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def read(i):
        n, head = spki[i + 1], 2
        if n & 0x80:
            head += n & 0x7f
            n = int.from_bytes(spki[i + 2:i + head], 'big')
        return i + head, i + head + n
    start, _ = read(0)
    _, algorithm_end = read(start)
    bits, end = read(algorithm_end)
    return spki[bits + 1:end]


class Pki:
    def __init__(self):
        key = lambda: ec.generate_private_key(ec.SECP256R1())
        cak, other_k, twin_k = key(), key(), key()
        ca = build('ocsp ca', cak, ca=True)
        self.other = build('other ca', other_k, ca=True)
        # The same name with another key.
        twin = build('ocsp ca', twin_k, ca=True)
        weak = build('ocsp ca', cak, ca=True, usage=['digital_signature'])
        self.cas = {'ca': ca, 'other': self.other, 'twin': twin, 'weak': weak}
        rsak = rsa.generate_private_key(65537, 2048)
        url = 'http://127.0.0.1:1/ocsp'
        leaf = lambda k, **kw: (build('leaf', k, ca, cak, **{'url': url, **kw}), k)
        self.leaves = {'ec': leaf(key()), 'rsa': leaf(rsak), 'nourl': leaf(key(), url=None),
                       'noakid': leaf(key(), akid=False), 'long': leaf(key(), serial=(1 << 158) + 5),
                       'short': leaf(key(), serial=1), 'high': leaf(key(), serial=128)}
        selfk = key()
        self.leaves['self'] = (build('leaf', selfk, url=url), selfk)
        self.signers = [cak, other_k]


def cert_id(r, pki, leaf, issuer, damaged):
    alg = 'sha1' if not damaged or r.random() < 0.9 else r.choice(list(HASHES))
    name, h = HASHES[alg]
    params = r.choice([tlv(5, b'')] * 8 + [b'', integer(1), seq(), tlv(4, b'x'), tlv(0x80, b'ab')])
    name_hash, key_hash = h(leaf.issuer.public_bytes()).digest(), h(public_bits(issuer)).digest()
    serial = leaf.serial_number
    if damaged and r.random() < 0.08:
        which = r.randrange(4)
        if which == 0:
            name_hash = r.choice([name_hash[:-1], name_hash + b'\0', bytes(20), key_hash])
        elif which == 1:
            key_hash = r.choice([key_hash[:-1], key_hash + b'\0', bytes(20), name_hash])
        elif which == 2:
            serial = r.choice([serial + 1, serial - 1, -serial, 0])
        else:
            name = r.choice(['1.3.14.3.2.26.1', '1.3.14.3.2.29', '1.2.840.113549.1.1.5', '2.5.4.3'])
    return seq(seq(oid(name), params), tlv(4, name_hash), tlv(4, key_hash), integer(serial))


def extensions(r, number):
    if r.random() < 0.85:
        return b''
    entries = []
    for _ in range(r.choice([0, 1, 1, 2])):
        critical = r.choice([b'', tlv(1, b'\xff'), tlv(1, b'\0'), tlv(1, b'')])
        entries.append(seq(oid(r.choice(['1.3.6.1.5.5.7.48.1.2', '1.2.3'])), critical, tlv(4, r.randbytes(5))))
    return tlv(0xa0 + number, seq(*entries))


def single(r, pki, leaf, issuer):
    status = r.choice([tlv(0x80, b'')] * 14 + [
        tlv(0xa1, gentime(r, NOW - 2 * DAY)), tlv(0xa1, gentime(r, NOW) + tlv(0xa0, integer(r.randrange(12), 10))),
        tlv(0x82, b''), tlv(0x80, b'x'), tlv(0xa0, b''), tlv(0x81, b''), tlv(0x83, b''), tlv(0x02, b'\1')])
    this = NOW - DAY
    nxt = NOW + 30 * DAY
    if r.random() < 0.25:
        offset = lambda: datetime.timedelta(seconds=r.choice([-1000, -400, -330, -270, -100, 0, 100, 270, 330, 400, 1000]))
        this = r.choice([this, NOW + offset(), NOW + 30 * DAY, nxt])
        nxt = r.choice([nxt, NOW + offset(), this, this - DAY, this + datetime.timedelta(seconds=1)])
    next_update = tlv(0xa0, gentime(r, nxt)) if r.random() < 0.95 else b''
    return seq(cert_id(r, pki, leaf, issuer, True), status, gentime(r, this), next_update, extensions(r, 1))


def name_value(r):
    tag = r.choice([12] * 4 + [19, 22, 20, 30, 28, 26, 18, 3, 4, 2, 5, 16, 0x30, 29, 7, 13])
    value = r.choice([b'ab', b'', b'\0a', b'\xc3\xa9', b'\xc3', b'\xd8\0', b'abcd', b'\0\0\0a', b'\0\x11\0\0'])
    return tlv(tag, value)


def response(r, pki, leaf, issuer):
    certs = b''
    if r.random() < 0.3:
        chosen = [der(r.choice(list(pki.cas.values()))) for _ in range(r.choice([0, 1, 1, 2]))]
        if chosen and r.random() < 0.3:
            at = r.randrange(len(chosen[0]))
            chosen[0] = chosen[0][:at] + bytes([chosen[0][at] ^ (1 << r.randrange(8))]) + chosen[0][at + 1:]
        certs = tlv(0xa0, seq(*chosen))
    responder = tlv(0xa2, tlv(4, bytes(20)))
    if r.random() < 0.2:
        names = [tlv(0x31, b''.join(seq(oid('2.5.4.3'), name_value(r)) for _ in range(r.choice([1, 1, 2, 0]))))
                 for _ in range(r.choice([1, 1, 2, 0]))]
        responder = r.choice([tlv(0xa1, seq(*names)), tlv(0xa1, seq(*names)), tlv(0xa3, b''), tlv(0x82, b'ab'),
                              tlv(0xa2, tlv(4, b'') + tlv(4, b''))])
    version = tlv(0xa0, integer(r.choice([0, 1, 300]))) if r.random() < 0.1 else b''
    howmany = r.choice([1] * 20 + [0, 2, 3])
    data = seq(version, responder, gentime(r, NOW), seq(*[single(r, pki, leaf, issuer) for _ in range(howmany)]),
               extensions(r, 1))
    algorithm = seq(oid('1.2.840.10045.4.3.2'), r.choice([b''] * 6 + [tlv(5, b''), integer(5), tlv(1, b'\0\0')]))
    signature = tlv(3, r.choice([b'\0' + r.randbytes(70)] * 9 + [b'', b'\x07\xff', b'\x08\xff']))
    basic = seq(data, algorithm, signature, certs)
    if r.random() < 0.02:
        basic += r.randbytes(3)
    kind = '1.3.6.1.5.5.7.48.1.1' if r.random() < 0.97 else r.choice(['1.3.6.1.5.5.7.48.1.2', '1.2.3'])
    bytes_ = tlv(0xa0, seq(oid(kind), tlv(4, basic))) if r.random() < 0.97 else b''
    status = 0 if r.random() < 0.95 else r.choice([1, 2, 3, 5, 6, 7, -1, 256, 1 << 70])
    return seq(integer(status, 10), bytes_)


# A response as a tree, to encode it in other ways and to damage it.
def parse(data):
    nodes, at = [], 0
    while at < len(data):
        if at + 2 > len(data):
            return None
        tag, n, head = data[at], data[at + 1], 2
        if tag & 0x1f == 0x1f:
            return None
        if n & 0x80:
            size = n & 0x7f
            if not size or at + 2 + size > len(data):
                return None
            n, head = int.from_bytes(data[at + 2:at + 2 + size], 'big'), 2 + size
        if at + head + n > len(data):
            return None
        content = data[at + head:at + head + n]
        children = None
        if tag & 0x20:
            children = parse(content)
        elif tag == 4 and content[:1] == b'\x30':
            # The basic response, inside its OCTET STRING.
            inner = parse(content)
            if inner is not None and len(inner) == 1:
                children = inner
        nodes.append([tag, content if children is None else children])
        at += head + n
    return nodes


def length(r, n, ber):
    if n < 128 and not (ber and r.random() < 0.1):
        return bytes([n])
    size = n.to_bytes(max((n.bit_length() + 7) // 8, 1), 'big')
    if ber and r.random() < 0.2:
        size = bytes(r.choice([1, 2, 7, 8])) + size
    return bytes([0x80 | len(size)]) + size


def encode(r, node, ber, damage):
    tag, value = node
    if damage and r.random() < damage:
        kind = r.randrange(9)
        if kind == 0:
            return b''
        if kind == 1:
            return encode(r, node, ber, 0) * 2
        if kind == 2:
            tag ^= r.choice([0x20, 0x40, 0x80, 0x01, 0x02, 0x10])
        elif kind == 3 and isinstance(value, list):
            value = value[:]
            r.shuffle(value)
        elif kind == 4:
            return encode(r, node, ber, 0) + r.choice([b'\0\0', b'\x05\0', b'\x02\x01\x01', b'\xa0\0'])
        elif kind == 5:
            return b'\0\0' + encode(r, node, ber, 0)
        elif kind == 6:
            whole = encode(r, node, ber, 0)
            at = r.randrange(len(whole))
            return whole[:at] + bytes([whole[at] ^ (1 << r.randrange(8))]) + whole[at + 1:]
        elif kind == 7:
            value = r.choice([b'', b'\0', b'\0\0', b'\0\x7f', b'\xff\x80', b'\x80\x01', b'\x01\x80'])
        else:
            tag, value = r.choice([(0x1f, value), (tag, value)]), value
            if isinstance(tag, tuple):
                body = value if isinstance(value, bytes) else b''.join(encode(r, v, ber, 0) for v in value)
                return b'\x1f' + bytes([r.choice([2, 4, 16, 0x81])]) + length(r, len(body), ber) + body
    if isinstance(value, list):
        inner = b''.join(encode(r, v, ber, damage) for v in value)
        if not tag & 0x20:
            body = inner
        elif ber and r.random() < 0.15:
            end = b'\0\0' if not (damage and r.random() < 0.1) else r.choice([b'', b'\0', b'\0\0\0\0'])
            return bytes([tag, 0x80]) + inner + end
        else:
            body = inner
    else:
        body = value
    # A string in pieces.
    if ber and not tag & 0x20 and (tag & 0xc0) == 0 and r.random() < 0.06 and tag not in (0,):
        cut = r.randrange(len(body) + 1)
        piece = r.choice([4, 4, tag, 2, 0x84])
        pieces = [tlv(piece, body[:cut]), tlv(piece, body[cut:])]
        for _ in range(r.choice([0, 0, 0, 1, 4, 5, 6])):
            pieces = [tlv(piece | 0x20, b''.join(pieces))]
        inner = b''.join(pieces)
        if r.random() < 0.4:
            return bytes([tag | 0x20, 0x80]) + inner + b'\0\0'
        return bytes([tag | 0x20]) + length(r, len(inner), ber) + inner
    return bytes([tag]) + length(r, len(body), ber) + body


def variant(r, data):
    """The response as it is, or re-encoded, or damaged."""
    kind = r.random()
    if kind < 0.45:
        return data
    tree = parse(data)
    out = encode(r, tree[0], r.random() < 0.6, r.choice([0, 0, 0.01, 0.03]) if kind < 0.93 else 0)
    if kind >= 0.93:
        at = r.randrange(len(out) + 1)
        out = r.choice([out[:at], out[:at] + r.randbytes(1) + out[at:], out[:at] + out[at + 1:],
                        out[:at] + r.randbytes(1) + out[at + 1:], out + r.randbytes(4)])
    return out


HEAD = 'defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n'


def certificate(r, pki, here, name):
    """Writes `name` with what is next to it; the leaf and the issuer meant."""
    leaf_name = r.choice(['ec'] * 8 + ['rsa', 'nourl', 'noakid', 'long', 'short', 'high', 'self'])
    leaf, key = pki.leaves[leaf_name]
    issuer = leaf if leaf_name == 'self' else pki.cas['ca']
    chain = r.choice(['ca'] * 20 + ['none'] * 3 + ['other', 'twin', 'weak', 'both'])
    data = pem(leaf)
    if chain == 'both':
        data += pem(pki.other) + pem(pki.cas['ca'])
    elif chain != 'none':
        data += pem(pki.cas[chain])
    (here / name).write_bytes(data + keypem(key))
    extra = r.choice([None] * 30 + ['ca', 'other', 'twin', 'weak', 'leaf', 'junk'])
    if extra:
        content = {'leaf': pem(leaf), 'junk': b'junk\n'}.get(extra) or pem(pki.cas[extra])
        (here / (name + '.issuer')).write_bytes(content)
    if r.random() < 0.9:
        content = variant(r, response(r, pki, leaf, issuer))
        (here / (name + '.ocsp')).write_bytes(content)


def make(r, pki, here):
    for old in here.rglob('*'):
        if old.is_file():
            old.unlink()
    (here / 'dir').mkdir(exist_ok=True)
    config = ['global', '  crt-base .']
    mode = r.choice([None] * 6 + ['on', 'off'])
    if mode:
        config.append('  ocsp-update.mode ' + mode)
    if r.random() < 0.1:
        config.append('  ocsp-update.disable ' + r.choice(['on', 'off']))
    names = ['a.pem', 'b.pem']
    for name in names + ['dir/c.pem', 'dir/d.pem']:
        certificate(r, pki, here, name)
    words = lambda: r.choice([''] * 14 + ['ocsp-update on', 'ocsp-update off'])
    if r.random() < 0.15:
        config.append('crt-store s')
        for alias, name in enumerate(names):
            line = '  load crt %s alias x%d %s' % (name, alias, words())
            if r.random() < 0.3:
                line += ' ocsp %s' % r.choice(['a.pem.ocsp', 'b.pem.ocsp'])
            if r.random() < 0.2:
                line += ' issuer %s' % r.choice(['a.pem.issuer', 'b.pem.issuer'])
            config.append(line)
        names += ['@s/x0', '@s/x1']
    config.append(HEAD + 'frontend f')
    lists = 0
    for port in range(r.choice([1, 1, 2, 2, 3, 4])):
        kind = r.random()
        line = '  bind 127.0.0.1:%d ssl' % (8001 + port)
        if kind < 0.45:
            line += ' %s %s' % (r.choice(['crt'] * 6 + ['default-crt']), r.choice(names))
            if r.random() < 0.25:
                line += ' crt ' + r.choice(names + ['none.pem', 'dir'])
        elif kind < 0.6:
            line += ' crt dir'
        else:
            lists += 1
            entries = []
            for _ in range(r.choice([1, 2, 2, 3])):
                path = r.choice(names * 4 + ['dir/c.pem', 'none.pem'])
                inside = [w for w in (words(), r.choice([''] * 12 + ['verify bogus', 'alpn h2', 'bogus'])) if w]
                entry = path + (' [%s]' % ' '.join(inside) if inside or r.random() < 0.1 else '')
                entry += r.choice([''] * 6 + [' a.test', ' !a.test', ' !*', ' *.b.test'])
                entries.append(entry)
            (here / ('l%d.list' % lists)).write_text('\n'.join(entries) + '\n')
            line += ' crt-list l%d.list' % lists
        config.append(line)
    if r.random() < 0.15:
        config.append('  bind 127.0.0.1:8099 ssl ' + r.choice(['crt none.pem', 'bogus', 'crt-list none.list']))
    (here / 'c.cfg').write_text('\n'.join(config) + '\n')


def run(binary, here):
    try:
        done = subprocess.run([binary, '-c', '-f', 'c.cfg'], capture_output=True, cwd=here, timeout=5)
    except subprocess.TimeoutExpired:
        return 'timeout', ''
    text = (done.stdout + done.stderr).decode('latin1')
    text = re.sub(r'path to executable is \S+', 'path', re.sub(r'\(\d+\)', '()', text))
    return done.returncode, text


def main():
    r = random.Random(seed)
    pki = Pki()
    here = work / ('s%d' % seed)
    here.mkdir(parents=True, exist_ok=True)
    ours = repo / 'target/debug/haproxy'
    accepted = crashes = responses = 0
    kinds, said = {}, {}
    for case in range(count):
        make(r, pki, here)
        a, b = run(reference / 'haproxy', here), run(ours, here)
        if a[0] == 'timeout' or (isinstance(a[0], int) and a[0] < 0):
            crashes += 1
            continue
        accepted += '[ALERT]' not in a[1]
        for why in re.findall(r'Loading: (.*?)\. Content|(impossible to compute|is not an issuer|incompatible param)', a[1]):
            key = why[0] or why[1]
            said[key] = said.get(key, 0) + 1
        if a != b:
            shutil.copytree(here, work / ('diff-%d-%d' % (seed, case)), dirs_exist_ok=True)
            lines = set(a[1].splitlines()) ^ set(b[1].splitlines())
            kind = re.sub(r'\d+', 'N', sorted(lines)[0] if lines else 'order or status')[:150]
            kinds.setdefault(kind, []).append(case)
    print('seed', seed, 'cases', count, 'reference accepts', accepted, 'reference crashes or hangs', crashes,
          'differences', sum(map(len, kinds.values())))
    print('said', dict(sorted(said.items())))
    for kind, cases in sorted(kinds.items(), key=lambda k: -len(k[1])):
        print(len(cases), cases[:5], kind)


main()
