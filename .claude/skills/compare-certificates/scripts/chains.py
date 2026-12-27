#!/usr/bin/env python3
"""chains.py REFERENCE_DIR OURS SEED CASES: client chains with random RFC 3779
delegations, mail constraints with xn-- names and revocation lists with odd
extensions; diffs what ssl_c_verify and ssl_c_ca_err say."""
import datetime as dt, os, random, shutil, socket, ssl, subprocess, sys, tempfile, time
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier as O
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

ref, ours, seed, count = sys.argv[1] + "/haproxy", os.path.abspath(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
r = random.Random(seed)
NOW = dt.datetime.now(dt.timezone.utc)
d = tempfile.mkdtemp(prefix="chains-")

def tlv(tag, body):
    n = len(body)
    head = bytes([tag, n]) if n < 128 else bytes([tag, 0x80 | len(n.to_bytes((n.bit_length()+7)//8, "big"))]) + n.to_bytes((n.bit_length()+7)//8, "big")
    return head + body
seq = lambda *p: tlv(0x30, b"".join(p))
def integer(v): return tlv(2, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))

def bits(length):
    n = r.choice([0, 1, 2, 2, 3, length, length + 1]) if r.random() < 0.3 else r.choice([1, 2])
    data = bytes(r.choice([10, 10, 11, 0, 255, 128]) for _ in range(n))
    unused = r.choice([0] * 8 + [1, 4, 7]) if n else 0
    if r.random() < 0.01: unused = 8
    return tlv(3, bytes([unused]) + data)

def blocks():
    families = []
    for _ in range(r.choice([1, 1, 1, 2])):
        name = r.choice([b"\0\1", b"\0\1", b"\0\1", b"\0\2", b"\0\1\1", b"\0\3"] + ([b"\0"] if r.random() < 0.05 else []))
        length = 16 if name[:2] == b"\0\2" else 4
        if r.random() < 0.25:
            choice = tlv(5, b"")
        else:
            items = [bits(length) if r.random() < 0.6 else seq(bits(length), bits(length))
                     for _ in range(r.choice([1, 1, 1, 2, 3, 0]))]
            if r.random() < 0.7: items.sort(key=lambda i: i[3:])
            choice = seq(*items)
        families.append(seq(tlv(4, name), choice))
    return seq(*families)

def numbers():
    parts = b""
    for tag in (0xa0, 0xa1):
        if r.random() < (0.8 if tag == 0xa0 else 0.3):
            if r.random() < 0.25:
                choice = tlv(5, b"")
            else:
                pick = lambda: r.choice([-1, 0, 1, 2, 3, 5, 8, 127, 128, 255, 256, 1000])
                values = sorted(pick() for _ in range(r.choice([1, 2, 3, 4, 0])))
                items, i = [], 0
                while i < len(values):
                    if i + 1 < len(values) and r.random() < 0.5:
                        items.append(seq(integer(values[i]), integer(values[i+1]))); i += 2
                    else:
                        items.append(integer(values[i])); i += 1
                if r.random() < 0.1: r.shuffle(items)
                choice = seq(*items)
            parts += tlv(tag, choice)
    return seq(parts)

def resources():
    out = []
    if r.random() < 0.6: out.append((O("1.3.6.1.5.5.7.1.7"), blocks()))
    if r.random() < 0.4: out.append((O("1.3.6.1.5.5.7.1.8"), numbers()))
    return out

SMTP = O("1.3.6.1.5.5.7.8.9")
DOMAINS = ["example.com", "xn--bcher-kva.example", "XN--bcher-kva.example", ".xn--bcher-kva.example", ".example.com",
           "xn--bcher-kva", "xn--", "xn--a-", "xn--!!.example", "xn--999999999.example", "a.xn--p1ai", "", "xn--" + "a" * 300]
HOSTS = ["example.com", "bücher.example", "a.bücher.example", ".bücher.example", "x.example.com", "bücher", "a.рф", "xn--bcher-kva.example", "..bücher.example"]

def name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
def make(subject, key, issuer, issuer_key, ca, extra, critical=False):
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(1)).not_valid_after(NOW + dt.timedelta(30)))
    b = b.add_extension(x509.BasicConstraints(ca, None), True)
    for oid, value in extra:
        b = b.add_extension(x509.UnrecognizedExtension(oid, value), critical)
    return b.sign(issuer_key, hashes.SHA256())
pem = lambda c: c.public_bytes(ser.Encoding.PEM)

def resource_case(n):
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
    crit = r.random() < 0.5
    e = [resources(), resources(), resources()]
    root = make(f"root{n}", keys[0], f"root{n}", keys[0], True, e[0], crit)
    mid = make(f"mid{n}", keys[1], f"root{n}", keys[0], True, e[1], crit)
    leaf = make(f"leaf{n}", keys[2], f"mid{n}", keys[1], False, e[2], crit)
    return root, leaf, [mid], keys[2], None, [[(o.dotted_string, v.hex()) for o, v in x] for x in e]

def mail_case(n):
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    base = r.choice(DOMAINS)
    if r.random() < 0.2: base = r.choice(["a@", "@"]) + base
    host = r.choice(HOSTS)
    address = "a@" + host
    tagged = tlv(0x0c if r.random() < 0.9 else 0x16, address.encode())
    kind = r.random()
    san = x509.OtherName(SMTP, tagged) if kind < 0.8 else x509.RFC822Name("a@" + r.choice(["example.com", "xn--bcher-kva.example", "a.example.com"]))
    subtree = tlv(0x81, base.encode())
    constraint = seq(tlv(0xa0 if r.random() < 0.7 else 0xa1, seq(subtree)))
    root = make(f"root{n}", keys[0], f"root{n}", keys[0], True, [(O("2.5.29.30"), constraint)], True)
    b = (x509.CertificateBuilder().subject_name(name(f"leaf{n}")).issuer_name(name(f"root{n}")).public_key(keys[1].public_key())
         .serial_number(7).not_valid_before(NOW - dt.timedelta(1)).not_valid_after(NOW + dt.timedelta(30))
         .add_extension(x509.SubjectAlternativeName([san]), False))
    return root, b.sign(keys[0], hashes.SHA256()), [], keys[1], None, (base, address, kind)

def crl_case(n):
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    root = make(f"root{n}", keys[0], f"root{n}", keys[0], True, [])
    leaf = make(f"leaf{n}", keys[1], f"root{n}", keys[0], False, [])
    b = x509.CertificateRevocationListBuilder().issuer_name(name(f"root{n}")).last_update(NOW - dt.timedelta(1)).next_update(NOW + dt.timedelta(30))
    junk = lambda: r.choice([b"\x05\x00", b"\x02\x01\x01", b"\x30\x00", b"\x04\x00", b"xx", b"\x0a\x01\x01", b"\x0a\x01\x08", b"\x30\x03\x81\x01\xff", b"\x30\x06\x81\x01\xff\x82\x01\xff"])
    said = []
    for oid in r.sample(["2.5.29.28", "2.5.29.35", "2.5.29.20", "2.5.29.27", "1.2.3.4"], r.choice([0, 1, 1, 2])):
        v, c = junk(), r.random() < 0.4
        said.append((oid, v.hex(), c))
        b = b.add_extension(x509.UnrecognizedExtension(O(oid), v), c)
    revoke_at = r.choice([0, 1, None])
    for i in range(r.choice([1, 2, 3])):
        e = x509.RevokedCertificateBuilder().serial_number(leaf.serial_number if i == revoke_at else i + 1).revocation_date(NOW - dt.timedelta(1))
        entry = []
        for oid in r.sample(["2.5.29.29", "2.5.29.21", "1.2.3.4"], r.choice([0, 0, 1, 2])):
            v, c = junk(), r.random() < 0.3
            entry.append((oid, v.hex(), c))
            e = e.add_extension(x509.UnrecognizedExtension(O(oid), v), c)
        said.append(("entry", i == revoke_at, entry))
        b = b.add_revoked_certificate(e.build())
    return root, leaf, [], keys[1], b.sign(keys[0], hashes.SHA256()), said

cases = []
for n in range(count):
    kind = r.choice([resource_case, resource_case, mail_case, crl_case])
    cases.append((kind.__name__,) + kind(n))

key = ec.generate_private_key(ec.SECP256R1())
server = make("server", key, "server", key, False, [])
raw = lambda k: k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
open(f"{d}/s.pem", "wb").write(pem(server) + raw(key))
open(f"{d}/ca.pem", "wb").write(b"".join(pem(c[1]) for c in cases if c[0] != "crl_case"))
open(f"{d}/crlca.pem", "wb").write(b"".join(pem(c[1]) for c in cases if c[0] == "crl_case"))
open(f"{d}/crl.pem", "wb").write(b"".join(c[5].public_bytes(ser.Encoding.PEM) for c in cases if c[0] == "crl_case"))
for i, c in enumerate(cases):
    open(f"{d}/{i}.pem", "wb").write(pem(c[2]) + b"".join(map(pem, c[3])) + raw(c[4]))

def port():
    s = socket.socket(); 
    while True:
        p = r2.randrange(20000, 32000)
        try: s.bind(("127.0.0.1", p)); s.close(); return p
        except OSError: pass
r2 = random.Random()
procs, ports = [], []
for binary in (ref, ours):
    a, b = port(), port()
    ret = 'http-request return status 200 hdr v "%[ssl_c_verify] %[ssl_c_ca_err] %[ssl_c_ca_err_depth]"'
    cfg = f"""global
 log stderr local0
defaults
 log global
 error-log-format "E %[ssl_c_err] %[ssl_c_ca_err] %[ssl_c_ca_err_depth] %[ssl_c_s_dn]"
 log-format "-"
 mode http
 timeout client 3s
 timeout server 3s
 timeout connect 3s
frontend a
 bind 127.0.0.1:{a} ssl crt {d}/s.pem ca-file {d}/ca.pem verify required crt-ignore-err all ca-ignore-err all
 {ret}
frontend b
 bind 127.0.0.1:{b} ssl crt {d}/s.pem ca-file {d}/crlca.pem crl-file {d}/crl.pem verify required crt-ignore-err all ca-ignore-err all
 {ret}
"""
    path = f"{d}/{len(procs)}.cfg"
    open(path, "w").write(cfg)
    procs.append(subprocess.Popen([binary, "-f", path], stdout=subprocess.DEVNULL, stderr=open(f"{d}/{len(procs)}.log", "w")))
    ports.append((a, b))

def ask(which, i):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ctx.load_cert_chain(f"{d}/{i}.pem")
    port = ports[which][cases[i][0] == "crl_case"]
    for attempt in range(50):
        try:
            raw_socket = socket.create_connection(("127.0.0.1", port), timeout=3); break
        except ConnectionRefusedError:
            time.sleep(0.1)
    try:
        with ctx.wrap_socket(raw_socket) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            got = s.recv(4096).decode("latin1")
        return [l for l in got.split("\r\n") if l.startswith("v:")]
    except (OSError, ssl.SSLError) as e:
        return "failed " + type(e).__name__

differ, seen = 0, {}
try:
    if any(p.poll() is not None for p in procs):
        raise SystemExit("did not start")
    for i, c in enumerate(cases):
        theirs, mine = ask(0, i), ask(1, i)
        seen[str(theirs)] = seen.get(str(theirs), 0) + 1
        if theirs != mine:
            differ += 1
            if differ <= 8: print(i, c[0], c[6], "reference", theirs, "ours", mine)
    time.sleep(0.5)
    a, b = ([l.split("]: ", 1)[1] for l in open(f"{d}/{n}.log") if "]: E " in l] for n in (0, 1))
    odd = [(x, y) for x, y in zip(a, b) if x != y]
    print(f"logged failures: {len(a)} and {len(b)}, {len(odd)} differ {odd[:5]}")
    print(f"seed {seed}: {count} cases, {differ} differ; answers {sorted(seen.items(), key=lambda x: -x[1])[:9]}")
finally:
    for p in procs:
        p.kill(); p.wait()
    shutil.rmtree(d)
