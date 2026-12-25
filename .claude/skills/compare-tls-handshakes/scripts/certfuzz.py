#!/usr/bin/env python3
"""Client certificates with odd names, alternative names, policies, dates and versions, made
byte by byte: what `ssl_c_*` shows of each, and what verifying it came to.

    certfuzz.py <reference dir> [our binary] [seed]

N=250 certificates by default 150; RECORD=<file> writes the reference's answers for the unit
test `x509::tests::shown_as_c_shows_it`. Needs `cryptography`.
"""
import os, random, sys

exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples.py")).read().split('if __name__ == "__main__":')[0])
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519

SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
rng = random.Random(SEED)

def tlv(tag, body):
    n = len(body)
    if n < 128: head = bytes([tag, n])
    else:
        d = n.to_bytes((n.bit_length()+7)//8, 'big'); head = bytes([tag, 0x80|len(d)]) + d
    return head + body
seq = lambda *p: tlv(0x30, b''.join(p))
def oid(text):
    a = [int(x) for x in text.split('.')]
    out = []
    for v in [a[0]*40+a[1]] + a[2:]:
        chunk = [v & 127]; v >>= 7
        while v: chunk.insert(0, 128 | (v & 127)); v >>= 7
        out += chunk
    return tlv(6, bytes(out))

ATTRS = ['2.5.4.3','2.5.4.3','2.5.4.6','2.5.4.7','2.5.4.8','2.5.4.10','2.5.4.10','2.5.4.11','2.5.4.5','1.2.840.113549.1.9.1','0.9.2342.19200300.100.1.25','2.5.4.42',
    '1.2.3.4.5','2.999.123456789012345','1.3.6.1.5.5.7.3.1','2.5.29.17','0.9.2342.19200300.100.1.1','2.5.4.97','1.3.6.1.4.1.311.60.2.1.3']
CHARS = ['a','B','0',' ',' ','#',',','+','"','\\','<','>',';','=','/','\x00','\x01','\x7f','\n','\r','é','€','😀','.','*','-','_',':','|','\t']
def text(n=None):
    return ''.join(rng.choice(CHARS) for _ in range(rng.randrange(0,7) if n is None else n))
def string():
    tag = rng.choice([0x0c,0x0c,0x13,0x13,0x14,0x16,0x1a,0x1e,0x1c,0x12,0x04,0x03] )
    s = text()
    if rng.random() < 0.6: s = s.replace('\x00','')
    if rng.random() < 0.15: s += '\x00' * rng.randrange(1,3)
    if tag == 0x1e: raw = s.replace('😀','x').encode('utf-16-be')
    elif tag == 0x1c: raw = s.encode('utf-32-be')
    elif tag == 0x0c: raw = s.encode() + (b'\xe9\xff' if rng.random()<0.1 else b'')
    elif tag == 0x03: raw = b'\x00' + s.encode('latin1','replace')
    else: raw = s.encode('latin1','replace')
    return tlv(tag, raw)
def name():
    sets = []
    for _ in range(rng.randrange(0,6)):
        members = [seq(oid(rng.choice(ATTRS)), string()) for _ in range(1 if rng.random()<0.85 else 2)]
        sets.append(tlv(0x31, b''.join(members)))
    return seq(*sets)

def general_name():
    k = rng.choice(['dns','dns','email','uri','ip4','ip6','ipx','rid','dir','other','x400','edi','bad','dnscons'])
    ia5 = text().encode('latin1','replace')
    if rng.random()<0.05: ia5 = b'A'*rng.randrange(70,200)
    if k=='dns': return tlv(0x82, ia5)
    if k=='email': return tlv(0x81, ia5)
    if k=='uri': return tlv(0x86, ia5)
    if k=='ip4': return tlv(0x87, os.urandom(4))
    if k=='ip6': return tlv(0x87, bytes(rng.choice([0,0,1,255,0x20]) for _ in range(16)))
    if k=='ipx': return tlv(0x87, os.urandom(rng.choice([0,1,3,5,8,15,17,32])))
    if k=='rid': return tlv(0x88, oid(rng.choice(ATTRS))[2:])
    if k=='dir': return tlv(0xa4, name())
    if k=='other':
        t = rng.choice(['1.3.6.1.4.1.311.20.2.3','1.3.6.1.5.5.7.8.5','1.3.6.1.5.5.7.8.7','1.3.6.1.5.5.7.8.8','1.3.6.1.5.5.7.8.9','1.2.3'])
        v = tlv(rng.choice([0x0c,0x0c,0x16,0x13,0x02]), text().encode())
        return tlv(0xa0, oid(t) + tlv(0xa0, v))
    if k=='x400': return tlv(0xa3, seq())
    if k=='edi': return tlv(0xa5, tlv(0xa1, tlv(0x0c,b'x')))
    if k=='dnscons': return tlv(0xa2, tlv(0x16, ia5) + tlv(0x16, b'.z'))
    return tlv(rng.choice([0x89,0x02,0x8a]), ia5)

def policy():
    q = []
    for _ in range(rng.choice([0,0,1,2])):
        k = rng.choice(['cps','notice','other','badcps','badnotice'])
        if k=='cps': q.append(seq(oid('1.3.6.1.5.5.7.2.1'), tlv(0x16,b'http://x')))
        elif k=='badcps': q.append(seq(oid('1.3.6.1.5.5.7.2.1'), tlv(rng.choice([0x0c,0x02,0x30]),b'x')))
        elif k=='notice':
            parts = []
            if rng.random()<0.5: parts.append(seq(tlv(rng.choice([0x0c,0x16,0x1a]),b'org'), seq(tlv(2,b'\x01'))))
            if rng.random()<0.5: parts.append(tlv(rng.choice([0x0c,0x16,0x1a,0x1e]),b'text'))
            q.append(seq(oid('1.3.6.1.5.5.7.2.2'), seq(*parts)))
        elif k=='badnotice': q.append(seq(oid('1.3.6.1.5.5.7.2.2'), rng.choice([tlv(0x0c,b'x'), seq(tlv(2,b'\x01')), seq(seq(tlv(0x0c,b'o')))])))
        else: q.append(seq(oid('1.2.3.9'), tlv(2,b'\x05')))
    body = oid(rng.choice(['1.2.3.4','2.5.29.32.0','0.4.0.1862.1.4','2.23.140.1.2.1','2.999.' + str(rng.randrange(10**20))]))
    if q: body += seq(*q)
    return seq(body)

def ext(o, value, critical=False):
    return seq(oid(o), *([tlv(1,b'\xff')] if critical else []), tlv(4, value))

ca_key = rsa.generate_private_key(65537, 2048)
CA_NAME = seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, b'Fuzz CA'))))
def time_(y):
    if rng.random()<0.3 or y >= 2050: return tlv(0x18, b'%04d0102030405Z' % y)
    return tlv(0x17, b'%02d0102030405Z' % (y % 100))
SIGS = {'sha256': ('1.2.840.113549.1.1.11', hashes.SHA256()), 'sha384': ('1.2.840.113549.1.1.12', hashes.SHA384()), 'sha512': ('1.2.840.113549.1.1.13', hashes.SHA512())}
def certificate(subject, spki, exts, issuer=CA_NAME, serial=None, version=2, signer=None, nb=2020, na=2040, sig=None):
    alg, digest = SIGS[sig or rng.choice(['sha256','sha256','sha384','sha512'])]
    algid = seq(oid(alg), tlv(5,b''))
    if serial is None:
        serial = rng.choice([os.urandom(8), b'\x00', b'\x01', b'\x00\x80', b'\xff', b'\x80\x00', b'\x7f'+os.urandom(19), b'\xff\x7f'])
    parts = []
    if version != 0: parts.append(tlv(0xa0, tlv(2, bytes([version]))))
    parts += [tlv(2, serial), algid, issuer, seq(time_(nb), time_(na)), subject, spki]
    if exts: parts.append(tlv(0xa3, seq(*exts)))
    tbs = seq(*parts)
    s = (signer or ca_key).sign(tbs, padding.PKCS1v15(), digest)
    return seq(tbs, algid, tlv(3, b'\x00'+s))

def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
def pem(der, label='CERTIFICATE'):
    import base64
    b = base64.encodebytes(der).decode()
    return f'-----BEGIN {label}-----\n{b}-----END {label}-----\n'

D = WORK + '/certs'
os.makedirs(D, exist_ok=True)
ca_der = certificate(CA_NAME, spki(ca_key), [ext('2.5.29.19', seq(tlv(1,b'\xff')), True)], serial=b'\x01', sig='sha256')
open(D+'/ca.crt','w').write(pem(ca_der))
keys = [rsa.generate_private_key(65537,2048), ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate()]
def leaf(i):
    key = rng.choice(keys)
    exts = []
    for _ in range(rng.choice([0,1,1,1])):
        names = [general_name() for _ in range(rng.choice([0,1,1,2,3,5]))]
        exts.append(ext('2.5.29.17', seq(*names)))
    for _ in range(rng.choice([0,0,1,1])):
        exts.append(ext('2.5.29.32', seq(*[policy() for _ in range(rng.choice([0,1,2,3]))])))
    if rng.random()<0.05 and exts: exts.append(exts[0])
    der = certificate(name(), spki(key), exts, nb=rng.choice([2020,1999,2000,2049,2051]), na=rng.choice([2040,2049,2050,2099,9999,2001]), version=rng.choice([2,2,2,2,0,1]) if not exts else 2)
    open(f'{D}/l{i}.crt','w').write(pem(der))
    open(f'{D}/l{i}.key','wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

FETCH = ['ssl_c_s_dn','ssl_c_i_dn','ssl_c_r_dn','ssl_c_san','ssl_c_policies','ssl_c_s_dn(,0,rfc2253)','ssl_c_i_dn(,0,rfc2253)','ssl_c_s_dn(CN)','ssl_c_s_dn(CN,-1)','ssl_c_s_dn(O,2)','ssl_c_s_dn(cn,1,rfc2253)',
    'ssl_c_s_dn(UID)','ssl_c_s_dn(1.2.3.4.5)','ssl_c_policies(1.2.3.4)','ssl_c_notafter','ssl_c_notbefore','ssl_c_sig_alg','ssl_c_key_alg','ssl_c_version','ssl_c_serial,hex','ssl_c_used','ssl_c_verify','ssl_c_err','ssl_c_sha1,hex']
body = ''
for i,f in enumerate(FETCH):
    body += 'v%d=%%[%s,hex]\\n' % (i, f) if ',hex' not in f else 'v%d=%%[%s]\\n' % (i, f)
    body += 'n%d=%%[%s,length]\\n' % (i, f)
def config(port, bindopts, glob=''):
    return f'''global
    log stdout format raw local0
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:{port} ssl crt {P}/default.pem alpn http/1.1 {bindopts}
    http-request return status 200 content-type text/plain lf-string "{body}"
'''
N = int(os.environ.get('N', 150))
for i in range(N): leaf(i)
def scenario(p):
    out = []
    for i in range(N):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
        try: ctx.load_cert_chain(f'{D}/l{i}.crt', f'{D}/l{i}.key')
        except Exception as e:
            out.append((str(i), 'LOAD')); continue
        o,_ = connect(p.port, ctx)
        out.append((str(i), o))
    return out
n = compare('fuzz', f'ca-file {D}/ca.crt verify optional crt-ignore-err all ca-ignore-err all', scenario, quiet=True)
a,_ = run(REF, f'ca-file {D}/ca.crt verify optional crt-ignore-err all ca-ignore-err all', scenario)
b,_ = run(OURS, f'ca-file {D}/ca.crt verify optional crt-ignore-err all ca-ignore-err all', scenario)
bad = [(l,x,y) for (l,x),(_,y) in zip(a,b) if x!=y]
print('cases', len(a), 'ok in ref', sum(o.startswith('v0') for _,o in a), 'differ', len(bad))
import collections
seen = collections.Counter()
for l,x,y in bad:
    xs, ys = x.split('\n'), y.split('\n')
    if len(xs)!=len(ys):
        seen['shape']+=1
        if seen['shape']<4: print(l,'ref',x[:100].replace('\n',' '),'ours',y[:100].replace('\n',' '))
        continue
    for p_,q in zip(xs,ys):
        if p_!=q:
            k = p_.split('=')[0]
            f = FETCH[int(k[1:])]
            seen[f]+=1
            if seen[f] <= 2: print(l, f, 'ref', p_[:400], 'ours', q[:400])
print(seen)

if os.environ.get('RECORD'):
    import subprocess as sp
    rows=[]; want={'v3':0,'v4':0,'v5':0,'v8':0}
    for (l,x) in a:
        v=dict(line.split('=',1) for line in x.split('\n') if '=' in line)
        if not v.get('v0') and not v.get('v3'): continue
        key=[k for k in want if v.get(k) and want[k]<8]
        if not key: continue
        for k in key: want[k]+=1
        der=sp.run(['openssl','x509','-in',f'{D}/l{l}.crt','-outform','DER'],capture_output=True).stdout
        rows.append(' '.join([der.hex()]+[v.get(k,'') or '-' for k in ('v0','v5','v3','v4','v16','v17')]))
    open(os.environ['RECORD'],'w').write('\n'.join(rows)+'\n')
    print('recorded',len(rows),want)
