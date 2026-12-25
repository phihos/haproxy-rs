#!/usr/bin/env python3
"""Client certificates OpenSSL refuses for unusual reasons: does ours refuse them too?

    certificates.py REFERENCE OURS [--save DIR [name-part ...]]
    certificates.py REFERENCE OURS --signatures|--only-signatures [--server] [--save DIR]
    certificates.py REFERENCE OURS --server [--random SEED COUNT] [--save DIR]

--signatures adds certificates and lists signed with SHA-1 and MD5 in every place of a chain at security
levels 0 to 3 (the level is the end of the case's name, set with `@SECLEVEL` on its line; `--global-level N`
sets `ssl-security-level N` for every case instead).

With --server the certificates are presented by servers instead, which `server ... ssl verify required`
of each proxy connects to, and cases for `sni`, `sni-auto` and `verifyhost` are added.

Every case is tried on both with TLS 1.2 and 1.3; "!!" marks one only ours accepts. With --save the
files of the cases and what the reference says are written to DIR, for the unit test of hap-tls.
Needs Python's `cryptography` and `openssl`.
"""
import datetime as dt,ipaddress,os,shutil,ssl,socket,subprocess,sys,tempfile,threading,time,random
from cryptography import x509
from cryptography.x509.oid import NameOID as N, ExtendedKeyUsageOID as E, ObjectIdentifier as OID
from cryptography.hazmat.primitives import hashes,serialization as S
from cryptography.hazmat.primitives.asymmetric import ec,padding,rsa
r0_=random.Random(7); status=0
D=tempfile.mkdtemp(prefix='tls-certs.')+'/'; now=dt.datetime.now(dt.timezone.utc); day=dt.timedelta(1)
nm=lambda c: x509.Name([x509.NameAttribute(N.COMMON_NAME,c)])
def cert(subj,issuer=None,ca=False,plen=None,ku=None,eku=None,extra=(),frm=-9,to=300,iname=None,bc=True,aki=None,ver=3,subject=None):
    k=ec.generate_private_key(ec.SECP256R1()); ic,ik=issuer or (None,k)
    b=x509.CertificateBuilder().subject_name(nm(subj) if subject is None else x509.Name([x509.NameAttribute(o,v) for o,v in subject])).issuer_name(iname or (ic.subject if ic else nm(subj))).public_key(k.public_key()).serial_number(random.getrandbits(100)).not_valid_before(now+frm*day).not_valid_after(now+to*day)
    if bc: b=b.add_extension(x509.BasicConstraints(ca,plen if ca else None),True)
    if ku is not None: b=b.add_extension(x509.KeyUsage(**{f:f in ku for f in 'digital_signature content_commitment key_encipherment data_encipherment key_agreement key_cert_sign crl_sign encipher_only decipher_only'.split()}),True)
    if eku: b=b.add_extension(x509.ExtendedKeyUsage(eku),False)
    if aki: b=b.add_extension(x509.AuthorityKeyIdentifier(aki,None,None),False)
    for e,c in extra: b=b.add_extension(e,c)
    return b.sign(ik,hashes.SHA256()),k
def crl(ca,revoked=(),frm=-5,to=20,ext=(),key=None):
    b=x509.CertificateRevocationListBuilder().issuer_name(ca[0].subject).last_update(now+frm*day).next_update(now+to*day)
    for c in revoked: b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(c[0].serial_number).revocation_date(now-6*day).build())
    for e,c in ext: b=b.add_extension(e,c)
    return b.sign(key or ca[1],hashes.SHA256())
raw=lambda o,v,c=False:(x509.UnrecognizedExtension(OID(o),v),c)
root=cert('Root',ca=True); ok=cert('ok',root); C={}
def case(n,leaf,mid=(),cas=(root,),crls=None): C[n]=(leaf,mid,cas,crls)
case('plain',ok)
z=cert('Z0',root,ca=True,plen=0); i=cert('Sub',z,ca=True); case('pathlen0 exceeded',cert('l',i),(i,z)); case('pathlen0, leaf named as its issuer',cert('Sub',i),(i,z)); case('pathlen0 obeyed',cert('l',z),(z,))
r0=cert('Root0',ca=True,plen=0); i=cert('Sub',r0,ca=True); case('root pathlen0, one sub',cert('l',i),(i,),(r0,)); case('root pathlen0, leaf self-issued',cert('Sub',i),(i,),(r0,))
rz=cert('Z0',z,ca=True); case('self-issued intermediate',cert('l',rz),(rz,z)); case('self-issued intermediate and leaf',cert('Z0',rz),(rz,z))
NS='2.16.840.1.113730.1.1'
case('nsCertType server only',cert('l',root,extra=[raw(NS,b'\x03\x02\x06\x40')])); case('nsCertType client',cert('l',root,extra=[raw(NS,b'\x03\x02\x07\x80')])); case('nsCertType critical server',cert('l',root,extra=[raw(NS,b'\x03\x02\x06\x40',True)]))
m=cert('NsCa',root,ca=True,extra=[raw(NS,b'\x03\x02\x06\x40')]); case('CA with nsCertType server',cert('l',m),(m,))
case('proxy certificate from a CA',cert('l',root,bc=False,extra=[raw('1.3.6.1.5.5.7.1.14',bytes.fromhex('300c300a06082b06010505071501'),True)]))
case('leaf as issuer',cert('l',ok),(ok,)); m=cert('NoBc',root,bc=False); case('issuer without constraints',cert('l',m),(m,)); m=cert('Ku',root,ca=True,ku={'digital_signature'}); case('issuer may not sign',cert('l',m),(m,))
m=cert('KuOnly',root,bc=False,ku={'key_cert_sign'}); case('issuer with key usage only',cert('l',m),(m,))
case('leaf key usage encipherment',cert('l',root,ku={'key_encipherment'})); case('leaf eku server',cert('l',root,eku=[E.SERVER_AUTH])); case('leaf eku any',cert('l',root,eku=[E.ANY_EXTENDED_KEY_USAGE])); case('leaf eku both',cert('l',root,eku=[E.SERVER_AUTH,E.CLIENT_AUTH]))
m=cert('EkuCa',root,ca=True,eku=[E.SERVER_AUTH]); case('CA eku server',cert('l',m),(m,))
case('leaf is a CA',cert('l',root,ca=True)); case('critical unknown',cert('l',root,extra=[raw('1.2.3.4',b'\x05\0',True)])); case('unknown',cert('l',root,extra=[raw('1.2.3.4',b'\x05\0')]))
case('expired',cert('l',root,to=-1)); case('future',cert('l',root,frm=2)); m=cert('Old',root,ca=True,to=-1); case('expired CA',cert('l',m),(m,))
fake=cert('Root',ca=True); case('same name, other key',cert('l',fake)); case('same name, CA sent',cert('l',fake),(fake,)); case('self-signed',cert('l')); case('wrong key id',cert('l',root,aki=b'x'*20))
m=cert('Mid',root,ca=True); case('intermediate missing',cert('l',m)); case('only the intermediate trusted',cert('l',m),(),(m,)); case('intermediate sent',cert('l',m),(m,)); case('intermediate and root trusted',cert('l',m),(),(m,root))
g=x509.NameConstraints; m=cert('NcOk',root,ca=True,extra=[(g([x509.DNSName('example.com')],None),True)]); case('name constraints met',cert('l',m,extra=[(x509.SubjectAlternativeName([x509.DNSName('a.example.com')]),False)]),(m,)); case('name constraints broken',cert('l',m,extra=[(x509.SubjectAlternativeName([x509.DNSName('a.evil.com')]),False)]),(m,))
case('certificate policy critical',cert('l',root,extra=[(x509.CertificatePolicies([x509.PolicyInformation(OID('1.2.3.5'),None)]),True)]))
m=cert('PolCa',root,ca=True,extra=[(x509.PolicyConstraints(0,None),True)]); case('policy required, none there',cert('l',m),(m,))
bad=cert('bad',root); older=crl(root,frm=-8); newer=crl(root,[bad],frm=-2); old=crl(root,frm=-8,to=-1)
for n,l in(('revoked',[newer]),('revoked in the second list',[older,newer]),('revoked in the first list',[newer,older]),('expired list first',[old,newer]),('newer list clears it',[crl(root,[bad],frm=-8),crl(root,frm=-2)])): case(n,bad,crls=l)
case('good with a list',ok,crls=[newer]); case('list expired',ok,crls=[old]); case('list from the future',ok,crls=[crl(root,frm=2)]); case('list signed by another',ok,crls=[crl(root,key=fake[1])]); case('list of another CA',ok,crls=[crl(fake),]); case('no list for the intermediate',cert('l',m),(m,),crls=[newer])
idp=lambda **k:[(x509.IssuingDistributionPoint(None,None,*[k.get(x,None if x=='r' else False) for x in('u','c','r','i','a')]),True)]
case('revoked, list for users',bad,crls=[crl(root,[bad],ext=idp(u=True))]); case('good, list for CAs only',ok,crls=[crl(root,ext=idp(c=True))]); case('good, list for users only',ok,crls=[crl(root,ext=idp(u=True))]); case('list with critical unknown',ok,crls=[crl(root,ext=[raw('1.2.3.4',b'\5\0',True)])]); case('delta list only',ok,crls=[crl(root,ext=[(x509.DeltaCRLIndicator(1),True)])])
m=cert('NoCrlSign',root,ca=True,ku={'key_cert_sign'}); case('CA may not sign lists',cert('l',m),(m,),crls=[newer,crl(m)])
r2=cert('Root2',ca=True); other=cert('Key2',root); case('list key usage fine',ok,crls=[newer,crl(r2)])

# --- trust settings of TRUSTED CERTIFICATE (the value of `cas` is then PEM text)
def aux(c,*options):
    p=subprocess.run(['openssl','x509','-trustout',*options],input=c[0].public_bytes(S.Encoding.PEM),capture_output=True,check=True)
    return p.stdout
case('anchor rejects clientAuth',ok,cas=(aux(root,'-addreject','clientAuth'),))
case('anchor rejects anything',ok,cas=(aux(root,'-addreject','anyExtendedKeyUsage'),))
case('anchor trusted for servers only',ok,cas=(aux(root,'-addtrust','serverAuth'),))
case('anchor trusted for clients',ok,cas=(aux(root,'-addtrust','clientAuth'),))
case('anchor rejects servers',ok,cas=(aux(root,'-addreject','serverAuth'),))
m=cert('Mid2',root,ca=True); case('trusted intermediate is an anchor',cert('l',m),(m,),(aux(m,'-addtrust','clientAuth'),))
case('plain intermediate is none',cert('l',m),(m,),(aux(m,'-addreject','serverAuth'),))
# --- certificates patched after signing
def tlv(t,c):
    n=len(c); l=bytes([n]) if n<128 else bytes([0x80|(n.bit_length()+7)//8])+n.to_bytes((n.bit_length()+7)//8,'big')
    return bytes([t])+l+c
class Written:
    """A certificate the library would not read back."""
    def __init__(self,der): self.der=der
    def public_bytes(self,_): return ssl.DER_cert_to_PEM_cert(self.der).encode()
def patched(leaf,issuer,old,new,outer=None):
    body=leaf[0].tbs_certificate_bytes
    assert old in body
    body=body.replace(old,new,1) if old else body
    sig=issuer[1].sign(body,ec.ECDSA(hashes.SHA256()))
    alg=outer or bytes.fromhex('300a06082a8648ce3d040302')
    der=tlv(0x30,body+alg+tlv(3,b'\0'+sig))
    return (Written(der),leaf[1])
NOP=raw('2.5.29.99',b'\x04\x00')
def twice(oid,value,ext):
    l=cert('l',root,extra=[ext,raw('2.5.29.99',value)],bc=False)
    return patched(l,root,bytes.fromhex('0603551d63'),bytes.fromhex('0603551d')+bytes([oid]))
ku=(x509.KeyUsage(True,False,False,False,False,False,False,False,False),False)
case('key usage once',cert('l',root,extra=[ku]))
case('key usage twice',twice(15,b'\x03\x02\x07\x80',ku))
san=(x509.SubjectAlternativeName([x509.DNSName('a.example.com')]),False)
case('alternative names twice',twice(17,tlv(0x30,tlv(0x82,b'b.example')),san))
case('key usage empty',cert('l',root,extra=[raw('2.5.29.15',b'\x03\x01\x00',True)]))
case('alternative names unreadable',cert('l',root,extra=[raw('2.5.29.17',b'\x04\x02no')]))
case('key id unreadable',cert('l',root,extra=[raw('2.5.29.14',b'\x30\x00')]))
case('distribution point without name',cert('l',root,extra=[raw('2.5.29.31',bytes.fromhex('3002 3000'.replace(' ','')))]))
case('key identifier critical',cert('l',root,extra=[raw('2.5.29.14',b'\x04\x01x',True)]))
case('outer algorithm differs',patched(cert('l',root),root,b'',b'',bytes.fromhex('300c06082a8648ce3d0403020500')))
m=cert('NegCa',root,bc=False,extra=[raw('2.5.29.19',bytes.fromhex('30060101ff0201ff'),True)]); case('CA with negative path length',cert('l',m),(m,))
# --- names compared as OpenSSL does
m=cert('Spaced  Name',root,ca=True); case('issuer named in other case',cert('l',m,iname=nm('spaced name')),(m,))
case('issuer named otherwise',cert('l',m,iname=nm('spacedname')),(m,))
# --- name constraints of every form
def nc(name,permitted=None,excluded=None,sans=(),cn='l',where=None):
    ca=cert('Nc '+name,where or root,ca=True,extra=[(x509.NameConstraints(permitted,excluded),True)])
    extra=[(x509.SubjectAlternativeName(list(sans)),False)] if sans else []
    case('nc '+name,cert(cn,ca,extra=extra),(ca,))
import ipaddress
D_=x509.DNSName; M_=x509.RFC822Name; U_=x509.UniformResourceIdentifier; I_=x509.IPAddress
nc('excluded dns',excluded=[D_('evil.com')],sans=[D_('a.evil.com')])
nc('excluded dns other',excluded=[D_('evil.com')],sans=[D_('a.good.com')])
nc('dns partial label',[D_('example.com')],sans=[D_('badexample.com')])
nc('common name outside',[D_('example.com')],cn='host.evil.com')
nc('common name inside',[D_('example.com')],cn='host.example.com')
nc('common name no host',[D_('example.com')],cn='John Doe')
nc('common name beside dns',[D_('example.com')],sans=[D_('a.example.com')],cn='host.evil.com')
nc('email met',[M_('example.com')],sans=[M_('a@example.com')])
nc('email broken',[M_('example.com')],sans=[M_('a@sub.example.com')])
nc('email domain',[M_('.example.com')],sans=[M_('a@sub.example.com')])
nc('email box',[M_('A@example.com')],sans=[M_('a@example.com')])
nc('uri met',[U_('host.example')],sans=[U_('https://host.example/x')])
nc('uri broken',[U_('host.example')],sans=[U_('https://other.example/x')])
nc('uri without scheme',[U_('host.example')],sans=[U_('host.example')])
nc('ip met',[I_(ipaddress.ip_network('10.0.0.0/8'))],sans=[I_(ipaddress.ip_address('10.1.2.3'))])
nc('ip broken',[I_(ipaddress.ip_network('10.0.0.0/8'))],sans=[I_(ipaddress.ip_address('11.1.2.3'))])
nc('ip other family',[I_(ipaddress.ip_network('10.0.0.0/8'))],sans=[I_(ipaddress.ip_address('::1'))])
dn=lambda *p: x509.DirectoryName(x509.Name([x509.NameAttribute(o,v) for o,v in p]))
nc('directory met',[dn((N.COMMON_NAME,'L'))])
nc('directory broken',[dn((N.COMMON_NAME,'other'))])
nc('directory excluded',excluded=[dn((N.COMMON_NAME,'l'))])
nc('other type',[D_('example.com')],sans=[x509.RegisteredID(OID('1.2.3'))])
nc('constrained type unknown',[x509.RegisteredID(OID('1.2.3'))],sans=[x509.RegisteredID(OID('1.2.3'))])
r3=cert('NcRoot',ca=True,extra=[(x509.NameConstraints([D_('example.com')],None),True)]); l=cert('l',r3,extra=[(x509.SubjectAlternativeName([D_('evil.com')]),False)]); case('nc on the anchor',l,cas=(r3,))
minimum=tlv(0x30,tlv(0xa0,tlv(0x30,tlv(0x82,b'example.com')+tlv(0x80,b'\x01'))))
m=cert('NcMin',root,ca=True,extra=[raw('2.5.29.30',minimum,True)]); case('nc with a minimum',cert('l',m,extra=[san]),(m,))
# --- more of the lists
def entry(c,*ext):
    b=x509.RevokedCertificateBuilder().serial_number(c[0].serial_number).revocation_date(now-6*day)
    for e,cr in ext: b=b.add_extension(e,cr)
    return b.build()
def lst(ca,entries=(),ext=(),iname=None,frm=-5,to=20):
    b=x509.CertificateRevocationListBuilder().issuer_name(iname or ca[0].subject).last_update(now+frm*day).next_update(now+to*day)
    for e in entries: b=b.add_revoked_certificate(e)
    for e,c in ext: b=b.add_extension(e,c)
    return b.sign(ca[1],hashes.SHA256())
case('entry removed from list',ok,crls=[lst(root,[entry(ok,(x509.CRLReason(x509.ReasonFlags.remove_from_crl),False))])])
case('entry on hold',ok,crls=[lst(root,[entry(ok,(x509.CRLReason(x509.ReasonFlags.certificate_hold),False))])])
case('entry with critical unknown',ok,crls=[lst(root,[entry(bad,(x509.UnrecognizedExtension(OID('1.2.3.4'),b'\5\0'),True))])])
case('entry of another issuer',ok,crls=[lst(root,[entry(ok,(x509.CertificateIssuer([dn((N.COMMON_NAME,'x'))]),True))])])
case('list number critical',ok,crls=[lst(root,ext=[(x509.CRLNumber(1),True)])])
case('list number',ok,crls=[lst(root,ext=[(x509.CRLNumber(1),False)])])
case('list key id right',ok,crls=[lst(root,ext=[(x509.AuthorityKeyIdentifier.from_issuer_public_key(root[0].public_key()),False)])])
case('list key id wrong',ok,crls=[lst(root,ext=[(x509.AuthorityKeyIdentifier(b'y'*20,None,None),False)])])
case('list named in other case',bad,crls=[crl(root),lst(root,[entry(bad)],iname=nm('ROOT'),frm=-1)])
point=[U_('http://crl.example/a')]
idpn=lambda names,**k:[(x509.IssuingDistributionPoint(names,None,k.get('u',False),k.get('c',False),None,False,False),True)]
dp=cert('dp',root,extra=[(x509.CRLDistributionPoints([x509.DistributionPoint([U_('http://crl.example/a')],None,None,None)]),False)])
case('list of the point',dp,crls=[lst(root,ext=idpn(point))])
case('list of another point',dp,crls=[lst(root,ext=idpn([U_('http://crl.example/b')]))])
case('list with a point, certificate without',ok,crls=[lst(root,ext=idpn(point))])
some=cert('some',root,extra=[(x509.CRLDistributionPoints([x509.DistributionPoint([U_('http://crl.example/a')],None,frozenset([x509.ReasonFlags.key_compromise]),None)]),False)])
case('point for some reasons',some,crls=[lst(root)])
case('list not the anchor rejects',ok,cas=(aux(root,'-addreject','clientAuth'),),crls=[lst(root)])
# --- other signatures
def signed_by(issuer,hash_,subj='l'):
    k=ec.generate_private_key(ec.SECP256R1())
    b=x509.CertificateBuilder().subject_name(nm(subj)).issuer_name(issuer[0].subject).public_key(k.public_key()).serial_number(random.getrandbits(100)).not_valid_before(now-day).not_valid_after(now+day)
    return (b.sign(issuer[1],hash_),k)
case('signed with sha384',signed_by(root,hashes.SHA384()))
case('signed with sha512',signed_by(root,hashes.SHA512()))

# --- signatures with SHA-1 and MD5, at each security level (`--only-signatures`: nothing else)
def der_items(b):
    """The parts of a DER sequence's content, each with its header."""
    out=[]
    while b:
        n=b[1]; at=2
        if n&0x80: at=2+(n&0x7f); n=int.from_bytes(b[2:at],'big')
        out.append(b[:at+n]); b=b[at+n:]
    return out
def content(item): return item[2+(item[1]&0x7f if item[1]&0x80 else 0):]
H=bytes.fromhex
ALG={('rsa','sha1'):H('300d06092a864886f70d0101050500'),('rsa','md5'):H('300d06092a864886f70d0101040500'),
     ('rsa','sha256'):H('300d06092a864886f70d01010b0500'),('rsa','sha224'):H('300d06092a864886f70d01010e0500'),
     ('ec','sha1'):H('300906072a8648ce3d0401'),('ec','sha256'):H('300a06082a8648ce3d040302'),('ec','sha224'):H('300a06082a8648ce3d040301')}
DIGEST={'sha1':H('3021300906052b0e03021a05000414'),'md5':H('3020300c06082a864886f70d020505000410'),
        'sha256':H('3031300d060960864801650304020105000420'),'sha224':H('302d300d06096086480165030402040500041c')}
HASH={'sha1':hashes.SHA1,'md5':hashes.MD5,'sha256':hashes.SHA256,'sha224':hashes.SHA224}
def raw_rsa(key,em):
    n=key.private_numbers(); size=(key.key_size+7)//8
    return pow(int.from_bytes(em,'big'),n.d,n.public_numbers.n).to_bytes(size,'big')
def digest(name,data):
    h=hashes.Hash(HASH[name]()); h.update(data); return h.finalize()
def pkcs1(key,info,ff=None,tail=b'',kind=1):
    size=(key.key_size+7)//8
    pad=size-3-len(info)-len(tail) if ff is None else ff
    em=bytes([0,kind])+b'\xff'*pad+b'\0'+info+tail
    return em+b'\0'*(size-len(em))
class Signed:
    """A certificate or list signed anew: `how` names the digest, the rest spoils something."""
    def __init__(self,obj,key,how,alg=None,outer=None,sig=None,unused=0):
        whole=obj.public_bytes(S.Encoding.DER); parts=der_items(content(whole))
        kind='rsa' if isinstance(key,rsa.RSAPrivateKey) else 'ec'
        alg=ALG[(kind,how)] if alg is None else alg
        fields=der_items(content(parts[0])); at=next(k for k,f in enumerate(fields) if f==parts[1])
        fields[at]=alg; tbs=tlv(0x30,b''.join(fields))
        if sig: value=sig(key,tbs)
        elif kind=='rsa': value=raw_rsa(key,pkcs1(key,DIGEST[how]+digest(how,tbs)))
        else: value=key.sign(tbs,ec.ECDSA(HASH[how]()))
        self.der=tlv(0x30,tbs+(outer or alg)+tlv(3,bytes([unused])+value))
        self.kind='X509 CRL' if 'CRL' in type(obj).__name__.upper() or hasattr(obj,'last_update_utc') else 'CERTIFICATE'
        for a in('serial_number','issuer','subject'):
            if hasattr(obj,a): setattr(self,a,getattr(obj,a))
    def public_bytes(self,_):
        text=ssl.DER_cert_to_PEM_cert(self.der)
        return text.replace('CERTIFICATE',self.kind).encode()
LEVEL={}
# What the reference takes and ours does not (docs/DEVIATIONS.md): not recorded.
KNOWN=(' md5 ','sha224','rsa1024','rsa sha256 leaf no parameters','rsa sha256 list no parameters','parameters octet string','parameters integer',
    'parameters object','two nulls','null with content','octet string parameters','sha256 leaf sequence parameters','sha256 list sequence parameters')
def recorded(n):
    """Of the signature cases those which the unit test keeps: with RSA keys they are large."""
    if 'level=' not in n: return True
    if any(k in n for k in KNOWN): return False
    kind,how=n.split()[:2]
    if 'level=3' in n or 'level=1' in n: return kind=='p256' and (' list ' in n or ' leaf level' in n or ' anchor itself' in n)
    if 'level=2' in n: return kind=='p256' or ' leaf level' in n or ' list of the root' in n or ' anchor itself' in n
    if kind=='rsa': return how=='sha1' and not n.endswith((' 1 level=0',' 2 level=0',' 3 level=0'))
    if kind=='p384': return ' leaf level' in n or ' list of the' in n or ' forged' in n
    return how=='sha1'
def signatures():
    rsas=[rsa.generate_private_key(65537,2048) for _ in range(4)]
    def keyed(kind,k):
        return rsas[k] if kind=='rsa' else ec.generate_private_key({'p256':ec.SECP256R1,'p384':ec.SECP384R1}[kind]())
    def make(subj,key,by,how,is_ca,**spoil):
        """`by` is (certificate, key) of the issuer, None for a certificate of itself."""
        issuer,ik=by or (None,key)
        b=x509.CertificateBuilder().subject_name(nm(subj)).issuer_name(issuer.subject if issuer else nm(subj)).public_key(key.public_key()).serial_number(random.getrandbits(100)).not_valid_before(now-9*day).not_valid_after(now+300*day).add_extension(x509.BasicConstraints(is_ca,None),True)
        c=b.sign(ik,hashes.SHA256())
        return (c if how=='sha256' and not spoil else Signed(c,ik,how,**spoil)),key
    def lists(ca,how,revoked=(),**spoil):
        b=x509.CertificateRevocationListBuilder().issuer_name(ca[0].subject).last_update(now-5*day).next_update(now+20*day)
        for c in revoked: b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(c[0].serial_number).revocation_date(now-6*day).build())
        c=b.sign(ca[1],hashes.SHA256())
        return c if how=='sha256' and not spoil else Signed(c,ca[1],how,**spoil)
    def add(n,level,*a,**k):
        case('%s level=%d'%(n,level),*a,**k); LEVEL['%s level=%d'%(n,level)]=level
    for kind,hows in(('rsa',['sha1','md5','sha256']),('p256',['sha1']),('p384',['sha1'])):
        for how in hows:
            r=make('Root',keyed(kind,0),None,'sha256',True); i=make('Mid',keyed(kind,1),r,'sha256',True)
            l=make('l',keyed(kind,2),i,'sha256',False)
            ri=make('Mid',i[1],r,how,True); il=make('l',l[1],i,how,False)
            selfr=make('Root',r[1],None,how,True)
            both=[lists(r,'sha256'),lists(i,'sha256')]
            name=kind+' '+how
            levels=(0,1,2,3) if (kind,how) in [('rsa','sha1'),('p256','sha1')] else (0,1,2)
            for level in levels:
                add(name+' leaf',level,il,(i,),(r,))
                add(name+' intermediate',level,l,(ri,),(r,))
                add(name+' anchor itself',level,l,(i,),(selfr,))
                add(name+' list of the root',level,l,(i,),(r,),[lists(r,how),lists(i,'sha256')])
                add(name+' list of the intermediate',level,l,(i,),(r,),[lists(r,'sha256'),lists(i,how)])
                add(name+' list that revokes',level,l,(i,),(r,),[lists(r,'sha256'),lists(i,how,[l])])
                if level in (0,2):
                    add(name+' intermediate as anchor',level,l,(),(ri,i))
                    add(name+' intermediate is the anchor',level,il,(),(ri,r))
                    add(name+' intermediate trusted and sent',level,l,(ri,),(ri,r))
                    add(name+' leaf under a trusted copy',level,il,(i,),(r,i))
                    add(name+' self-signed leaf trusted',level,make('l',keyed(kind,2),None,how,False),(),(make('l',keyed(kind,2),None,how,False),))
                    own=make('l',keyed(kind,2),None,how,False); add(name+' self-signed leaf itself trusted',level,own,(),(own,))
                    fake=(r[0],keyed(kind,3))
                    add(name+' leaf forged',level,make('l',l[1],(i[0],fake[1]),how,False),(i,),(r,))
                    add(name+' intermediate forged',level,l,(make('Mid',i[1],fake,how,True),),(r,))
                    add(name+' list forged',level,l,(i,),(r,),[lists(fake,how),lists(i,'sha256')])
    # how the signature is written, all at level 0
    r=make('Root',rsas[0],None,'sha256',True); e=make('Root',keyed('p256',0),None,'sha256',True)
    e3=make('Root',keyed('p384',0),None,'sha256',True); lk=keyed('p256',0); ok_=make('l',lk,r,'sha256',False)
    def rsa_value(f): return lambda key,tbs: raw_rsa(key,f(key,digest('sha1',tbs)))
    def ec_value(f,h='sha1'): return lambda key,tbs: f(key.sign(tbs,ec.ECDSA(HASH[h]())))
    INFO=DIGEST['sha1']
    bare=H('301f300706052b0e03021a0414'); long_=H('308121300906052b0e03021a05000414')
    spoils={'no parameters':dict(alg=H('300b06092a864886f70d010105')),'sequence parameters':dict(alg=H('300d06092a864886f70d0101053000')),
        'the old name':dict(alg=H('300906052b0e03021d0500')),'outer without parameters':dict(outer=H('300b06092a864886f70d010105')),
        'digest info without null':dict(sig=rsa_value(lambda k,d:pkcs1(k,bare+d))),'digest info with a long length':dict(sig=rsa_value(lambda k,d:pkcs1(k,long_+d))),
        'digest without digest info':dict(sig=rsa_value(lambda k,d:pkcs1(k,d))),'digest info of sha256':dict(sig=rsa_value(lambda k,d:pkcs1(k,DIGEST['sha256']+d))),
        'bytes after the digest':dict(sig=rsa_value(lambda k,d:pkcs1(k,INFO+d,tail=b'\0\0'))),'short padding':dict(sig=rsa_value(lambda k,d:pkcs1(k,INFO+d,ff=8))),
        'padding of type 0':dict(sig=rsa_value(lambda k,d:pkcs1(k,INFO+d,kind=0))),'signature of the digest of nothing':dict(sig=rsa_value(lambda k,d:pkcs1(k,INFO+digest('sha1',b'')))),
        'signature one byte short':dict(sig=lambda k,t:raw_rsa(k,pkcs1(k,INFO+digest('sha1',t)))[1:]),'signature one byte long':dict(sig=lambda k,t:b'\0'+raw_rsa(k,pkcs1(k,INFO+digest('sha1',t)))),
        'unused bits':dict(unused=1)}
    for n,sp in spoils.items():
        add('rsa sha1 leaf '+n,0,make('l',lk,r,'sha1',False,**sp),(),(r,))
        add('rsa sha1 list '+n,0,ok_,(),(r,),[lists(r,'sha1',**sp)])
    for n,sp in {'unused bits':dict(unused=1),'no parameters':dict(alg=H('300b06092a864886f70d01010b'))}.items():
        add('rsa sha256 leaf '+n,0,make('l',lk,r,'sha256',False,**sp),(),(r,))
        add('rsa sha256 list '+n,0,ok_,(),(r,),[lists(r,'sha256',**sp)])
    for curve,root_ in(('p256',e),('p384',e3)):
        eok=make('l',lk,root_,'sha256',False)
        spoils={'null parameters':dict(alg=H('300b06072a8648ce3d04010500')),'unused bits':dict(unused=1),
            'bytes after':dict(sig=ec_value(lambda s:s+b'\0')),'long length':dict(sig=ec_value(lambda s:b'\x30\x81'+s[1:])),
            'r padded':dict(sig=ec_value(lambda s:tlv(0x30,tlv(2,b'\0\0'+content(der_items(content(s))[0]))+der_items(content(s))[1]))),
            'digest of sha256':dict(sig=ec_value(lambda s:s,'sha256')),'nothing':dict(sig=lambda k,t:H('3006020100020100'))}
        for n,sp in spoils.items():
            add(curve+' sha1 leaf '+n,0,make('l',lk,root_,'sha1',False,**sp),(),(root_,))
            add(curve+' sha1 list '+n,0,eok,(),(root_,),[lists(root_,'sha1',**sp)])
        # Both values of s are good: several signatures hit both.
        for k in range(4):
            add('%s sha1 leaf %d'%(curve,k),0,make('l',lk,root_,'sha1',False),(),(root_,))
    # parameters of other types, numbers out of range, keys and algorithms which do not fit
    for n,p in {'octet string':'0400','integer':'020101','object':'06012a','two nulls':'05000500','null with content':'050100'}.items():
        a=H('06092a864886f70d010105')+H(p)
        add('rsa sha1 leaf parameters '+n,0,make('l',lk,r,'sha1',False,alg=tlv(0x30,a)),(),(r,))
        # The reference does not start with a list it cannot decode.
        if n not in('two nulls','null with content'): add('rsa sha1 list parameters '+n,0,ok_,(),(r,),[lists(r,'sha1',alg=tlv(0x30,a))])
    add('rsa sha1 leaf inner sha256',0,make('l',lk,r,'sha1',False,alg=ALG[('rsa','sha256')],outer=ALG[('rsa','sha1')]),(),(r,))
    add('rsa sha1 leaf named ecdsa',0,make('l',lk,r,'sha1',False,alg=ALG[('ec','sha1')]),(),(r,))
    add('p256 sha1 leaf named rsa',0,make('l',lk,e,'sha1',False,alg=ALG[('rsa','sha1')]),(),(e,))
    n_=rsas[0].private_numbers().public_numbers.n
    def plus_n(k,t):
        v=int.from_bytes(raw_rsa(k,pkcs1(k,INFO+digest('sha1',t))),'big')+n_
        return v.to_bytes(256,'big') if v<256**256 else b''
    for k in range(4):
        add('rsa sha1 leaf signature plus modulus %d'%k,0,make('l',lk,r,'sha1',False,sig=plus_n),(),(r,))
        add('rsa sha1 list signature plus modulus %d'%k,0,ok_,(),(r,),[lists(r,'sha1',sig=plus_n)])
    small=rsa.generate_private_key(3,2048); r3=make('Root',small,None,'sha256',True)
    add('rsa sha1 leaf exponent three',0,make('l',lk,r3,'sha1',False),(),(r3,))
    short=rsa.generate_private_key(65537,1024); r1=make('Root',short,None,'sha256',True)
    for level in(0,1,2):
        add('rsa1024 sha1 leaf',level,make('l',lk,r1,'sha1',False),(),(r1,))
        add('rsa1024 sha1 list',level,make('l',lk,r1,'sha256',False),(),(r1,),[lists(r1,'sha1')])
    order={'p256':0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        'p384':0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973}
    def integer(v,signed=True):
        b=v.to_bytes(max(1,(v.bit_length()+7)//8),'big')
        return tlv(2,(b'\0' if signed and b[0]&0x80 else b'')+b)
    def numbers(sig): return [int.from_bytes(content(x),'big') for x in der_items(content(sig))]
    for curve,root_ in(('p256',e),('p384',e3)):
        eok=make('l',lk,root_,'sha256',False); o=order[curve]
        for how in('sha1','sha256'):
            alg=ALG[('ec',how)][2:]
            def changed(f): return ec_value(lambda s: tlv(0x30,f(*numbers(s))),how)
            spoils={'other s':dict(sig=changed(lambda a,b: integer(a)+integer(o-b))),
                'r plus order':dict(sig=changed(lambda a,b: integer(a+o)+integer(b))),
                's plus order':dict(sig=changed(lambda a,b: integer(a)+integer(b+o))),
                'negative numbers':dict(sig=changed(lambda a,b: integer(a,False)+integer(b,False))),
                'three numbers':dict(sig=changed(lambda a,b: integer(a)+integer(b)+integer(1))),
                'octet string parameters':dict(alg=tlv(0x30,alg+H('0400'))),
                'sequence parameters':dict(alg=tlv(0x30,alg+H('3000'))),
                'bytes after':dict(sig=ec_value(lambda s:s+b'\0',how)),
                'long length':dict(sig=ec_value(lambda s:b'\x30\x81'+s[1:],how))}
            for n,sp in spoils.items():
                for k in range(3 if n=='negative numbers' else 1):
                    add('%s %s leaf %s %d'%(curve,how,n,k),0,make('l',lk,root_,how,False,**sp),(),(root_,))
                    add('%s %s list %s %d'%(curve,how,n,k),0,eok,(),(root_,),[lists(root_,how,**sp)])
    for how in('sha224',):
        add('rsa '+how+' leaf',0,make('l',lk,r,how,False),(),(r,))
        add('rsa '+how+' list',0,ok_,(),(r,),[lists(r,how)])
if '--signatures' in sys.argv or '--only-signatures' in sys.argv:
    if '--only-signatures' in sys.argv: C.clear()
    signatures()
# --- random chains: `--random SEED COUNT` adds them to the cases above, `--only-random` drops those
def random_case(r,k):
    def names(): return r.choice([[x509.DNSName(r.choice(['a.example.com','evil.com','example.com','x.a.example.com']))],
        [x509.RFC822Name(r.choice(['a@example.com','a@evil.com']))],[x509.DNSName('a.example.com'),x509.DNSName('evil.com')]])
    def extras(is_ca):
        e=[]
        if r.random()<0.12: e.append(raw(NS,bytes([3,2,0,r.choice([0x80,0x40,0x04,0x02,0x20,0xc0])]),r.random()<0.5))
        if r.random()<0.05: e.append(raw('1.2.3.4',b'\5\0',r.random()<0.5))
        if not is_ca and r.random()<0.5: e.append((x509.SubjectAlternativeName(names()),False))
        if is_ca and r.random()<0.2:
            tree=[x509.DNSName(r.choice(['example.com','.example.com','a.example.com','evil.com']))]
            if r.random()<0.3: tree=[x509.RFC822Name(r.choice(['example.com','a@example.com']))]
            e.append((x509.NameConstraints(tree,None) if r.random()<0.7 else x509.NameConstraints(None,tree),r.random()<0.8))
        return e
    usage=lambda: None if r.random()<0.6 else set(r.sample(['digital_signature','key_encipherment','key_agreement','key_cert_sign','crl_sign'],r.randint(1,3)))
    purposes=lambda: None if r.random()<0.75 else r.sample([E.SERVER_AUTH,E.CLIENT_AUTH,E.ANY_EXTENDED_KEY_USAGE,E.CODE_SIGNING],r.randint(1,2))
    def make(subj,issuer,is_ca):
        bc=r.random()<0.92
        u=usage()
        if is_ca and u is not None and r.random()<0.85: u|={'key_cert_sign'}
        if not is_ca and u is not None and r.random()<0.7: u=(u|{'digital_signature'})-{'key_cert_sign'}
        return cert(subj,issuer,ca=is_ca if r.random()<0.93 else not is_ca,plen=r.choice([None,None,None,0,1]),ku=u,eku=purposes(),
                    extra=extras(is_ca),bc=bc,**dict(zip(('frm','to'),r.choice([(-9,300)]*30+[(-9,-1),(2,300)]))))
    top=make('R%d'%k,None,True); chain=[top]
    for level in range(r.choice([0,0,1,1,2])):
        chain.append(make(r.choice(['I%d-%d'%(k,level)]*6+['R%d'%k]),chain[-1],True))
    leaf=make(r.choice(['l.example.com']*4+['leaf','host.evil.com','R%d'%k]),chain[-1],False)
    mid=tuple(reversed(chain[1:])); anchors=[top]
    if r.random()<0.1 and mid: anchors=[mid[0]]
    if r.random()<0.1: anchors.append(r.choice(chain))
    cas=tuple(anchors)
    if r.random()<0.12:
        cas=(aux(anchors[0],r.choice(['-addtrust','-addreject']),r.choice(['clientAuth','serverAuth','anyExtendedKeyUsage'])),)+cas[1:]
    crls=None
    if r.random()<0.3:
        crls=[]
        for c in chain:
            if r.random()<0.85:
                everyone=chain[1:]+[leaf]
                gone=[x for x in everyone if x[0].issuer==c[0].subject and r.random()<0.2]
                ext=idp(**{r.choice('uc'):True}) if r.random()<0.1 else ()
                crls.append(crl(c,gone,**dict(zip(('frm','to'),r.choice([(-5,20),(-2,20),(-5,20),(2,20),(-5,-1)]))),ext=ext))
        if not crls: crls=[crl(top)]
    C['random-%d'%k]=(leaf,mid,cas,crls)
if '--random' in sys.argv:
    at=sys.argv.index('--random'); seed,count=int(sys.argv[at+1]),int(sys.argv[at+2])
    if '--only-random' in sys.argv: C.clear()
    r=random.Random(seed)
    for k in range(count): random_case(r,k)
GLOBAL=''
if '--global-level' in sys.argv:
    # One `ssl-security-level` for every case, none on the lines.
    GLOBAL=' ssl-security-level '+sys.argv[sys.argv.index('--global-level')+1]+'\n'; LEVEL.clear()
# --- `--server`: the same certificates presented by servers, with names to check them against
def serve():
    """Every case is a Python server with the case's chain, and a `listen` of each proxy which
    verifies it: 200 is accepted, 503 refused."""
    global status
    pem=lambda c:c.public_bytes(S.Encoding.PEM); key=lambda k:k.private_bytes(S.Encoding.PEM,S.PrivateFormat.PKCS8,S.NoEncryption())
    servers={}; skipped=[]; seen={}
    version=[ssl.TLSVersion.TLSv1_3]
    def context(j):
        x=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.set_ciphers('DEFAULT:@SECLEVEL=0'); x.load_cert_chain(f'{D}{j}.pem')
        x.sni_callback=lambda s,n,_: setattr(s,'sni',n)
        return x
    def answer(j,conn):
        try:
            x=context(j); x.minimum_version=x.maximum_version=version[0]
            with x.wrap_socket(conn,server_side=True) as s:
                seen[j]=getattr(s,'sni',None)
                head=b''
                while b'\r\n\r\n' not in head:
                    part=s.recv(4096)
                    if not part: return
                    head+=part
                s.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
        except (ssl.SSLError,OSError): pass
    def loop(j,l):
        while True:
            conn,_=l.accept(); conn.settimeout(15); threading.Thread(target=answer,args=(j,conn),daemon=True).start()
    for j,(n,(l,mid,cas,crls)) in enumerate(C.items()):
        open(f'{D}{j}.pem','wb').write(b''.join(map(pem,[l[0]]+[x[0] for x in mid]))+key(l[1])); open(f'{D}{j}.ca','wb').write(b''.join(x if isinstance(x,bytes) else pem(x[0]) for x in cas))
        if crls: open(f'{D}{j}.crl','wb').write(b''.join(map(pem,crls)))
        try: context(j)
        except (ssl.SSLError,ValueError) as e: skipped.append(n); continue
        s=socket.create_server(('127.0.0.1',0),backlog=64); servers[j]=s.getsockname()[1]
        threading.Thread(target=loop,args=(j,s),daemon=True).start()
    out=[]
    for port in random.sample(range(10000,32000),4*2*len(C)):
        with socket.socket() as h:
            try: h.bind(('127.0.0.1',port))
            except OSError: continue
        out.append(port)
    names=list(C)
    res={}
    for tag,B,ports_ in(('C',sys.argv[1],out[:len(C)]),('ours',sys.argv[2],out[len(C):2*len(C)])):
        t='global\n log 127.0.0.1:9 local0\n'+GLOBAL+'defaults d\n mode http\n retries 0\n timeout client 12s\n timeout server 12s\n timeout connect 10s\n'
        for j in servers:
            n=names[j]; opts=NAMES.get(n,('no-sni-auto',''))[0]
            verify='' if 'verify none' in opts else f' verify required ca-file {D}{j}.ca'+(f' crl-file {D}{j}.crl' if C[n][3] else '')
            if n in LEVEL: opts+=f' ciphers DEFAULT:@SECLEVEL={LEVEL[n]}'
            t+=f'listen f{j}\n bind 127.0.0.1:{ports_[j]}\n http-reuse never\n server s 127.0.0.1:{servers[j]} ssl{verify} {opts}\n'
        open(D+tag+'.cfg','w').write(t); h=subprocess.Popen([B,'-f',D+tag+'.cfg'],stdout=-3,stderr=open(D+tag+'.err','w')); began=time.time()
        while time.time()-began<60 and h.poll() is None:
            try: socket.create_connection(('127.0.0.1',ports_[max(servers)]),1).close(); break
            except OSError: time.sleep(0.05)
        time.sleep(0.3)
        if h.poll() is not None: sys.exit(tag+' did not start: '+open(D+tag+'.err').read()[-900:])
        for v in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
            version[0]=v
            for j in servers:
                n=names[j]; host=NAMES.get(n,('','a'))[1]; seen.pop(j,None)
                try:
                    with socket.create_connection(('127.0.0.1',ports_[j]),3) as s:
                        s.settimeout(15); s.sendall(b'GET / HTTP/1.1\r\n'+(b'host: '+host.encode()+b'\r\n' if host else b'')+b'connection: close\r\n\r\n'); got=s.recv(99)
                    r='ACCEPTED' if got.startswith(b'HTTP/1.1 200') else 'refused' if got.startswith(b'HTTP/1.1 503') else repr(got[:20])
                except OSError as e: r=type(e).__name__
                res.setdefault((n,v.name),{})[tag]=(r,seen.get(j))
        h.kill(); h.wait()
    print('skipped (the server cannot load them):',skipped)
    print(len(res),'handshakes; accepted by C',sum(r['C'][0]=='ACCEPTED' for r in res.values()))
    for (n,v),r in res.items():
        if r['C'][0]!=r['ours'][0]: print('!!' if r['ours'][0]=='ACCEPTED' else ' >',n,v,r); status=1
    print('server name differs:'); [print('  ',n,v,r['C'][1],'/',r['ours'][1]) for (n,v),r in res.items() if r['C'][1]!=r['ours'][1] and r['C'][0]==r['ours'][0]=='ACCEPTED']
    if '--save' in sys.argv:
        at=sys.argv.index('--save'); outdir=sys.argv[at+1]
        shutil.rmtree(outdir,ignore_errors=True); os.makedirs(outdir); text=b''
        for j in servers:
            n=names[j]; l,mid,cas,crls=C[n]; opts=NAMES.get(n,('no-sni-auto',''))[0]
            if 'verify none' in opts or not recorded(n): continue
            chain=open(f'{D}{j}.pem','rb').read().split(b'-----BEGIN PRIVATE KEY')[0]
            # The name verified against: what the reference compared.
            host=NAMES.get(n,('','a'))[1]
            sni=None
            if ' sni str(' in ' '+opts or ' sni "str(' in ' '+opts: sni=(' '+opts).split('str(')[1].split(')')[0]
            elif 'no-sni-auto' not in opts: sni=host.split(':')[0]
            if sni is not None and not 0<len(sni.encode())<256: sni=None
            want=sni if sni is not None else (opts.split('verifyhost ')[1].split()[0] if 'verifyhost ' in opts else None)
            text+=b'case %s %s\n'%(n.encode().replace(b' ',b'_'),res[(n,'TLSv1_3')]['C'][0].encode())
            text+=b'name '+(want.encode() if want is not None else b'')+b'\n'
            text+=b'sent\n'+chain+b'trusted\n'+open(f'{D}{j}.ca','rb').read()+(b'lists\n'+open(f'{D}{j}.crl','rb').read() if crls else b'')
        open(f'{outdir}/cases.txt','wb').write(b'now %d\n'%time.time()+text)
    shutil.rmtree(D,ignore_errors=True)
NAMES={}
if '--server' in sys.argv:
    def named(n,sans=None,cn='l',opts='verifyhost a.example.com no-sni-auto',host='a.example.com',extra=(),subject=None):
        e=list(extra)
        if sans is not None: e.append((x509.SubjectAlternativeName(sans),False))
        case('name '+n,cert(cn,root,extra=e,subject=subject)); NAMES['name '+n]=(opts,host)
    D_=x509.DNSName; ip=lambda a: x509.IPAddress(ipaddress.ip_address(a))
    vh=lambda h: 'verifyhost %s no-sni-auto'%h; sni=lambda h: 'sni str(%s)'%h
    wanted=['a.example.com','A.Example.COM','b.a.example.com','example.com','xa.example.com','127.0.0.1','a.example.com.','localhost','*.example.com','www.example.com','ab.example.com','aba.example.com']
    patterns=['a.example.com','*.example.com','*.a.example.com','a*.example.com','*a.example.com','x*a.example.com','ab*ba.example.com','**.example.com','a.*.com','*.com','*','example.*','*.0.0.1','127.0.0.1','localhost','a.example.com.','www.*.com','w*w.example.com','*.example.com.']
    for p in patterns:
        for w in wanted:
            if r0_.random()<0.22 or (p,w) in [('*.example.com','a.example.com'),('a*.example.com','a.example.com'),('*','localhost'),('*.0.0.1','127.0.0.1')]:
                how=r0_.choice([vh,sni])
                named(p+' for '+w+' '+how(w).split()[0],[D_(p)],opts=how(w))
    for how,n in ((vh,'verifyhost'),(sni,'sni')):
        w='a.example.com'
        named('cn only '+n,cn=w,opts=how(w))
        named('cn wildcard '+n,cn='*.example.com',opts=how(w))
        named('cn other '+n,cn='b.example.com',opts=how(w))
        named('cn matches, san other '+n,[D_('other.example.com')],cn=w,opts=how(w))
        named('cn matches, san only address '+n,[ip('127.0.0.1')],cn=w,opts=how(w))
        named('cn matches, san only email '+n,[x509.RFC822Name('a@example.com')],cn=w,opts=how(w))
        named('second name '+n,[D_('other.com'),D_(w)],opts=how(w))
        named('address in san '+n,[ip('127.0.0.1')],opts=how('127.0.0.1'))
        named('address as dns name '+n,[D_('127.0.0.1')],opts=how('127.0.0.1'))
        named('address as cn '+n,cn='127.0.0.1',opts=how('127.0.0.1'))
        named('second cn '+n,opts=how(w),subject=[(N.COMMON_NAME,'x'),(N.COMMON_NAME,w)])
        named('two cn, organisation '+n,opts=how(w),subject=[(N.ORGANIZATION_NAME,w),(N.COMMON_NAME,'x')])
        named('no name at all '+n,opts=how(w),subject=[(N.ORGANIZATION_NAME,'o')])
    san=lambda *v: tlv_(0x30,b''.join(v))
    def tlv_(t,c): return bytes([t,len(c)])+c
    named('nul in the name',[D_('a.example.com\x00.evil.com')])
    named('nul after the name',extra=[raw('2.5.29.17',san(tlv_(0x82,b'a.example.com\0')))])
    named('nul in the cn',cn='a.example.com\x00x')
    named('empty names',extra=[raw('2.5.29.17',b'\x30\x00')],cn='a.example.com')
    named('name then junk',extra=[raw('2.5.29.17',san(tlv_(0x82,b'a.example.com'),tlv_(0x9f,b'x')))])
    named('other name kinds first',[x509.RegisteredID(OID('1.2.3')),x509.UniformResourceIdentifier('https://x'),D_('a.example.com')])
    both='verifyhost a.example.com sni str(b.example.com)'
    named('sni wins over verifyhost, cert for verifyhost',[D_('a.example.com')],opts=both)
    named('sni wins over verifyhost, cert for sni',[D_('b.example.com')],opts=both)
    named('neither name asked for',[D_('other')],opts='no-sni-auto')
    named('neither, sni-auto',[D_('a.example.com')],opts='',host='a.example.com')
    named('sni-auto other host',[D_('a.example.com')],opts='',host='b.example.com')
    named('sni-auto host with port',[D_('a.example.com')],opts='',host='a.example.com:8080')
    named('sni-auto address',[D_('127.0.0.1')],opts='',host='127.0.0.1:80')
    named('sni-auto address mismatch',[D_('a.example.com')],opts='',host='127.0.0.1')
    named('sni-auto with verifyhost',[D_('v.example.com')],opts='verifyhost v.example.com',host='h.example.com')
    named('sni-auto no host, verifyhost matches',[D_('v.example.com')],opts='verifyhost v.example.com',host='')
    named('sni-auto no host, verifyhost differs',[D_('a.example.com')],opts='verifyhost v.example.com',host='')
    named('empty sni, verifyhost',[D_('v.example.com')],opts='verifyhost v.example.com sni str()')
    named('long sni, verifyhost',[D_('v.example.com')],opts='verifyhost v.example.com sni str(%s)'%('a'*256))
    named('sni with a space',[D_('v.example.com')],opts='verifyhost v.example.com sni "str(a b)"')
    named('unicode name',[],cn='\u00e9.example.com',opts='verifyhost \u00e9.example.com no-sni-auto')
    for v in ['verify none verifyhost a.example.com no-sni-auto','verify none sni str(a.example.com)']:
        named('mismatch with '+v,[D_('other')],opts=v)
    case('verify none expired',cert('l',root,to=-1)); NAMES['verify none expired']=('verify none','a')
    case('verify none unknown CA',cert('l',cert('Root',ca=True))); NAMES['verify none unknown CA']=('verify none','a')
    case('verify none unknown critical',cert('l',root,extra=[raw('1.2.3.4',b'\x05\0',True)])); NAMES['verify none unknown critical']=('verify none','a')
    case('verify none not for signing',cert('l',root,ku={'key_encipherment'})); NAMES['verify none not for signing']=('verify none','a')
    case('key may only agree',cert('l',root,ku={'key_agreement'}))
    serve(); sys.exit(status)
pem=lambda c:c.public_bytes(S.Encoding.PEM); key=lambda k:k.private_bytes(S.Encoding.PEM,S.PrivateFormat.PKCS8,S.NoEncryption())
srv=cert('srv',root); open(D+'srv.pem','wb').write(pem(srv[0])+key(srv[1]))
res={}
def ports(n):
    # Below the ephemeral range, where no connection takes one while the proxy starts.
    out=[]
    for port in random.sample(range(10000,32000),4*n):
        with socket.socket() as h:
            try: h.bind(('127.0.0.1',port))
            except OSError: continue
        out.append(port)
        if len(out)==n: return out
    sys.exit('no free ports')
for tag,B,base in(('C',sys.argv[1],ports(len(C))),('ours',sys.argv[2],ports(len(C)))):
    t='global\n log 127.0.0.1:9 local0\n'+GLOBAL+'defaults d\n mode http\n timeout client 3s\n timeout server 3s\n timeout connect 3s\n http-request return status 200\n'
    for j,(n,(l,mid,cas,crls)) in enumerate(C.items()):
        open(f'{D}{j}.pem','wb').write(b''.join(map(pem,[l[0]]+[x[0] for x in mid]))+key(l[1])); open(f'{D}{j}.ca','wb').write(b''.join(x if isinstance(x,bytes) else pem(x[0]) for x in cas))
        if crls: open(f'{D}{j}.crl','wb').write(b''.join(map(pem,crls)))
        t+=f'frontend f{j}\n bind 127.0.0.1:{base[j]} ssl crt {D}srv.pem verify required ca-file {D}{j}.ca'+(f' crl-file {D}{j}.crl' if crls else '')+(f' ciphers DEFAULT:@SECLEVEL={LEVEL[n]}' if n in LEVEL else '')+'\n'
    open(D+tag+'.cfg','w').write(t); h=subprocess.Popen([B,'-f',D+tag+'.cfg'],stdout=-3,stderr=open(D+tag+'.err','w')); began=time.time()
    while time.time()-began<60 and h.poll() is None:
        try: socket.create_connection(('127.0.0.1',base[-1]),1).close(); break
        except OSError: time.sleep(0.05)
    time.sleep(0.3)
    if h.poll() is not None: sys.exit(tag+' did not start: '+open(D+tag+'.err').read()[-600:])
    for v in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        for j,n in enumerate(C):
            x=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); x.set_ciphers('DEFAULT:@SECLEVEL=0'); x.check_hostname=False; x.verify_mode=ssl.CERT_NONE; x.minimum_version=x.maximum_version=v
            try:
                x.load_cert_chain(f'{D}{j}.pem')
                with x.wrap_socket(socket.create_connection(('127.0.0.1',base[j]),3)) as s: s.sendall(b'GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n'); r='ACCEPTED' if s.recv(99).startswith(b'HTTP/1.1 200') else 'closed'
            except ssl.SSLError as e: r=str(e.reason).replace('_',' ').lower()
            except OSError as e: r=type(e).__name__
            res.setdefault((n,v.name),{})[tag]=r
    print(tag,'alive',h.poll() is None,open(D+tag+'.err').read()[-300:] if h.poll() is not None else ''); h.kill()
A=lambda r:r=='ACCEPTED'
print(len(res),'handshakes; accepted by C',sum(A(r['C']) for r in res.values()))
for (n,v),r in res.items():
    if A(r['C'])!=A(r['ours']): print('!!' if A(r['ours']) else ' >',n,v,r)
print('only the alert differs:'); [print('  ',n,v,r) for (n,v),r in res.items() if A(r['C'])==A(r['ours']) and r['C']!=r['ours']]

if '--save' in sys.argv:
    at=sys.argv.index('--save'); out=sys.argv[at+1]; wanted=sys.argv[at+2:]
    shutil.rmtree(out,ignore_errors=True); os.makedirs(out); lines=[]
    text=b''
    for j,(n,(l,mid,cas,crls)) in enumerate(C.items()):
        if wanted and n not in wanted or not recorded(n): continue
        chain=open(f'{D}{j}.pem','rb').read().split(b'-----BEGIN PRIVATE KEY')[0]
        # Text before the first block of a PEM file is not looked at.
        text+=b'case %s %s\n'%(n.encode(),res[(n,'TLSv1_3')]['C'].replace(' ','_').encode())
        text+=b'sent\n'+chain+b'trusted\n'+open(f'{D}{j}.ca','rb').read()+(b'lists\n'+open(f'{D}{j}.crl','rb').read() if crls else b'')
    open(f'{out}/cases.txt','wb').write(b'now %d\n'%time.time()+text)
shutil.rmtree(D,ignore_errors=True)
sys.exit(any(A(r['ours'])!=A(r['C']) for r in res.values()))
