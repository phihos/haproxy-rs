#!/usr/bin/env python3
"""Client certificates OpenSSL refuses for unusual reasons: does ours refuse them too?

    certificates.py REFERENCE OURS [--save DIR [name-part ...]]

Every case is tried on both with TLS 1.2 and 1.3; "!!" marks one only ours accepts. With --save the
files of the cases and what the reference says are written to DIR, for the unit test of hap-tls.
Needs Python's `cryptography` and `openssl`.
"""
import datetime as dt,os,shutil,ssl,socket,subprocess,sys,tempfile,time,random
from cryptography import x509
from cryptography.x509.oid import NameOID as N, ExtendedKeyUsageOID as E, ObjectIdentifier as OID
from cryptography.hazmat.primitives import hashes,serialization as S
from cryptography.hazmat.primitives.asymmetric import ec
D=tempfile.mkdtemp(prefix='tls-certs.')+'/'; now=dt.datetime.now(dt.timezone.utc); day=dt.timedelta(1)
nm=lambda c: x509.Name([x509.NameAttribute(N.COMMON_NAME,c)])
def cert(subj,issuer=None,ca=False,plen=None,ku=None,eku=None,extra=(),frm=-9,to=300,iname=None,bc=True,aki=None,ver=3):
    k=ec.generate_private_key(ec.SECP256R1()); ic,ik=issuer or (None,k)
    b=x509.CertificateBuilder().subject_name(nm(subj)).issuer_name(iname or (ic.subject if ic else nm(subj))).public_key(k.public_key()).serial_number(random.getrandbits(100)).not_valid_before(now+frm*day).not_valid_after(now+to*day)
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
    t='global\n log 127.0.0.1:9 local0\ndefaults d\n mode http\n timeout client 3s\n timeout server 3s\n timeout connect 3s\n http-request return status 200\n'
    for j,(n,(l,mid,cas,crls)) in enumerate(C.items()):
        open(f'{D}{j}.pem','wb').write(b''.join(map(pem,[l[0]]+[x[0] for x in mid]))+key(l[1])); open(f'{D}{j}.ca','wb').write(b''.join(x if isinstance(x,bytes) else pem(x[0]) for x in cas))
        if crls: open(f'{D}{j}.crl','wb').write(b''.join(map(pem,crls)))
        t+=f'frontend f{j}\n bind 127.0.0.1:{base[j]} ssl crt {D}srv.pem verify required ca-file {D}{j}.ca'+(f' crl-file {D}{j}.crl' if crls else '')+'\n'
    open(D+tag+'.cfg','w').write(t); h=subprocess.Popen([B,'-f',D+tag+'.cfg'],stdout=-3,stderr=open(D+tag+'.err','w')); began=time.time()
    while time.time()-began<60 and h.poll() is None:
        try: socket.create_connection(('127.0.0.1',base[-1]),1).close(); break
        except OSError: time.sleep(0.05)
    time.sleep(0.3)
    if h.poll() is not None: sys.exit(tag+' did not start: '+open(D+tag+'.err').read()[-600:])
    for v in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        for j,n in enumerate(C):
            x=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); x.check_hostname=False; x.verify_mode=ssl.CERT_NONE; x.minimum_version=x.maximum_version=v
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
        if wanted and n not in wanted: continue
        chain=open(f'{D}{j}.pem','rb').read().split(b'-----BEGIN PRIVATE KEY')[0]
        # Text before the first block of a PEM file is not looked at.
        text+=b'case %s %s\n'%(n.encode(),res[(n,'TLSv1_3')]['C'].replace(' ','_').encode())
        text+=b'sent\n'+chain+b'trusted\n'+open(f'{D}{j}.ca','rb').read()+(b'lists\n'+open(f'{D}{j}.crl','rb').read() if crls else b'')
    open(f'{out}/cases.txt','wb').write(b'now %d\n'%time.time()+text)
shutil.rmtree(D,ignore_errors=True)
sys.exit(any(A(r['ours'])!=A(r['C']) for r in res.values()))
