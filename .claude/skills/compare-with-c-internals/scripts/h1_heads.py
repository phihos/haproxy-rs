#!/usr/bin/env python3
"""h1_heads.py SEED SECONDS C_HARNESS RUST_DUMPER

Random HTTP/1 heads and bodies, broken ones and split ones included, through two programs which read the case lines of
crates/hap-http/tests/support/mod.rs on stdin and print its dump and then "." for each: a harness around h1.c and
h1_htx.c (skill compare-with-c-internals) and a build of that support file. Prints a smallest case of each kind of
difference. About 6,000 cases a second. One difference is known and counted apart: an end of message which only ours
marks after a response with a status below 100."""
import random, subprocess, sys, time
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / 'crates/hap-http/tests/data'))
from cases import REQUESTS, RESPONSES
rnd=random.Random(int(sys.argv[1]))
ALL=0xffffffff
BASIC=sum(1<<b for b in (1,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18))
REJ=sum(1<<b for b in (0,1,2,3,9,10,11,12,13,14,15,16,17,18))
NAMES=[b'Host',b'host',b'Content-Length',b'Transfer-Encoding',b'Connection',b'Upgrade',b'X-a',b'x_b',b'Accept',b'User-Agent',b'Cookie',b'Sec-WebSocket-Key',b'Sec-WebSocket-Accept',b'a',b'Trailer',b'X'*16,b'Y'*17,b'n'*255,b'n'*256,b'TE',b'x-forwarded-for']
VALUES=[b'',b'x',b'a.example',b'a.example:80',b'0',b'5',b'005',b'5, 5',b'chunked',b'gzip, chunked',b'close',b'keep-alive, x',b'upgrade',b'websocket',b'h2c',b'v'*15,b'v'*16,b'v'*17,b'v'*300,b'a\tb',b' lead',b'trail ',b'trail\t',b'\xc3\xa9',b'dGhlIHNhbXBsZSBub25jZQ==',b'a b c',b'a\x00b',b'a\x01b',b'a\x7fb']
def pick(l): return rnd.choice(l)
def header():
    if rnd.random()<.1: name=bytes(rnd.choice(b'abcXYZ_-!.~ {}@\x80\x00\t:') for _ in range(rnd.randrange(1,6)))
    else: name=pick(NAMES)
    sep=pick([b': ',b': ',b': ',b':',b':  ',b':\t',b' : ',b':\r\n ',b': \r\n\t'])
    v=pick(VALUES)
    if rnd.random()<.08: v=v+pick([b'\r\n more',b'\r\n\tmore',b'\n more',b'\r more',b'\r\n  ',b'\r\n \r\n x'])
    end=pick([b'\r\n']*12+[b'\n',b'\r',b'\r\r\n',b''])
    return name+sep+v+end
def head(resp):
    if resp:
        line=pick([b'HTTP/1.1 200 OK',b'HTTP/1.0 200 OK',b'HTTP/1.1 101 Switching',b'HTTP/1.1 100 Continue',b'HTTP/1.1 204 N',b'HTTP/1.1 304 ',b'HTTP/1.1 200',b'HTTP/1.1 2000 x',b'HTTP/2.0 500 e',b'HTTP/1.1  200  OK',b'ICY 200 OK',b'HTTP/1.1 20 x',b'HTTP/1.1 102 P'])
    else:
        line=pick([b'GET / HTTP/1.1',b'GET / HTTP/1.0',b'POST /a?b HTTP/1.1',b'GET http://a.example/x HTTP/1.1',b'GET http://a.example:80/x HTTP/1.1',b'CONNECT a.example:80 HTTP/1.1',b'HEAD / HTTP/1.1',b'OPTIONS * HTTP/1.1',b'GET /#f HTTP/1.1',b'GET /\xc3\xa9 HTTP/1.1',b'get / HTTP/1.1',b'GET /',b'TRACE / HTTP/1.1',b'PUT / HTTP/1.2',b'GET  /  HTTP/1.1'])
    n=rnd.choice([0,1,2,3,3,4,5,8,12,20,99,100,101]) 
    if n>50: hs=[b'x-%d: v\r\n'%i for i in range(n-2)]+[header(),header()]; rnd.shuffle(hs)
    else: hs=[header() for _ in range(n)]
    data=pick([b'']*6+[b'\r\n',b'\n',b'\r\n\r\n'])+line+pick([b'\r\n']*10+[b'\n',b' \r\n',b'\r'])+b''.join(hs)+pick([b'\r\n']*10+[b'\n',b'\r\r',b''])
    body=pick([b'',b'',b'hello',b'5\r\nhello\r\n0\r\n\r\n',b'5\r\nhello\r\n0\r\n'+header()+header()+b'\r\n',b'3;e=1\r\nabc\r\n0\r\nx-t: 1\r\n folded\r\n\r\n',b'G'*40])
    return data+body
def mutate(d):
    d=bytearray(d)
    for _ in range(rnd.choice([0,0,0,1,1,2,4])):
        if not d: break
        i=rnd.randrange(len(d)); k=rnd.randrange(5)
        if k==0: d[i]=rnd.choice(b'\r\n\t :_-,;#\x00\x7f\x80\xffaA0 ')
        elif k==1: d.insert(i,rnd.choice(b'\r\n\t :_\x00a '))
        elif k==2: del d[i]
        elif k==3: d[i:i]=d[i:i+rnd.randrange(1,30)]
        else: del d[i:]
    return bytes(d)
def case():
    resp=rnd.random()<.4
    if rnd.random()<.25:
        data=pick(RESPONSES)[1] if resp else pick(REQUESTS)[1]
    else: data=head(resp)
    data=mutate(data)
    prof=pick([(0,0),(0,0),(1,0),(1,0),(0,BASIC),(0,REJ),(1,BASIC),(0,rnd.getrandbits(19)),(1,rnd.getrandbits(19))])
    vio=pick([ALL,ALL,rnd.getrandbits(32)])
    meth=pick('000HC') if resp else '0'
    maxhdr=pick([101]*8+[1,2,3,5,10,50])
    buf,mr=pick([(16384,1024)]*8+[(1024,64),(512,0),(300,16),(2048,1024),(65536,1024)])
    splits='-'
    if rnd.random()<.45 and len(data)>1:
        k=rnd.randrange(3)
        if k==0 and len(data)<200: splits=','.join(map(str,range(1,len(data))))
        else: splits=','.join(map(str,sorted(rnd.sample(range(1,len(data)),min(len(data)-1,rnd.randrange(1,8))))))
    return '%s %d %x %x %s %d %d %d %s %s'%('R' if resp else 'Q',prof[0],prof[1],vio,meth,maxhdr,buf,mr,splits,data.hex() or '-')
def run(cmd,lines):
    p=subprocess.run([cmd],input='\n'.join(lines)+'\n',capture_output=True,text=True,timeout=60)
    return p.stdout.split('\n.\n')[:-1],p.returncode
total=diff=crash=known=0; kinds={}
end=time.time()+float(sys.argv[2])
C, R = sys.argv[3], sys.argv[4]
while time.time()<end:
    lines=[case() for _ in range(500)]
    r,_=run(R,lines); c,rc=run(C,lines)
    assert len(r)==len(lines)
    if len(c)!=len(lines):
        crash+=1; r=r[:len(c)]
    for l,a,b in zip(lines,c,r):
        total+=1
        if a!=b:
            st=[x.split()[2] for x in b.split('\n') if x.startswith('rs ')]
            if st and int(st[0])<100 and a.replace('eom\n','')==b.replace('eom\n',''):
                known+=1
                continue
            diff+=1
            al,bl=a.split('\n'),b.split('\n')
            for x,y in zip(al+['<end>'],bl+['<end>']):
                if x!=y: break
            key=(l[0],x.split(' ')[0],y.split(' ')[0])
            if key not in kinds or len(l)<len(kinds[key][0]): kinds[key]=(l,x[:200],y[:200])
print('seed',sys.argv[1],'cases',total,'differ',diff,'C batches cut',crash,'eom below 100',known)
for k,(l,x,y) in list(kinds.items())[:12]:
    print(k,'\n  case',l[:600],'\n  C ',x,'\n  rs',y)
