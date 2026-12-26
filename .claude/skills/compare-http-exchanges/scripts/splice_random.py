"""Random keep-alive and pipelined exchanges with `option splice-*`, checking every body.

    splice_random.py BINARY SEED SECONDS
"""
import os, socket, subprocess, sys, tempfile, threading, time, random, resource
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
BIN=sys.argv[1]; SEED=int(sys.argv[2]); SECS=int(sys.argv[3]); D=tempfile.mkdtemp(prefix='splice-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
fh,sp=free(),free(); tag=f'{D}/fz{os.getpid()}'
open(tag+'.cfg','w').write(f'global\n stats socket {tag}.sock\n nbthread 2\ndefaults\n mode http\n timeout client 10s\n timeout server 10s\n timeout connect 5s\n option splice-request\n option splice-response\nlisten h\n bind 127.0.0.1:{fh}\n server s 127.0.0.1:{sp}\n')
big=random.Random(1).randbytes(3_000_000)
SIZES=[0,1,2,5,100,4095,4096,4097,8192,15359,15360,16384,23168,65535,65536,65537,200000,1000000]
def pick(r): return r.choice(SIZES) if r.random()<0.6 else r.randrange(300000)
def send(s,d,r):
    i=0
    while i<len(d):
        k=r.choice([1,2,3,7,100,4096,16384,70000,len(d)])
        if k<100 and len(d)-i>400 and r.random()<0.9: k=r.randrange(100,100000)
        s.sendall(d[i:i+k]); i+=k
        if r.random()<0.05: time.sleep(r.random()*0.004)
def frame(body,chunked,r):
    if not chunked: return b'Content-Length: %d\r\n\r\n'%len(body)+body
    out=bytearray(b'Transfer-Encoding: chunked\r\n\r\n'); i=0
    while i<len(body):
        k=r.choice([1,5,4096,16384,100000,len(body)]) if len(body)-i<3000 else r.choice([1000,4096,16384,100000,len(body)])
        p=body[i:i+k]; i+=len(p); out+=b'%x\r\n'%len(p)+p+b'\r\n'
    out+=b'0\r\n'+(b'x-t: 1\r\n' if r.random()<0.2 else b'')+b'\r\n'
    return bytes(out)
class R:
    def __init__(s,c): s.c=c; s.b=bytearray()
    def more(s):
        x=s.c.recv(random.choice([1000,65536,200000]))
        if not x: raise EOFError
        s.b+=x
    def until(s,m):
        while m not in s.b: s.more()
        i=s.b.index(m)+len(m); o=bytes(s.b[:i]); del s.b[:i]; return o
    def n(s,n):
        while len(s.b)<n: s.more()
        o=bytes(s.b[:n]); del s.b[:n]; return o
def message(rd):
    head=rd.until(b'\r\n\r\n'); low=head.lower()
    if b'chunked' in low:
        body=bytearray()
        while True:
            sz=int(rd.until(b'\r\n').split(b';')[0],16)
            if not sz: break
            body+=rd.n(sz); assert rd.n(2)==b'\r\n', 'crlf'
        while rd.until(b'\r\n')!=b'\r\n': pass
        return head,bytes(body)
    if b'content-length:' in low:
        return head,rd.n(int(low.split(b'content-length:')[1].split(b'\r\n')[0]))
    return head,None
ls=socket.socket(); ls.bind(('127.0.0.1',sp)); ls.listen(128)
def serve():
    while True:
        c,_=ls.accept()
        def h(c):
            r=random.Random(); rd=R(c)
            try:
                while True:
                    head,body=message(rd)
                    path=head.split()[1].decode().split('/')   # /seed
                    r=random.Random(int(path[1])); up=r.randrange(len(big)//2); un=pick(r); uc=r.random()<0.5
                    dn=pick(r); dc=r.random()<0.5; at=r.randrange(len(big)//2)
                    ok = (body or b'')==big[up:up+un]
                    send(c,b'HTTP/1.1 200 OK\r\nx-ok: %d\r\n'%ok+frame(big[at:at+dn],dc,r),r)
            except (OSError,EOFError,AssertionError): pass
            c.close()
        threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=serve,daemon=True).start()
p=subprocess.Popen([BIN,'-f',tag+'.cfg','-db'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
time.sleep(0.4); fails=[]; count=0; end=time.time()+SECS
def worker(w):
    global count
    r0=random.Random(SEED*100+w)
    while time.time()<end and len(fails)<5:
        c=socket.create_connection(('127.0.0.1',fh)); c.settimeout(8); rd=R(c)
        seeds=[r0.randrange(10**9) for _ in range(r0.randrange(1,6))]
        try:
            want=[]; reqs=[]
            for s in seeds:
                r=random.Random(s); up=r.randrange(len(big)//2); un=pick(r); uc=r.random()<0.5
                dn=pick(r); dc=r.random()<0.5; at=r.randrange(len(big)//2)
                reqs.append(b'POST /%d HTTP/1.1\r\nHost: a\r\n'%s+frame(big[up:up+un],uc,r)); want.append(big[at:at+dn])
            pipelined=r0.random()<0.3
            if pipelined: threading.Thread(target=send,args=(c,b''.join(reqs),random.Random(seeds[0])),daemon=True).start()
            for s,q,d in zip(seeds,reqs,want):
                if not pipelined: threading.Thread(target=send,args=(c,q,random.Random(s)),daemon=True).start()
                head,body=message(rd)
                assert b'x-ok: 1' in head, ('up',head)
                assert body==d, ('down',len(body),len(d))
                count+=1
        except Exception as e: fails.append((seeds,pipelined,repr(e)[:200]))
        c.close()
ws=[threading.Thread(target=worker,args=(i,)) for i in range(6)]
[w.start() for w in ws]; [w.join() for w in ws]
s=socket.socket(socket.AF_UNIX); s.connect(tag+'.sock'); s.sendall(b'show info\n'); out=b''
while True:
    x=s.recv(65536)
    if not x: break
    out+=x
print('seed',SEED,'exchanges',count,'fails',len(fails),fails[:3],[l for l in out.decode().split('\n') if 'ipe' in l or 'plice' in l], 'alive', p.poll() is None)
p.terminate(); p.wait(); os.unlink(tag+'.cfg')
