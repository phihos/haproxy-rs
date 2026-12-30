#!/usr/bin/env python3
"""cork.py HAPROXY [name-part...]: when the parts of a request reach an HTTP/1 server (seconds, bytes), per kind of client and option.

Each case also with tune.disable-fast-forward (`/noff`). RANDOM=seed N=count: random requests instead, to be
compared with cork_compare.py, which says where the server has something later than from the reference. Run it with both binaries and diff. A 1.2 for 1.0 is a part which was sent with MSG_MORE: the system held it 200 ms."""
import socket,sys,time,subprocess,threading,struct,tempfile,concurrent.futures
def frame(t,f,sid,p): return struct.pack('>I',len(p))[1:]+bytes([t,f])+struct.pack('>I',sid)+p
def lit(n,v): return b'\x00'+bytes([len(n)])+n+bytes([len(v)])+v
def h2head(cl=None):
    h=lit(b':method',b'POST')+lit(b':scheme',b'http')+lit(b':path',b'/')+lit(b':authority',b'a')
    if cl: h+=lit(b'content-length',str(cl).encode())
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+frame(4,0,0,b''),frame(1,4,1,h)
P,H=h2head(); _,HC=h2head(1000)
def H1(extra=b'', cl=b'content-length: 1000\r\n'): return b'POST / HTTP/1.1\r\nhost: a\r\n'+cl+extra+b'\r\n'
CL=b'content-length: 1000\r\n'; CH=b'transfer-encoding: chunked\r\n'
chunk=lambda n:b'%x\r\n'%n+b'y'*n+b'\r\n'
D=lambda n,f=0: frame(0,f,1,b'x'*n)
# name: (bind, options, pieces, server answer at first byte)
cases={
 'h1-cl-together':('', '', [H1()+b'x'*100, b'x'*100, b'x'*800], None),
 'h1-cl-apart':('', '', [H1(), b'x'*100, b'x'*100, b'x'*800], None),
 'h1-ch-together':('', '', [H1(cl=CH)+chunk(100), chunk(100), b'0\r\n\r\n'], None),
 'h1-ch-apart':('', '', [H1(cl=CH), chunk(100), chunk(100)+b'0\r\n\r\n'], None),
 'h1-ch-part':('', '', [H1(cl=CH)+b'64\r\nyyyyy', b'y'*95+b'\r\n', b'0\r\n\r\n'], None),
 'h1-nodelay':('', 'option http-no-delay', [H1(), b'x'*100, b'x'*900], None),
 'h1-expect':('', '', [H1(b'expect: 100-continue\r\n'), b'x'*100, b'x'*900], None),
 'h1-events':('', '', [H1(), b'x'*100, b'x'*100, b'x'*800], b'HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n'),
 'h1-early':('', '', [H1(), b'x'*100, b'x'*100, b'x'*800], b'HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n'),
 'h1-upgrade':('', '', [H1(b'connection: upgrade\r\nupgrade: foo\r\n'), b'x'*100, b'x'*900], None),
 'h1-trace':('', 'filter trace quiet', [H1(), b'x'*100, b'x'*900], None),
 'h1-comp':('', 'filter comp-req\n compression direction request\n compression algo-req gzip\n compression type-req text/plain', [H1(b'content-type: text/plain\r\n'), b'x'*100, b'x'*900], None),
 'h1-ch-split':('', '', [H1(cl=CH)+b'64\r\nyyyyy', b'y'*45, b'y'*50+b'\r\n32\r\n'+b'y'*20, b'y'*30+b'\r\n0\r\n\r\n'], None),
 'h1-trace-together':('', 'filter trace quiet', [H1()+b'x'*100, b'x'*100, b'x'*800], None),
 'h1-comp-together':('', 'filter comp-req\n compression direction request\n compression algo-req gzip\n compression type-req text/plain', [H1(b'content-type: text/plain\r\n')+b'x'*100, b'x'*100, b'x'*800], None),
 'h1-upgrade-together':('', '', [H1(b'connection: upgrade\r\nupgrade: foo\r\n')+b'x'*100, b'x'*100, b'x'*800], None),
 'h1-te-trailer':('', '', [H1(cl=CH), chunk(100), b'0\r\nx-t: 1\r\n', b'\r\n'], None),
 'h1-events-ch':('', '', [H1(cl=CH), chunk(100), chunk(100), b'0\r\n\r\n'], b'HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 500\r\n\r\n'),
 'h2-trace-together':('proto h2','filter trace quiet', [P+HC+D(100), D(100), D(800,1)], None),
 'h2-comp-together':('proto h2','filter comp-req\n compression direction request\n compression algo-req gzip\n compression type-req text/plain', [P+HC.replace(b'x',b'x')+D(100), D(100), D(800,1)], None),
 'h1-ch-two':('', '', [H1(cl=CH)+chunk(100)+chunk(100), chunk(100), b'0\r\n\r\n'], None),
 'h1-cl-big':('', '', [H1(cl=b'content-length: 90000\r\n')+b'x'*40000, b'x'*100, b'x'*49900], None),
 'h1-ch-big':('', '', [H1(cl=CH)+chunk(20000)+chunk(20000), chunk(100), b'0\r\n\r\n'], None),
 'h1-ch-bigpart':('', '', [H1(cl=CH)+b'9c40\r\n'+b'y'*30000, b'y'*9900, b'y'*100+b'\r\n'+chunk(10), b'0\r\n\r\n'], None),
 'h1-trace-big':('', 'filter trace quiet', [H1(cl=b'content-length: 90000\r\n')+b'x'*40000, b'x'*100, b'x'*49900], None),
 'h2-big':('proto h2','', [P+H+D(16000)+D(16000), D(100), D(0,1)], None),
 'h2-together':('proto h2','', [P+HC+D(100), D(100), D(800,1)], None),
 'h2-apart':('proto h2','', [P+HC, D(100), D(100), D(800,1)], None),
 'h2-nocl':('proto h2','', [P+H, D(100), D(100), D(0,1)], None),
 'h2-nocl-together':('proto h2','', [P+H+D(100), D(100), D(0,1)], None),
}
def run(name):
    bind,opt,pieces,answer=cases[name.removesuffix('/noff')]
    tune=' tune.disable-fast-forward\n' if name.endswith('/noff') else ''
    work=tempfile.TemporaryDirectory(prefix='cork-'); d=work.name; got=[]
    srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(1); sp=srv.getsockname()[1]
    s=socket.socket(); s.bind(('127.0.0.1',0)); port=s.getsockname()[1]; s.close()
    open(d+'/c','w').write(f"global\n nbthread 1\n{tune}defaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 2s\nlisten l\n bind 127.0.0.1:{port} {bind}\n {opt}\n server s 127.0.0.1:{sp}\n")
    p=subprocess.Popen([sys.argv[1],'-db','-q','-f',d+'/c'],stderr=subprocess.DEVNULL)
    def serve():
        c,_=srv.accept(); first=True
        while True:
            x=c.recv(1<<20)
            if not x: break
            got.append((round(time.time()-t0,1),len(x)))
            if first and answer: c.sendall(answer)
            first=False
    try:
        time.sleep(0.5); c=socket.create_connection(('127.0.0.1',port)); t0=time.time()
        threading.Thread(target=serve,daemon=True).start()
        for x in pieces: c.sendall(x); time.sleep(1)
        return got
    finally:
        p.kill(); p.wait()
def random_case(r):
    """An HTTP/1 request of random framing and small parts, cut anywhere."""
    opt=r.choice(['','','','filter trace quiet','option http-no-delay'])
    head=b'connection: upgrade\r\nupgrade: foo\r\n' if r.random()<.1 else b''
    if r.random()<.5:
        sizes=[r.choice([1,7,100,900]) for _ in range(r.randint(1,4))]
        body=b''.join(chunk(n) for n in sizes)+b'0\r\n'+r.choice([b'',b'',b'x-t: 1\r\n'])+b'\r\n'; cl=CH
    else: body=b'x'*r.choice([10,200,1000,5000]); cl=b'content-length: %d\r\n'%len(body)
    whole=H1(head,cl)+body; first=len(H1(head,cl))
    cuts=sorted({r.choice([first,r.randint(first,len(whole))]) for _ in range(r.randint(1,4))})
    pieces=[whole[a:b] for a,b in zip([0]+cuts,cuts+[len(whole)]) if b>a]
    if r.random()<.2 and len(pieces)>1: pieces.pop()
    return ('',opt,pieces,None)
if 'RANDOM' in __import__('os').environ:
    import random
    for i in range(int(__import__('os').environ.get('N','100'))):
        r=random.Random(int(__import__('os').environ['RANDOM'])*1000+i); cases['r%03d'%i]=random_case(r)
with concurrent.futures.ThreadPoolExecutor(4) as ex:
    names=list(cases)+[n+'/noff' for n in cases]
    if 'RANDOM' in __import__('os').environ: names=[n+('/noff' if int(n[1:])%4==3 else '') for n in cases if n[0]=='r']
    if len(sys.argv)>2: names=[n for n in names if any(w in n for w in sys.argv[2:])]
    for n,r in zip(names,ex.map(run,names)): print(n,r)
