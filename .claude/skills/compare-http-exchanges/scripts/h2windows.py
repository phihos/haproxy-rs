#!/usr/bin/env python3
"""DATA frames of downloads over `proto h2` from an HTTP/1 server, over flow control windows from 1 byte to 16 MB, sizes up to
3 MB, the three framings and settings which size frames and buffers.

    h2windows.py BINARY > OUT              one line a case: end, body checked, number and sizes (run length) of the frames
    h2windows.py --compare OURS C1 C2 ...  the cases the reference gives alike in all C runs, and how many of those differ

Sizes follow the timing of the server's pieces: run the reference three times and the build from before beside yours, all at
once (side.py, some two minutes each), and compare what differs from C before and after. A case of its own is repeated with a
copy which keeps only its line of TUNES and CASES."""
import socket,struct,subprocess,sys,tempfile,time,os,hashlib,threading,shutil,random,collections
def compare(ours, *refs):
    load=lambda f:{l.split(': ')[0]:l for l in open(f).read().split(chr(10)) if ' frames=' in l}
    refs=[load(f) for f in refs]; ours=load(ours)
    stable=[k for k in refs[0] if len({r.get(k) for r in refs})==1]
    differ=[k for k in stable if ours.get(k)!=refs[0][k]]
    end=lambda l:l.split(': ',1)[1].split(' frames=')[0]
    print(f'{len(stable)} of {len(refs[0])} alike in C, {len(differ)} of them differ,',
          sum(end(ours.get(k,': '))!=end(refs[0][k]) for k in stable),'in end or body')
    for k in differ[:10]: print(' C ',refs[0][k][:300]); print(' us',ours.get(k,'-')[:300])
if sys.argv[1]=='--compare': sys.exit(compare(*sys.argv[2:]))
b=os.path.abspath(sys.argv[1]); W=tempfile.mkdtemp(prefix='win-')
random.seed(1); BODY=bytes(random.getrandbits(8) for _ in range(1<<16))*48
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def origin(l):
    while True:
        c,_=l.accept()
        threading.Thread(target=serve,args=(c,),daemon=True).start()
def serve(c):
    try:
        buf=b''
        while True:
            while b'\r\n\r\n' not in buf:
                d=c.recv(65536)
                if not d: return
                buf+=d
            h,buf=buf.split(b'\r\n\r\n',1)
            _,n,how=h.split(b' ')[1].split(b'/'); n=int(n); body=BODY[:n]
            if how==b'cl': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%n+body)
            elif how==b'ch': c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n%x\r\n'%n+body+b'\r\n0\r\n\r\n')
            else:
                c.sendall(b'HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n'+body); c.close(); return
    except OSError: pass
l=socket.socket(); l.bind(('127.0.0.1',0)); l.listen(100); up=l.getsockname()[1]
threading.Thread(target=origin,args=(l,),daemon=True).start()
def frame(t,f,s,p=b''): return len(p).to_bytes(3,'big')+bytes([t,f])+struct.pack('>I',s)+p
def lit(n,v): return b'\0'+bytes([len(n)])+n+bytes([len(v)])+v
def fetch(port,path,win,cwin,upd):
    s=socket.create_connection(('127.0.0.1',port),5); s.settimeout(3)
    s.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'+frame(4,0,0,struct.pack('>HI',4,win))+(frame(8,0,0,struct.pack('>I',cwin)) if cwin else b'')
      +frame(1,5,1,lit(b':method',b'GET')+lit(b':scheme',b'http')+lit(b':path',path)+lit(b':authority',b'a')))
    buf=b''; got=bytearray(); sizes=[]; due=0; end='?'
    try:
        while True:
            while len(buf)<9 or len(buf)<9+int.from_bytes(buf[:3],'big'):
                d=s.recv(1<<20)
                if not d: return 'eof',bytes(got),sizes
                buf+=d
            n=int.from_bytes(buf[:3],'big'); t,f=buf[3],buf[4]; sid=int.from_bytes(buf[5:9],'big'); p=buf[9:9+n]; buf=buf[9+n:]
            if t==4 and not f&1: s.sendall(frame(4,1,0))
            elif t==0:
                got+=p; sizes.append(n); due+=n
                if f&1: end='es'; break
                if due and due>=upd:
                    s.sendall(frame(8,0,1,struct.pack('>I',due))+frame(8,0,0,struct.pack('>I',due))); due=0
            elif t==3: end='rst'; break
            elif t==7: end='goaway'; break
            elif t==1 and f&1: end='es-head'; break
    except (socket.timeout,TimeoutError): end='silent'
    s.close(); return end,bytes(got),sizes
TUNES=['','tune.bufsize 1024\n tune.maxrewrite 128','tune.bufsize 4096','tune.bufsize 65536','tune.h2.fe.max-frame-size 32768','tune.h2.fe.rxbuf 100','tune.h2.fe.max-concurrent-streams 1',
 'tune.h2.zero-copy-fwd-send off','tune.disable-zero-copy-forwarding','tune.h2.max-frame-size 65536','tune.recv_enough 100','tune.h2.be.initial-window-size 1','tune.disable-fast-forward','tune.idle-pool.shared off\n tune.pipesize 4096','tune.sndbuf.client 4096','tune.rcvbuf.server 4096','tune.bufsize.small 2048','tune.h1.zero-copy-fwd-recv off']
CASES=[(1,0,1),(100,0,1),(100,0,100),(16384,0,16384),(65535,0,1),(65535,0,30000),(1<<20,1<<20,100000),(16<<20,16<<20,1<<30)]
out=[]
for tune in TUNES:
    port=free()
    open(f'{W}/c','w').write(f"global\n nbthread 1\n {tune}\ndefaults\n mode http\n timeout client 10s\n timeout server 10s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port} proto h2\n default_backend b\nbackend b\n server s 127.0.0.1:{up}\n")
    p=subprocess.Popen([b,'-db','-f',f'{W}/c'],stdout=-3,stderr=-3)
    for _ in range(100):
        try: socket.create_connection(('127.0.0.1',port),1).close(); break
        except OSError: time.sleep(.03)
    if p.poll() is not None: out.append(f'[{tune}] no start {p.returncode}'); continue
    for win,cwin,upd in CASES:
        for size in (0,5,300,16376,100000,3000000):
            if win<200 and size>20000: size=20000 if size==100000 else None
            if size is None: continue
            for how in ('cl','ch','cd'):
                end,got,sizes=fetch(port,f'/{size}/{how}'.encode(),win,cwin,upd)
                ok='ok' if got==BODY[:size] else f'BAD {len(got)}'
                d=hashlib.md5(repr(sizes).encode()).hexdigest()[:6]
                import itertools
                rle=' '.join(f'{k}x{len(list(g))}' for k,g in itertools.groupby(sizes))
                out.append(f"[{tune[:40].replace(chr(10),';')}] w={win} u={upd} n={size} {how}: {end} {ok} frames={len(sizes)} max={max(sizes,default=0)} {d} {rle[:3000]}")
    p.kill(); p.wait()
shutil.rmtree(W,True)
print('\n'.join(out))
