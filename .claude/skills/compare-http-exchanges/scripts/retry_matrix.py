#!/usr/bin/env python3
"""Every `retry-on` condition crossed with server behaviours (refused, reset before, in and behind the
body, closed, junk, silent, statuses, an early answer, `103` then answer or reset) and request shapes
(GET, a body with a length or in chunks). One line per case: attempts, what each attempt received
(length and hash), what the client got and the log.

    BASE=10000 python3 -B retry_matrix.py BINARY [seed] > OUT      # once per proxy, then diff sorted

A seed other than 0 draws the body sizes. About 100 s. Runs side by side need BASE at least 700 apart:
`SO_REUSEPORT` lets two proxies bind one port. What the server has of a request it resets before the
body is whole is chance, also between two runs of the reference.
"""
import os, sys, time, socket, struct, threading, subprocess, tempfile, hashlib, random, resource
from concurrent.futures import ThreadPoolExecutor
resource.setrlimit(resource.RLIMIT_AS, (2<<30, 2<<30))
BIN=sys.argv[1]; SEED=int(sys.argv[2]) if len(sys.argv)>2 else 0
CONDS=["none","conn-failure","empty-response","junk-response","response-timeout","503","404","all-retryable-errors","empty-response junk-response 503"]
BEH=["refuse","rst-head","rst-mid","rst-after","fin","junk","stall","s503","s404","ok","early503","i103-503","i103-rst"]
NEXT=[int(os.environ.get("BASE","10000"))]
def port():
    while True:
        NEXT[0]+=1
        s=socket.socket()
        try: s.bind(("127.0.0.1",NEXT[0]))
        except OSError: continue
        s.close(); return NEXT[0]
got={}   # (path) -> list of bytes per attempt
def abort(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii",1,0)); c.close()
def rsp(s): return b"HTTP/1.1 %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"%s
def serve(kind,c):
    d=b""; c.settimeout(3)
    try:
        while b"\r\n\r\n" not in d:
            x=c.recv(65536)
            if not x: return
            d+=x
        head,body=d.split(b"\r\n\r\n",1)
        path=head.split(b" ")[1].decode()
        rec=[d]; got.setdefault(path,[]).append(rec)
        chunked=b"chunked" in head.lower(); n=0
        for l in head.lower().split(b"\r\n"):
            if l.startswith(b"content-length:"): n=int(l.split(b":")[1])
        def whole(b): return b.endswith(b"0\r\n\r\n") if chunked else len(b)>=n
        if kind=="rst-head": return abort(c)
        if kind=="early503": c.sendall(rsp(b"503 No"))
        if kind=="rst-mid":
            while not whole(body) and len(body)<max(n//2,1):
                x=c.recv(65536)
                if not x: break
                body+=x
            return abort(c)
        while not whole(body):
            x=c.recv(65536)
            if not x: break
            body+=x; rec[0]=head+b"\r\n\r\n"+body
        if kind=="rst-after": abort(c); return
        if kind=="fin": pass
        elif kind=="junk": c.sendall(b"SSH-2.0-x\r\n\r\n")
        elif kind=="stall": time.sleep(0.6)
        elif kind=="s503": c.sendall(rsp(b"503 No"))
        elif kind=="s404": c.sendall(rsp(b"404 No"))
        elif kind=="ok": c.sendall(rsp(b"200 OK"))
        elif kind=="i103-503": c.sendall(b"HTTP/1.1 103 Early\r\n\r\n"+rsp(b"503 No"))
        elif kind=="i103-rst": c.sendall(b"HTTP/1.1 103 Early\r\n\r\n"); time.sleep(0.1); return abort(c)
        c.close()
    except OSError: pass
def listener(kind):
    p=port()
    if kind=="refuse": return p
    s=socket.socket(); s.bind(("127.0.0.1",p))
    s.listen(512)
    def acc():
        while True:
            c,_=s.accept(); threading.Thread(target=serve,args=(kind,c),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    return p
ports={k:listener(k) for k in BEH}
def shapes():
    yield "get", b"GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", None
    sizes=[0,1,16383,16384,32768]
    if SEED:
        r=random.Random(SEED); sizes=[r.choice([r.randrange(2,200),r.randrange(200,9000),r.randrange(14000,17000),r.randrange(30000,40000)]) for _ in range(4)]+[0]
    for n in sizes:
        b=bytes((i*31)%251 for i in range(n))
        yield "cl%d"%n, b"POST %%s HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"%n, b
        yield "ch%d"%n, b"POST %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n", ((b"%x\r\n"%n+b+b"\r\n") if n else b"")+b"0\r\n\r\n"
SHAPES=list(shapes())
out={}
def one(args):
    ci, fp, beh, name, head, body = args
    path="/%d-%s-%s"%(ci,beh,name)
    data=head%path.encode()+(body or b"")
    r=b""
    try:
        c=socket.create_connection(("127.0.0.1",fp[beh])); c.settimeout(5)
        c.sendall(data)
        while True:
            x=c.recv(65536)
            if not x: break
            r+=x
    except OSError as e: r+=b"!"+type(e).__name__.encode()
    return path, r
for ci,cond in enumerate(CONDS):
    fp={k:port() for k in BEH}
    cfg="global\n nbthread 2\ndefaults\n mode http\n timeout client 4s\n timeout server 300ms\n timeout connect 1s\n log stdout format raw local0\n log-format \"L %HU %ST %tsc %rc %B\"\n"
    for k in BEH:
        cfg+="frontend f-%s\n bind 127.0.0.1:%d\n default_backend b-%s\nbackend b-%s\n retries 2\n retry-on %s\n server s 127.0.0.1:%d\n"%(k,fp[k],k,k,cond,ports[k])
    fd,p=tempfile.mkstemp(dir=".",suffix=".cfg"); os.write(fd,cfg.encode()); os.close(fd)
    h=subprocess.Popen([BIN,"-db","-f",p],stdout=open(p+".log","w"),stderr=subprocess.DEVNULL); time.sleep(0.4)
    jobs=[(ci,fp,b,n,hd,bd) for b in BEH for n,hd,bd in SHAPES]
    with ThreadPoolExecutor(3) as ex: res=list(ex.map(one,jobs))
    time.sleep(0.5)
    h.kill(); h.wait()
    logs={}
    for l in open(p+".log").read().split("\n"):
        if l.startswith("L "):
            w=l.split(" ",2); logs.setdefault(w[1],[]).append(w[2])
    os.unlink(p); os.unlink(p+".log")
    for path,r in res:
        atts=got.get(path,[])
        ah=" ".join("%d:%s"%(len(a[0]),hashlib.md5(a[0]).hexdigest()[:6]) for a in atts)
        cond_,rest=cond,path.split("-",1)[1]
        print("[%s] %s | n=%d %s | %s:%s | %s"%(cond,rest,len(atts),ah,len(r),hashlib.md5(r).hexdigest()[:6]+" "+r[9:12].decode("latin1"),logs.get(path,[])))
