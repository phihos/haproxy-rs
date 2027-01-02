#!/usr/bin/env python3
"""Every `retry-on` condition crossed with server behaviours (refused, reset before, in and behind the
body, closed, junk, silent, statuses, an early answer, `103` then answer or reset) and request shapes
(GET, a body with a length or in chunks). One line per case: attempts, what each attempt received
(length and hash), what the client got and the log.

    BASE=10000 python3 -B retry_matrix.py BINARY [seed] > OUT      # once per proxy, then diff sorted

MODE says how the servers are reached: h1 (default), tls, h2 (`proto h2`) or h2tls (`alpn h2`). TLS
adds handshakes which are reset, answered with junk or an alert or not at all; HTTP/2 adds
`RST_STREAM`, `GOAWAY`, a bad field and a body short of its length. GROUP is main (the failures and
two statuses, all shapes), status (every status word of `retry-on` against every status, short
shapes) or all (default). CONDS='a;b' picks conditions, ONLY=text the cases whose name has it.
A seed other than 0 draws the body sizes. A group is about 100 s. Runs side by side need BASE at
least 1500 apart: `SO_REUSEPORT` lets two proxies bind one port. What the server has of a request it
resets before the body is whole is chance, also between two runs of the reference. The 0-RTT side of
`0rtt-rejected` is `earlyservers.py` of compare-tls-handshakes: here only the word is taken.
"""
import os, re, sys, time, socket, struct, threading, subprocess, tempfile, hashlib, random, resource, ssl
from concurrent.futures import ThreadPoolExecutor
resource.setrlimit(resource.RLIMIT_AS, (2<<30, 2<<30))
threading.stack_size(256*1024)
BIN=os.path.abspath(sys.argv[1]); SEED=int(sys.argv[2]) if len(sys.argv)>2 else 0
MODE=os.environ.get("MODE","h1"); GROUP=os.environ.get("GROUP","all"); ONLY=os.environ.get("ONLY","")
H2=MODE in("h2","h2tls"); TLS=MODE in("tls","h2tls")
STATUSES=["401","403","404","408","421","425","429","500","501","502","503","504"]
CONDS=["none","conn-failure","empty-response","junk-response","response-timeout","0rtt-rejected","503","404",
       "all-retryable-errors","empty-response junk-response 503"]
BEH=["refuse","rst-head","rst-mid","rst-after","fin","junk","stall","s503","s404","ok","early503","i103-503","i103-rst"]
if H2: BEH+=["rstream","refused-stream","goaway","badfield","short"]
if TLS: BEH+=["hs-rst","hs-junk","hs-alert","hs-stall"]
work=tempfile.TemporaryDirectory(prefix="retrymatrix-"); os.chdir(work.name)
ctx=None
if TLS:
    subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=a "
                   "-days 2 -keyout k.pem -out c.pem".split(),check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("c.pem","k.pem")
    if H2: ctx.set_alpn_protocols(["h2"])
NEXT=[int(os.environ.get("BASE","10000"))]
def port():
    while True:
        NEXT[0]+=1
        s=socket.socket()
        try: s.bind(("127.0.0.1",NEXT[0]))
        except OSError: continue
        s.close(); return NEXT[0]
got={}   # path -> list of (head, body) per attempt
def abort(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii",1,0))
    os.close(c.detach())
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
        elif kind=="ok": c.sendall(rsp(b"200 OK"))
        elif kind[0]=="s": c.sendall(rsp(kind[1:].encode()+b" No"))
        elif kind=="i103-503": c.sendall(b"HTTP/1.1 103 Early\r\n\r\n"+rsp(b"503 No"))
        elif kind=="i103-rst": c.sendall(b"HTTP/1.1 103 Early\r\n\r\n"); time.sleep(0.1); return abort(c)
        c.close()
    except OSError: pass

# HTTP/2, one request at a time per connection is all `http-reuse never` asks for.
def frame(t,f,s,p=b""): return struct.pack(">I",len(p))[1:]+bytes([t,f])+struct.pack(">I",s)+p
def field(n,v): return b"\x00"+bytes([len(n)])+n+bytes([len(v)])+v
def headers(sid,status,more=b"",end=False):
    return frame(1,4|(1 if end else 0),sid,field(b":status",status)+more)
def answer(sid,status):
    return headers(sid,status,field(b"content-length",b"2"))+frame(0,1,sid,b"no")
def serve_h2(kind,c):
    d=b""; c.settimeout(3)
    streams={}
    try:
        def need(n):
            nonlocal d
            while len(d)<n:
                x=c.recv(65536)
                if not x: raise EOFError
                d+=x
        need(24); d=d[24:]
        c.sendall(frame(4,0,0))
        while True:
            need(9)
            n=int.from_bytes(d[:3],"big"); t,f=d[3],d[4]; sid=int.from_bytes(d[5:9],"big")&0x7fffffff
            need(9+n); p=d[9:9+n]; d=d[9+n:]
            if t==4 and not f&1: c.sendall(frame(4,1,0))
            elif t==6 and not f&1: c.sendall(frame(6,1,0,p))
            elif t==1:
                m=re.search(rb"/\d+\.\d+-",p)   # its length is the byte before it
                if not m: continue
                path=p[m.start():m.start()+p[m.start()-1]].decode()
                rec=[p,b""]; got.setdefault(path,[]).append(rec); streams[sid]=rec
                if kind=="rst-head": return abort(c)
                if kind=="rstream": c.sendall(frame(3,0,sid,struct.pack(">I",2))); continue
                if kind=="refused-stream": c.sendall(frame(3,0,sid,struct.pack(">I",7))); continue
                if kind=="goaway": c.sendall(frame(7,0,0,struct.pack(">II",0,0))); time.sleep(0.05); break
                if kind=="early503": c.sendall(answer(sid,b"503"))
            elif t==0:
                if sid in streams: streams[sid][1]+=p
                if p:
                    up=frame(8,0,0,struct.pack(">I",len(p)))
                    if not f&1: up+=frame(8,0,sid,struct.pack(">I",len(p)))
                    c.sendall(up)
                if kind=="rst-mid": return abort(c)
            if t in(0,1) and f&1 and sid in streams:
                if kind in("rst-after","rst-mid"): return abort(c)
                if kind=="fin": break
                elif kind=="junk": c.sendall(b"SSH-2.0-x\r\n\r\n")
                elif kind=="stall": time.sleep(0.6); break
                elif kind=="ok": c.sendall(answer(sid,b"200"))
                elif kind=="badfield": c.sendall(headers(sid,b"200",field(b"BAD NAME",b"x"),True))
                elif kind=="short": c.sendall(headers(sid,b"200",field(b"content-length",b"9"))+frame(0,1,sid,b"no"))
                elif kind[0]=="s": c.sendall(answer(sid,kind[1:].encode()))
                elif kind=="i103-503": c.sendall(headers(sid,b"103")+answer(sid,b"503"))
                elif kind=="i103-rst": c.sendall(headers(sid,b"103")); time.sleep(0.1); return abort(c)
        c.close()
    except (OSError,EOFError): pass
def connection(kind,c):
    if TLS:
        c.settimeout(3)
        try:
            if kind.startswith("hs-"):
                c.recv(1)
                if kind=="hs-rst": return abort(c)
                if kind=="hs-junk": c.sendall(b"HTTP/1.1 400 No\r\n\r\n")
                elif kind=="hs-alert": c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                else: time.sleep(1.5)
                return c.close()
            c=ctx.wrap_socket(c,server_side=True)
        except OSError: return
    (serve_h2 if H2 else serve)(kind,c)
def listener(kind):
    p=port()
    if kind=="refuse": return p
    s=socket.socket(); s.bind(("127.0.0.1",p))
    s.listen(512)
    def acc():
        while True:
            c,_=s.accept(); threading.Thread(target=connection,args=(kind,c),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    return p
r_=random.Random(SEED)
def shapes(sizes):
    yield "get", b"GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", None
    for n in sizes:
        b=bytes((i*31)%251 for i in range(n))
        yield "cl%d"%n, b"POST %%s HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"%n, b
        yield "ch%d"%n, b"POST %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n", ((b"%x\r\n"%n+b+b"\r\n") if n else b"")+b"0\r\n\r\n"
def drawn(): return [r_.choice([r_.randrange(2,200),r_.randrange(200,9000),r_.randrange(14000,17000),r_.randrange(30000,40000)]) for _ in range(4)]+[0]
GROUPS=[]
if GROUP in("main","all"):
    GROUPS.append((CONDS,BEH,list(shapes(drawn() if SEED else [0,1,16383,16384,32768]))))
if GROUP in("status","all"):
    GROUPS.append((STATUSES+["none","all-retryable-errors","0rtt-rejected"],["s"+s for s in STATUSES]+["ok"],
                   list(shapes([r_.randrange(2,9000) if SEED else 100]))[:2]))
ports={k:listener(k) for k in dict.fromkeys([k for g in GROUPS for k in g[1]])}
def one(args):
    ci, fp, beh, name, head, body = args
    path="/%s-%s-%s"%(ci,beh,name)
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
server=""
if H2: server+=" alpn h2" if TLS else " proto h2"
if TLS: server+=" ssl verify none"
def run(gi,ci,cond,beh,shapes_,fp):
    out=[]
    cfg="global\n nbthread 2\n ssl-server-verify none\ndefaults\n mode http\n timeout client 4s\n timeout server 300ms\n timeout connect 1s\n log stdout format raw local0\n log-format \"L %HU %ST %tsc %rc %B\"\n"
    for k in beh:
        cfg+="frontend f-%s\n bind 127.0.0.1:%d\n default_backend b-%s\nbackend b-%s\n retries 2\n retry-on %s\n%s server s 127.0.0.1:%d%s\n"%(
            k,fp[k],k,k,cond," http-reuse never\n" if H2 else "",ports[k],server)
    fd,p=tempfile.mkstemp(dir=".",suffix=".cfg"); os.write(fd,cfg.encode()); os.close(fd)
    h=subprocess.Popen([BIN,"-db","-f",p],stdout=open(p+".log","w"),stderr=subprocess.PIPE)
    for _ in range(100):
        time.sleep(0.05)
        try: socket.create_connection(("127.0.0.1",fp[beh[-1]])).close(); break
        except OSError: pass
    name="%d.%d"%(gi,ci)
    jobs=[(name,fp,b,n,hd,bd) for b in beh for n,hd,bd in shapes_ if ONLY in "%s-%s"%(b,n)
          and (not b.startswith("hs-") or n in("get","cl16384"))]
    with ThreadPoolExecutor(3) as ex: res=list(ex.map(one,jobs))
    time.sleep(0.5)
    alive=h.poll() is None
    h.kill(); h.wait()
    logs={}
    for l in open(p+".log").read().split("\n"):
        if l.startswith("L "):
            w=l.split(" ",2); logs.setdefault(w[1],[]).append(w[2])
    if not alive: out.append("[%s] ENDED %d %s"%(cond,h.returncode,h.stderr.read()[-300:]))
    for path,r in res:
        atts=got.pop(path,[])
        ah=" ".join("%d:%s"%(len(b"".join(a)),hashlib.md5(b"".join(a)).hexdigest()[:6]) for a in atts)
        out.append("[%s] %s | n=%d %s | %s:%s | %s"%(cond,path.split("-",1)[1],len(atts),ah,len(r),hashlib.md5(r).hexdigest()[:6]+" "+r[9:12].decode("latin1"),logs.get(path,[])))
    return out
wanted=os.environ.get("CONDS")
with ThreadPoolExecutor(3) as conditions:
    for gi,(conds,beh,shapes_) in enumerate(GROUPS):
        runs=[(gi,ci,cond,beh,shapes_,{k:port() for k in beh}) for ci,cond in enumerate(conds)
              if not wanted or cond in wanted.split(";")]
        for lines in conditions.map(lambda a:run(*a),runs): print("\n".join(lines),flush=True)
os._exit(0)
