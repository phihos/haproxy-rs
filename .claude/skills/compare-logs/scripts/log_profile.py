"""Which lines random `log-profile`, `log-steps`, `do-log` and `log` settings give for HTTP and TCP traffic.

log_profile.py <reference haproxy> <ours> <first seed> <seconds>
A failing seed again: the same seed and 1 second. The count per step is of the lines the reference sent."""
import random, select, collections
from common import *

STEPS=["accept","request","connect","response","close","error","any","http-req","http-res","http-after-res","tcp-req-conn","tcp-req-sess","tcp-req-cont","tcp-res-cont"]

def fmt(r,tag,http=()):
    parts=[*http,"%OG","%ST","%B","%U","%tsc","%b/%s","%hr","%hs","{%r}","%HM","%HU","%[var(txn.v)]","%ci","t=%TR/%Tw/%Tc/%Tr/%Ta","%ID","%lc","%CC","%[status]","%[bytes_in]"]
    return '"'+tag+" "+" ".join(r.sample(parts,r.randrange(1,6)))+'"'

def profile(r,name):
    out=[f"log-profile {name}"]
    if r.random()<0.3: out.append(f"    log-tag T{name}")
    for s in r.sample(STEPS,r.choice([0,1,2,3,5,9])):
        how=r.choice(["drop","format","format","format","sd","both"])
        if how=="drop": out.append(f"    on {s} drop")
        else:
            line=f"    on {s}"
            if how in ("format","both"): line+=" format "+fmt(r,f"{name}.{s}")
            if how in ("sd","both"): line+=" sd "+r.choice(['"[x@1 s=\\"%OG\\"] "','"[y@1 a=\\"%ST\\"]"','"-"'])
            out.append(line)
    return "\n".join(out)+"\n"

def gen(r,d,port,logs,servers):
    mode=r.choice(["http","http","http","tcp"])
    cfg=f"global\n    stats socket {d}/s.sock level admin\n    nbthread 1\n"
    cfg+=profile(r,"p")+profile(r,"q")
    cfg+=f"log-profile empty\n"
    opts=lambda: (r.choice([""]+[" profile p"," profile q"," profile empty"]))
    cfg+=f"loggers lg\n    log 127.0.0.1:{logs} len 1024 local2\n"
    cfg+=f"loggers lh\n    log 127.0.0.1:{logs} len 1024 format rfc5424 local3\n"
    cfg+=f"defaults\n    mode {mode}\n    timeout client 2s\n    timeout server 2s\n    timeout connect 100ms\n    retries 1\n"
    if r.random()<0.1: cfg+="    log-steps "+r.choice(["accept","close","request,response","all"])+"\n"
    cfg+="frontend f\n"
    cfg+=f"    bind 127.0.0.1:{port}\n"
    for i in range(r.choice([0,1,1,1,2])):
        cfg+=f"    log 127.0.0.1:{logs} len {r.choice([1024,1024,90])} {r.choice(['','format rfc5424 ','format raw ','format rfc3164 '])}{opts()} local{i} {r.choice(['','info','debug','err'])}\n".replace("  profile"," profile")
    if r.random()<0.8: cfg+="    log-format "+fmt(r,"F",["%[req.hdr(x-a)]","%[res.hdr(x-b)]"] if mode=="http" else [])+"\n"
    if r.random()<0.2: cfg+='    log-format-sd "[f@1 og=\\"%OG\\"]"\n'
    if r.random()<0.2: cfg+='    error-log-format '+fmt(r,"E",["%[req.hdr(x-a)]"] if mode=="http" else [])+"\n"
    if r.random()<0.2: cfg+="    log-tag ft\n"
    if r.random()<0.5: cfg+="    log-steps "+r.choice(["accept","request","connect","response","close","all","accept,close","request,response","accept,request,connect,response,close","error"])+"\n"
    for o,pr in [("dontlognull",0.2),("dontlog-normal",0.15),("logasap",0.15),("log-separate-errors",0.15)]:
        if r.random()<pr: cfg+=f"    option {o}\n"
    if mode=="http":
        if r.random()<0.3: cfg+="    capture request header x-a len 8\n"
        if r.random()<0.3: cfg+="    capture response header x-b len 8\n"
        if r.random()<0.2: cfg+="    capture cookie c len 8\n"
        if r.random()<0.2: cfg+="    unique-id-format %[req.hdr(x-a)]-%rc\n"
    def dolog():
        a="do-log"
        if r.random()<0.6: a+=" profile "+r.choice(["p","q","empty"])
        if r.random()<0.3: a+=" to "+r.choice(["lg","lh","lg,lh","lh,lg,lg"])
        return a
    rules=["tcp-request connection","tcp-request session","tcp-request content"]
    if mode=="http": rules+=["http-request","http-response","http-after-response"]
    else: rules+=["tcp-response content"]
    for kind in rules:
        if r.random()<0.35:
            if kind=="tcp-response content": cfg+="    tcp-response inspect-delay 1s\n"
            if r.random()<0.2 and kind!="tcp-request connection": cfg+=f"    {kind} set-var(txn.v) str(v)\n" if "session" not in kind else ""
            cfg+=f"    {kind} {dolog()}\n"
    if mode=="http":
        if r.random()<0.15: cfg+="    http-request set-log-level "+r.choice(["silent","err","debug"])+"\n"
        if r.random()<0.3: cfg+="    http-request deny if { path /deny }\n"
        cfg+="    use_backend dead if { path /dead }\n"
    cfg+="    default_backend be\n"
    cfg+=f"backend be\n    server s 127.0.0.1:{servers}\n"
    cfg+=f"backend dead\n    server x 127.0.0.1:1\n"
    return cfg,mode

def server(sock):
    while True:
        try: c,_=sock.accept()
        except OSError: return
        def one(c):
            try:
                buf=b""
                c.settimeout(3)
                while True:
                    while b"\r\n\r\n" not in buf:
                        d=c.recv(4096)
                        if not d: return
                        buf+=d
                    head,buf=buf.split(b"\r\n\r\n",1)
                    path=head.split(b" ")[1] if b" " in head else b"/"
                    if path==b"/abort": return
                    st=b"500 E" if path==b"/500" else b"200 OK"
                    c.sendall(b"HTTP/1.1 "+st+b"\r\nx-b: bbb\r\nSet-Cookie: c=zz\r\nContent-Length: 3\r\n\r\nabc")
            except OSError: pass
            finally: c.close()
        threading.Thread(target=one,args=(c,),daemon=True).start()

def client(r,port):
    """One connection; what the client read, its status lines only."""
    c=socket.create_connection(("127.0.0.1",port),3); c.settimeout(3)
    kind=r.choice(["get","get","get","get","two","deny","dead","500","abort","bad","empty","half"])
    def req(path,close=True):
        return (b"GET "+path+b" HTTP/1.1\r\nHost: h\r\nx-a: aaa\r\nCookie: c=yy\r\n"+(b"Connection: close\r\n" if close else b"")+b"\r\n")
    try:
        if kind=="get": c.sendall(req(b"/p"))
        elif kind=="two": c.sendall(req(b"/one",False)); c.recv(100); time.sleep(0.02); c.sendall(req(b"/two"))
        elif kind=="bad": c.sendall(b"BAD\x01 /\r\n\r\n")
        elif kind=="empty": time.sleep(0.02); return kind
        elif kind=="half": c.sendall(b"GET /h HT"); time.sleep(0.02); return kind
        else: c.sendall(req(b"/"+kind.encode()))
        while c.recv(4096): pass
    except OSError: pass
    finally: c.close()
    return kind

def clean(line):
    line=mask(line)
    line=re.sub(rb"t=(-1|\d+)/(-1|\d+)/(-1|\d+)/(-1|\d+)/(\+?-?\d+)",lambda m:b"t="+b"/".join(x if x==b"-1" else b"N" for x in m.groups()),line)
    line=re.sub(rb"127\.0\.0\.1:\d+",b"ADDR",line)
    line=re.sub(rb"(ISODATE \S+ \S+) \d+ ",rb"\1 PID ",line)
    return line

def run(binary,seed,tag):
    r=random.Random(seed)
    d=f"{D}/{tag}"; os.makedirs(d,exist_ok=True)
    out=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); out.bind(("127.0.0.1",0))
    srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(64)
    threading.Thread(target=server,args=(srv,),daemon=True).start()
    port=free()
    cfg,mode=gen(r,d,port,out.getsockname()[1],srv.getsockname()[1])
    p=Proxy(binary,cfg,d)
    res=[]
    def lines(quiet=0.04):
        got=[]
        while select.select([out],[],[],quiet)[0]: got.append(clean(out.recv(70000)))
        return got
    if not ready(d+"/s.sock"):
        p.kill(); out.close(); srv.close()
        return [b"\n".join(re.sub(rb"\(\d+\)",b"",l) for l in open(d+"/h.err","rb").read().replace(d.encode(),b"D").split(b"\n") if b"NOTICE" not in l)],cfg
    lines()
    for i in range(r.randrange(3,10)):
        kind=client(r,port)
        got=lines(0.25 if kind in ("half","empty","abort","dead") else 0.05)
        res.append((i,kind,got))
    res.append(("alive",p.alive()))
    p.kill(); out.close(); srv.close()
    return res,cfg

if __name__=="__main__":
    ref,ours,first,seconds=sys.argv[1],sys.argv[2],int(sys.argv[3]),float(sys.argv[4])
    end=time.time()+seconds; seed=first; bad=0; count=collections.Counter()
    sample=Sample()
    while True:
        a,cfg=run(ref,seed,f"a{seed}"); b,_=run(ours,seed,f"b{seed}")
        for x in a:
            if isinstance(x,tuple) and len(x)==3:
                for line in x[2]:
                    m=re.search(rb"([pq])\.([a-z-]+) ",line)
                    count[m[2].decode() if m else "no profile step"]+=1
            elif not isinstance(x,tuple): count["refused"]+=1
        # The point: the reference sent a log line.
        sample.add(seed, any(isinstance(x,tuple) and len(x)==3 and x[2] for x in a), a!=b)
        if a!=b:
            bad+=1
            print("seed",seed,"DIFFERS"); print(cfg)
            for x,y in zip(a,b):
                if x!=y: print("  ref ",repr(x)[:900]); print("  ours",repr(y)[:900]); break
            else: print("  lengths",len(a),len(b))
        shutil.rmtree(f"{D}/a{seed}",True); shutil.rmtree(f"{D}/b{seed}",True)
        seed+=1
        if sample.over(seed-first, end, bad): break
    print(dict(count))
    print(seed-first,"runs,",bad,"differ")
    sample.print()
