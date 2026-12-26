#!/usr/bin/env python3
r"""Early data to servers against a binary: the tested proxy between a client
and a relay, behind which the reference serves with TLS. The relay passes the
flights on, closes, cuts or stalls them, and shows which records went and
whether the ClientHello offered early data and a session. Run it for the
reference and for ours and diff, without the sizes of the ClientHellos:

    earlyservers.py <binary> <base port> <reference directory> <group...>

    norm(){ sed -E 's/\(22, [0-9]+\)/CH/g; s/ [0-9]+\.[0-9]s$//' "$1"; }

Groups: seq (sessions, then a refusal), fail (every way the relay can fail,
with the session there is), fresh (the same without one), client (the client
uses early data itself; needs openssl), big (bodies above the early data
limit), load (many at once in every way; prints VmRSS and descriptors).
Uses the ports <base>..<base+31>. The proxies are f1..f8, see FRONTS.
ssl_bc_is_resumed differs every third time where the server sends no new
ticket: rustls offers a ticket once, C a session again and again.
"""
import threading
threading.stack_size(256 * 1024)
import collections,subprocess,sys,os,socket,time,re,tempfile,shutil,base64,resource,struct
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
exe=os.path.abspath(sys.argv[1]); base=int(sys.argv[2])
ref=os.path.abspath(sys.argv[3]); groups=sys.argv[4:]
work=tempfile.TemporaryDirectory(prefix="earlyservers-"); os.chdir(work.name)
shutil.copy(ref+"/reg-tests/ssl/certs/common.pem","common.pem")
open("keys","w").write("".join(base64.b64encode(bytes([i])*48).decode()+"\n" for i in range(3)))
P=lambda i:base+i
def syslog(port,into,tag):
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(("127.0.0.1",port))
    def run():
        while True:
            l=u.recv(65536).decode(errors="replace").rstrip()
            if os.environ.get("RAW"): print("RAW",port,time.time()%100,l,flush=True)
            if tag in l: into.append(l[l.index(tag)+len(tag):])
    threading.Thread(target=run,daemon=True).start()
srvlog=[]; pxlog=[]
syslog(P(30),srvlog,"SRV "); syslog(P(31),pxlog,"PX ")
# server haproxy (reference)
open("s.cfg","w").write(f"""global
    log 127.0.0.1:{P(30)} format raw daemon
    nbthread 1
defaults
    mode http
    log global
    log-format "SRV %[so_name] %[capture.req.uri] early=%[ssl_fc_early_rcvd] res=%[ssl_fc_is_resumed] alpn=%[ssl_fc_alpn] eh=%[capture.req.hdr(0)] ts=%ts st=%ST B=%U"
    timeout connect 2s
    timeout client 5s
    timeout server 5s
frontend s
    bind 127.0.0.1:{P(10)} name acc ssl crt common.pem alpn h2,http/1.1 allow-0rtt tls-ticket-keys keys
    bind 127.0.0.1:{P(11)} name rej ssl crt common.pem alpn h2,http/1.1 tls-ticket-keys keys
    bind 127.0.0.1:{P(12)} name noa ssl crt common.pem allow-0rtt tls-ticket-keys keys
    capture request header early-data len 4
    http-request return status 200 string "ok" content-type text/plain
""")
def reader(name,into,tag):
    f=open(name,"rb"); buf=b""
    while True:
        d=f.read()
        if not d: time.sleep(0.02); continue
        buf+=d
        *lines,buf=buf.split(b"\n")
        for l in lines:
            l=l.decode(errors="replace")
            if tag in l: into.append(l[l.index(tag)+len(tag):])
            elif "ALERT" in l: print("  ",l)
import atexit
procs=[]
atexit.register(lambda:[p.kill() for p in procs])
sp=subprocess.Popen([ref+"/haproxy","-db","-f","s.cfg"],stdout=open("s.log","ab"),stderr=subprocess.STDOUT)
procs.append(sp)
threading.Thread(target=reader,args=("s.log",srvlog,"SRV "),daemon=True).start()
# relay
state={"to":10,"how":"pass","delay":0.0}
conns=[]
def records(b):
    out=[];i=0
    while i+5<=len(b):
        n=int.from_bytes(b[i+3:i+5],"big"); out.append((b[i],n)); i+=5+n
    return out
def has_early(b):
    # early_data extension (42) in a ClientHello
    try:
        p=5+4+2+32; p+=1+b[p]; n=int.from_bytes(b[p:p+2],"big"); p+=2+n; p+=1+b[p]
        end=p+2+int.from_bytes(b[p:p+2],"big"); p+=2
        ex=[]
        while p<end:
            t=int.from_bytes(b[p:p+2],"big"); l=int.from_bytes(b[p+2:p+4],"big"); ex.append(t); p+=4+l
        return 42 in ex, 41 in ex
    except Exception: return None
def serve(c,how,to):
    rec={"c":bytearray(),"s":bytearray(),"how":how,"to":to,"done":None}
    conns.append(rec)
    c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    if how=="refuse": c.close(); return
    if how=="stall-all":
        try:
            c.settimeout(10)
            while True:
                d=c.recv(65536)
                if not d: break
                rec["c"]+=d
        except OSError: pass
        c.close(); rec["done"]=time.time(); return
    if how.startswith("close-"):
        # close once the first flight is here
        c.settimeout(0.3)
        try:
            while True:
                d=c.recv(65536)
                if not d: break
                rec["c"]+=d
        except OSError: pass
        if how=="close-rst": c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
        if how=="close-alert": c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
        c.close(); rec["done"]=time.time(); return
    u=socket.create_connection(("127.0.0.1",P(to)))
    u.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    def down():
        sent=0
        try:
            while True:
                d=u.recv(65536)
                if not d: break
                rec["s"]+=d
                if how=="stall-reply": continue
                if how=="cut-after-sh":
                    c.sendall(d[:records(d)[0][1]+5]); c.shutdown(socket.SHUT_RDWR); break
                if how=="delay": time.sleep(state["delay"])
                c.sendall(d)
            c.shutdown(socket.SHUT_WR)
        except OSError: pass
    t=threading.Thread(target=down,daemon=True); t.start()
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            rec["c"]+=d; u.sendall(d)
    except OSError: pass
    rec["done"]=time.time()
    try: u.shutdown(socket.SHUT_WR)
    except OSError: pass
    t.join(6); u.close(); c.close()
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(("127.0.0.1",P(20))); l.listen(100)
def accept():
    while True:
        c,_=l.accept()
        threading.Thread(target=serve,args=(c,state["how"],state["to"]),daemon=True).start()
threading.Thread(target=accept,daemon=True).start()
FRONTS={1:("http","alpn http/1.1","retry-on 0rtt-rejected"),
        2:("http","alpn http/1.1",""),
        3:("http","","retry-on 0rtt-rejected"),
        4:("tcp","alpn http/1.1","retry-on 0rtt-rejected"),
        5:("http","alpn h2","retry-on 0rtt-rejected"),
        6:("tcp","",""),
        7:("http","alpn http/1.1",""),
        8:("http","alpn http/1.1","retry-on 0rtt-rejected")}
cfg=f"""global
    log 127.0.0.1:{P(31)} format raw daemon
    nbthread 4
    stats socket {work.name}/sock level admin
defaults
    log global
    mode http
    log-format "PX %f st=%ST ts=%ts rc=%rc res=%[ssl_bc_is_resumed] alpn=%[ssl_bc_alpn] bcerr=%[bc_err] fcerr=%[fc_err] B=%B U=%U"
    timeout connect 1s
    timeout client 4s
    timeout server 2s
"""
for i,(mode,alpn,retry) in FRONTS.items():
    cfg+=f"""frontend f{i}
    mode {mode}
    bind 127.0.0.1:{P(i)}{" ssl crt common.pem allow-0rtt alpn http/1.1" if i>6 else ""}
    default_backend b{i}
backend b{i}
    mode {mode}
    http-reuse never
    {retry}
    server s 127.0.0.1:{P(20)} ssl verify none allow-0rtt sni str(a) {alpn}
""" if mode=="http" else f"""frontend f{i}
    mode {mode}
    bind 127.0.0.1:{P(i)}
    default_backend b{i}
backend b{i}
    mode {mode}
    {retry}
    server s 127.0.0.1:{P(20)} ssl verify none allow-0rtt sni str(a) {alpn}
"""
open("p.cfg","w").write(cfg)
pp=subprocess.Popen([exe,"-db","-f","p.cfg"],stdout=open("p.log","ab"),stderr=subprocess.STDOUT)
procs.append(pp)
threading.Thread(target=reader,args=("p.log",pxlog,"PX "),daemon=True).start()
time.sleep(0.7)
def req(i,path="/a",body=b"",extra=b"",timeout=8):
    c=socket.create_connection(("127.0.0.1",P(i))); c.settimeout(timeout)
    meth=b"POST" if body else b"GET"
    c.sendall(meth+b" "+path.encode()+b" HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"+(b"Content-Length: %d\r\n"%len(body) if body else b"")+extra+b"\r\n"+body)
    got=b""; t=time.time()
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            got+=d
    except OSError as e: got+=repr(e).encode()
    c.close()
    m=re.match(rb"HTTP/1\.[01] (\d+)",got)
    return f"{m[1].decode() if m else got[:30]} {time.time()-t:.1f}s"
def show(name,res):
    time.sleep(0.5)
    print(f"== {name}: {res}")
    for n,r in enumerate(conns):
        print(f"   conn{n} to={r['to']} {r['how']} c={records(r['c'])} ch(early,psk)={has_early(r['c'])}")
    for x in srvlog: print("   SRV",x)
    for x in pxlog: print("   PX",x)
    del conns[:]; del srvlog[:]; del pxlog[:]
def cli(cmd):
    s=socket.socket(socket.AF_UNIX); s.connect(work.name+"/sock"); s.sendall((cmd+"\n").encode()); o=b""
    while True:
        d=s.recv(65536)
        if not d: return o.decode()
        o+=d
def warm(i,to=10):
    state.update(how="pass",to=to)
    req(i,"/warm"); time.sleep(0.2); del conns[:]; del srvlog[:]; del pxlog[:]
HOWS=["close-fin","close-rst","close-alert","cut-after-sh","stall-all","stall-reply"]
FIVE=(1,2,3,4,5)
def seq():
    for i in FIVE:
        for k in range(3): show(f"f{i} #{k}",req(i,f"/{k}"))
        state.update(to=11); show(f"f{i} refused",req(i,"/r")); state.update(to=10)
        show(f"f{i} after",req(i,"/after"))
def fail(session=True):
    for how in HOWS:
        for i in (1,3,4,5):
            if session: warm(i)
            state.update(how=how,to=10); show(f"f{i} {how}",req(i,"/x"))
            state.update(how="pass")
def fresh():
    # A failed handshake forgets the sessions, a stalled one does not.
    fail(False)
def client():
    def one(i,path,early):
        r=b"GET %s HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"%path.encode()
        cmd=["openssl","s_client","-connect",f"127.0.0.1:{P(i)}","-quiet","-ign_eof","-tls1_3"]
        if early:
            open("e.txt","wb").write(r); cmd+=["-sess_in",f"s{i}.pem","-early_data","e.txt"]; r=b""
        else:
            cmd+=["-sess_out",f"s{i}.pem"]
        p=subprocess.run(cmd,input=r,capture_output=True,timeout=8)
        return p.stdout.split(b"\r\n")[0].decode()
    for i in (7,8):
        state.update(to=10); show(f"f{i} first",one(i,"/a",False))
        show(f"f{i} early",one(i,"/e",True))
        show(f"f{i} first again",one(i,"/a",False))
        state.update(to=11); show(f"f{i} early refused",one(i,"/f",True))
        state.update(to=10)
def big():
    for i in (1,3,4,5):
        for n in (900,16000,16384,17000,40000):
            warm(i); show(f"f{i} {n}",req(i,"/b",b"x"*n))
def load():
    def status():
        rss=[l for l in open(f"/proc/{pp.pid}/status") if l.startswith("VmRSS")][0].split()[1]
        return int(rss),len(os.listdir(f"/proc/{pp.pid}/fd"))
    def run(how,to,secs=15,n=8):
        state.update(how=how,to=to); res=collections.Counter(); end=time.time()+secs
        def work(k):
            while time.time()<end:
                try: res[req(1+k%5,"/l")[:3]]+=1
                except Exception as e: res[type(e).__name__]+=1
        ts=[threading.Thread(target=work,args=(k,)) for k in range(n)]
        for t in ts: t.start()
        for t in ts: t.join()
        state.update(how="pass",to=10); time.sleep(2.5)
        conns.clear(); pxlog.clear(); srvlog.clear()
        print(how,to,sum(res.values()),dict(res.most_common(5)),"rss/fd",status(),flush=True)
    print("start",status())
    run("pass",10,8)
    for how in ["pass"]+HOWS+["pass"]:
        for to in ((10,11) if how=="pass" else (10,)):
            run(how,to)
for name in groups:
    {"seq":seq,"fail":fail,"fresh":fresh,"client":client,"big":big,"load":load}[name]()
