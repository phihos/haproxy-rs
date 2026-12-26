#!/usr/bin/env python3
"""Early data against a binary: what it serves of a first flight which is
whole, split, too large, cut, stalled, or replayed. Run it for the reference
and for ours and diff the two outputs.

    earlydata.py <binary> <base port> <reference directory> [case...]

Cases: plain tcp cert fragments sizes bytewise cuts replay stall. The files go
into a temporary directory. Uses the ports <base>..<base+6>.
Which log line a case leaves, and whether `Early-Data` is added, depends on how
fast the client's Finished arrives: the reference differs from itself there.
"""
import subprocess,sys,os,re,time,socket,threading,base64,resource,tempfile,shutil
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
exe=os.path.abspath(sys.argv[1]); base=int(sys.argv[2]); only=sys.argv[4:]
certs=os.path.abspath(sys.argv[3])+"/reg-tests/ssl/certs"
work=tempfile.TemporaryDirectory(); os.chdir(work.name)
shutil.copy(certs+"/common.pem","common.pem")
subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -days 100 -subj /CN=cli -keyout cli.key -out cli.pem".split(),check=True,capture_output=True)
open("h.cfg","w").write("""global
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "LOG %f %ci st=%ST ts=%ts %[capture.req.uri] early=%[ssl_fc_early_rcvd] sslerr=%[fc_err] U=%U"
    timeout connect 2s
    timeout client 3s
    timeout server 3s
frontend early
    bind 127.0.0.1:"$P1" ssl crt common.pem allow-0rtt alpn http/1.1
    default_backend b
frontend waiting
    bind 127.0.0.1:"$P2" ssl crt common.pem allow-0rtt alpn http/1.1
    http-request wait-for-handshake
    default_backend b
frontend tcp
    mode tcp
    log-format "LOG %f %ci ts=%ts %B %U sslerr=%[fc_err]"
    bind 127.0.0.1:"$P3" ssl crt common.pem allow-0rtt alpn http/1.1
    default_backend tb
frontend hrr
    bind 127.0.0.1:"$P4" ssl crt common.pem allow-0rtt alpn http/1.1 curves P-256
    default_backend b
frontend cert
    bind 127.0.0.1:"$P5" ssl crt common.pem allow-0rtt alpn http/1.1 ca-file cli.pem verify required
    http-response set-header x-cn "%[ssl_c_s_dn(cn)]"
    default_backend b
frontend noalpn
    bind 127.0.0.1:"$P6" ssl crt common.pem allow-0rtt
    default_backend b
backend b
    server s 127.0.0.1:"$PB"
backend tb
    mode tcp
    server s 127.0.0.1:"$PB"
""")
env=dict(os.environ,PB=str(base),**{f"P{i}":str(base+i) for i in range(1,7)})
seen=[]
def backend():
    l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(("127.0.0.1",base)); l.listen(64)
    def one(c):
        buf=b""
        c.settimeout(5)
        try:
            while True:
                d=c.recv(65536)
                if not d: break
                buf+=d
                while b"\r\n\r\n" in buf:
                    head,buf=buf.split(b"\r\n\r\n",1)
                    n=re.search(rb"(?i)content-length: (\d+)",head)
                    n=int(n[1]) if n else 0
                    while len(buf)<n:
                        d=c.recv(65536)
                        if not d: raise OSError
                        buf+=d
                    buf=buf[n:]
                    line=head.split(b"\r\n")[0].decode()
                    ed=b"early-data: 1" in head.lower()
                    seen.append(f"{line} ed={int(ed)} body={n}")
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
        except OSError:
            if buf: seen.append("partial %d"%len(buf))
        c.close()
    while True:
        c,_=l.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
threading.Thread(target=backend,daemon=True).start()
logs=[]
p=subprocess.Popen(["timeout","400",exe,"-db","-f","h.cfg"],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
def readlog():
    for l in p.stdout:
        l=l.decode(errors="replace").strip()
        if "LOG " in l: logs.append(re.sub(r"127.0.0.1 ","",l[l.index("LOG ")+4:]))
threading.Thread(target=readlog,daemon=True).start()
time.sleep(1)
def s_client(port,extra,req=b"",early=None,wait=True):
    args=["timeout","8","openssl","s_client","-connect",f"127.0.0.1:{port}","-ign_eof","-alpn","http/1.1"]+extra
    if early is not None:
        open(f"early{base}","wb").write(early); args+=["-early_data",f"early{base}"]
    c=subprocess.run(args,input=req,capture_output=True)
    out=(c.stdout+c.stderr).decode(errors="replace")
    st=re.findall(r"Early data was (\w+(?: \w+)?)",out)
    codes=re.findall(r"HTTP/1\.1 (\d+)",out)
    alert=re.findall(r"alert [a-z ]+(?=:)",out)
    return f"early={st[:1]} codes={codes} alerts={alert[:1]}"
def get(path,extra=""): return f"GET /{path} HTTP/1.1\r\nHost: a\r\n{extra}\r\n".encode()
bye=get("bye","Connection: close\r\n")
def session(port,extra=[]):
    f=f"sess{base}"
    if os.path.exists(f): os.remove(f)
    s_client(port,["-sess_out",f]+extra,bye)
    time.sleep(0.2)
    return f
def mark(): 
    time.sleep(0.4); del seen[:]; del logs[:]
def report(name,res):
    time.sleep(0.6)
    print(name,res,"| backend",sorted(seen),"| log",sorted(logs),flush=True)
class Relay:
    """forwards client bytes to the server as `how` says; records them"""
    def __init__(self,target,how="pass",n=0):
        self.l=socket.socket(); self.l.bind(("127.0.0.1",0)); self.l.listen(); self.port=self.l.getsockname()[1]
        self.sent=bytearray(); self.target=target; self.how=how; self.n=n
        self.t=threading.Thread(target=self.run,daemon=True); self.t.start()
    def run(self):
        c,_=self.l.accept(); u=socket.create_connection(("127.0.0.1",self.target))
        u.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        def down():
            try:
                while True:
                    d=u.recv(65536)
                    if not d: break
                    c.sendall(d)
                c.shutdown(socket.SHUT_WR)
            except OSError: pass
        t=threading.Thread(target=down,daemon=True); t.start()
        total=0
        try:
            while True:
                d=c.recv(65536)
                if not d: break
                self.sent+=d
                if self.how=="pass": u.sendall(d)
                elif self.how=="bytes":
                    for i in range(len(d)):
                        u.send(d[i:i+1])
                        if i%7==0: time.sleep(0.0005)
                else:
                    room=max(0,self.n-total); u.sendall(d[:room]); total+=len(d)
                    if total>=self.n:
                        if self.how=="cutclose": u.close(); c.close(); return
                        if self.how=="cutshut": u.shutdown(socket.SHUT_WR)
                        if self.how=="stall": time.sleep(5); break
        except OSError: pass
        try: u.shutdown(socket.SHUT_WR)
        except OSError: pass
        t.join(6); u.close(); c.close()
def bigger(f):
    pem=open(f).read(); der=base64.b64decode("".join(pem.split("\n")[1:-2]))
    assert der.count(b"\x02\x02\x3c\x00")==1
    der=der.replace(b"\x02\x02\x3c\x00",b"\x02\x02\x7f\x00")
    b=base64.encodebytes(der).decode()
    open(f,"w").write("-----BEGIN SSL SESSION PARAMETERS-----\n"+b+"-----END SSL SESSION PARAMETERS-----\n")
def post(n): return b"POST /big HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n"%n+b"x"*n
tests={}
def t(f): tests[f.__name__]=f; return f
@t
def plain():
    for port in (1,2,4,6):
        s=session(base+port); mark()
        report(f"plain{port}",s_client(base+port,["-sess_in",s],bye,early=get("a")))
@t
def tcp():
    s=session(base+3); mark()
    report("tcp",s_client(base+3,["-sess_in",s],bye,early=get("a")))
@t
def cert():
    s=session(base+5,["-cert","cli.pem","-key","cli.key"]); mark()
    report("cert-resumed",s_client(base+5,["-sess_in",s],bye,early=get("a")))
    mark(); report("cert-resumed-offering-cert",s_client(base+5,["-sess_in",s,"-cert","cli.pem","-key","cli.key"],bye,early=get("a")))
@t
def fragments():
    for size in (512,4096):
        s=session(base+1); mark()
        report(f"split{size}",s_client(base+1,["-sess_in",s,"-split_send_frag",str(size),"-max_send_frag",str(size)],bye,early=post(12000)))
@t
def sizes():
    for n in (100,8000,15200,15360-60):
        s=session(base+1); mark()
        e=post(n)
        report(f"size{len(e)}",s_client(base+1,["-sess_in",s],bye,early=e))
    for total in (15360,15361,16400,17000,20000,32000):
        for port in (1,3):
            s=session(base+port); bigger(s); mark()
            n=total-len(post(10000))+10000
            report(f"over{total}-{port}",s_client(base+port,["-sess_in",s],bye,early=post(n)))
@t
def bytewise():
    for port in (1,2,3):
        s=session(base+port); mark()
        r=Relay(base+port,"bytes")
        report(f"bytewise{port}",s_client(r.port,["-sess_in",s],bye,early=get("a")))
@t
def cuts():
    for port in (1,2,3):
        s=session(base+port)
        r=Relay(base+port); s_client(r.port,["-sess_in",s],bye,early=get("a")); time.sleep(0.5)
        full=bytes(r.sent)
        # record boundaries of the first flight
        ends=[];i=0
        while i+5<=len(full):
            i+=5+int.from_bytes(full[i+3:i+5],"big"); ends.append(i)
        for n in (ends[0],ends[1] if len(ends)>1 else 0, ends[2]-3 if len(ends)>2 else 0, ends[2] if len(ends)>2 else 0):
            for how in ("cutshut","cutclose","stall"):
                if how=="stall" and n!=ends[-2]: pass
                s=session(base+port); mark()
                c=socket.create_connection(("127.0.0.1",base+port))
                c.sendall(full[:n])  # a replayed flight, cut
                got=bytearray()
                if how=="cutshut": c.shutdown(socket.SHUT_WR)
                if how=="cutclose": time.sleep(0.2); c.close()
                else:
                    c.settimeout(5); t0=time.time()
                    try:
                        while True:
                            d=c.recv(65536)
                            if not d: break
                            got+=d
                    except OSError as e: got+=b""
                    c.close()
                kinds=[];i=0
                while i+5<=len(got): kinds.append(got[i]); i+=5+int.from_bytes(got[i+3:i+5],"big")
                report(f"cut{port}-rec{ends.index(n) if n in ends else 'part'}-{how}",f"records={kinds}")
@t
def replay():
    for port in (1,2,3,6,5):
        extra=["-cert","cli.pem","-key","cli.key"] if port==5 else []
        s=session(base+port,extra); mark()
        r=Relay(base+port); res=s_client(r.port,["-sess_in",s],bye,early=get("once")); time.sleep(0.5)
        report(f"original{port}",res)
        full=bytes(r.sent)
        i=0;ends=[]
        while i+5<=len(full): i+=5+int.from_bytes(full[i+3:i+5],"big"); ends.append(i)
        mark()
        for k in range(3):
            c=socket.create_connection(("127.0.0.1",base+port)); c.sendall(full[:ends[2]]); c.settimeout(1)
            try:
                while c.recv(65536): pass
            except OSError: pass
            c.close()
        report(f"replayed-first-flight{port}x3","")
        mark()
        c=socket.create_connection(("127.0.0.1",base+port)); c.sendall(full); c.settimeout(2)
        try:
            while c.recv(65536): pass
        except OSError: pass
        c.close()
        report(f"replayed-everything{port}","")
@t
def stall():
    for port in (1,2,3,6):
        s=session(base+port)
        r=Relay(base+port); s_client(r.port,["-sess_in",s],bye,early=get("once")); time.sleep(0.5)
        full=bytes(r.sent); i=0;ends=[]
        while i+5<=len(full): i+=5+int.from_bytes(full[i+3:i+5],"big"); ends.append(i)
        for how in ("open","close-later","garbage"):
            mark(); c=socket.create_connection(("127.0.0.1",base+port)); c.sendall(full[:ends[2]]); t0=time.time(); c.settimeout(8); got=0
            if how=="close-later": time.sleep(1); c.close()
            else:
                if how=="garbage": time.sleep(1); c.sendall(b"\x17\x03\x03\x00\x20"+b"z"*32)
                try:
                    while True:
                        d=c.recv(65536)
                        if not d: break
                        got+=len(d)
                except OSError as e: pass
                c.close()
            report(f"stall{port}-{how}",f"after={round(time.time()-t0)}s")
for name,f in tests.items():
    if not only or name in only:
        try: f()
        except Exception as e: print(name,"EXC",repr(e))
p.terminate()
