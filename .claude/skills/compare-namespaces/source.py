"""source.py <reference haproxy> <our haproxy> [case...]  (as root)
`source`, `usesrc`, `tcp-md5sig` and `tfo` on every kind of connection to a server."""
import os,subprocess,sys,time,socket,struct,threading,tempfile,shutil,re
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import lab
if os.environ.get("NETLAB")!="1":
    os.environ["NETLAB"]="1"; os.execvp("unshare",["unshare","-n",sys.executable,"-B"]+sys.argv)
lab.up()
open("/proc/sys/net/ipv4/tcp_fastopen","w").write("3")
T=tempfile.mkdtemp(prefix="source-cmp-")
BINS=[shutil.copy(b,f"{T}/h{i}") for i,b in enumerate(sys.argv[1:3])]
for b in BINS: subprocess.run(["strip",b],check=True)
seen={}
def md5key(s,ip,key):
    addr=struct.pack("=H",socket.AF_INET)+struct.pack("!H",0)+socket.inet_aton(ip)
    s.setsockopt(socket.IPPROTO_TCP,14,addr.ljust(128,b"\0")+struct.pack("=BBHi",0,0,len(key),0)+key.ljust(80,b"\0"))
def server(port,tag,key=None,keyips=("127.0.0.1",),reply=True,tfo=False,drop_first=None):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",port))
    if key:
        for ip in keyips: md5key(s,ip,key)
    if tfo: s.setsockopt(socket.IPPROTO_TCP,socket.TCP_FASTOPEN,100)
    s.listen(100)
    def one(c,a):
        c.settimeout(3)
        d=b""
        try:
            while b"\n" not in d:
                x=c.recv(4000)
                if not x: break
                d+=x
                if not reply: break
            info=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,192)
            syndata=bool(info[5]&32)  # TCPI_OPT_SYN_DATA
            seen.setdefault(tag,[]).append((a[0],a[1],d[:60],syndata))
            if d.startswith(b"OPTIONS") or d.startswith(b"GET") or d.startswith(b"POST"):
                if drop_first is not None and drop_first[0]>0:
                    drop_first[0]-=1; c.close(); return
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            else:
                time.sleep(0.5)
        except OSError: pass
        c.close()
    def acc():
        while True:
            c,a=s.accept(); threading.Thread(target=one,args=(c,a),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    return s
def cli(cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(f"{T}/m.sock"); s.sendall(cmd.encode()+b"\n"); d=b""
    while True:
        x=s.recv(65536)
        if not x: break
        d+=x
    return d.decode()
def run(b,cfg,act,wait=1.2,args=()):
    seen.clear()
    full=f"global\n    nbthread 1\n    stats socket {T}/m.sock level admin\n    log stdout format raw local1\ndefaults\n    log global\n    timeout connect 500ms\n    timeout client 3s\n    timeout server 3s\n    mode http\n"+cfg
    open(f"{T}/m.cfg","w").write(full)
    p=subprocess.Popen([b,"-f",f"{T}/m.cfg","-db",*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    time.sleep(wait)
    out=act() if act else []
    time.sleep(0.2)
    p.terminate(); o=p.communicate(timeout=5)[0].decode()
    return out,o
def ask(path=b"/",ip="127.0.0.5",method=b"GET",hdr=b"",body=b""):
    s=socket.socket(); s.bind((ip,0)); s.settimeout(5); port=s.getsockname()[1]
    s.connect(("127.0.0.1",18500))
    s.sendall(method+b" "+path+b" HTTP/1.1\r\nhost: x\r\n"+hdr+b"connection: close\r\ncontent-length: %d\r\n\r\n"%len(body)+body)
    d=b""
    while True:
        x=s.recv(1000)
        if not x: break
        d+=x
    s.close()
    return d.split(b"\r\n")[0].decode(), port
K=b"secretkey"
server(9001,"keyed",key=K,keyips=("127.0.0.1","127.0.0.9"))
server(9002,"plain")
server(9003,"tfo",tfo=True)
df=[0]
server(9004,"l7",tfo=True,drop_first=df)
server(9005,"keyed9",key=K,keyips=("127.0.0.9",))
def peers_of(tag): return sorted({(a,d.split(b"\n")[0][:20]) for a,p,d,s in seen.get(tag,[])})
def stat(px):
    rows=[l.split(",") for l in cli("show stat").splitlines() if "," in l]
    return [(r[1],dict(zip(rows[0],r)).get("status"),dict(zip(rows[0],r)).get("check_status")) for r in rows[1:] if r[0]==px and r[1] not in("BACKEND","FRONTEND")]
def checks(body,extra=""):
    def f(b):
        out,o=run(b,extra+"backend x\n    option httpchk\n    default-server check inter 300 fall 1 rise 1\n"+body,lambda:stat("x"),wait=1.5)
        return [out,{t:peers_of(t) for t in seen}]
    return f
def lineof(o):
    from collections import Counter
    return sorted(Counter(re.sub(r"\(\d+\)","(N)",re.sub(r"\d+ms","Nms",l)) for l in o.splitlines() if ("DOWN" in l or "ALERT" in l) and "haproxy.main" not in l).items())
CASES={
 "chk-md5-ok": checks("    server s 127.0.0.1:9001 tcp-md5sig secretkey\n"),
 "chk-md5-wrong": checks("    server s 127.0.0.1:9001 tcp-md5sig other\n"),
 "chk-md5-none": checks("    server s 127.0.0.1:9001\n"),
 "chk-md5-plain": checks("    server s 127.0.0.1:9002 tcp-md5sig secretkey\n"),
 "chk-md5-port": checks("    server s 127.0.0.1:9002 port 9001 tcp-md5sig secretkey\n"),
 "chk-md5-default": checks("    default-server tcp-md5sig secretkey\n    server s 127.0.0.1:9001\n"),
 "chk-src": checks("    server s 127.0.0.1:9002 source 127.0.0.9\n"),
 "chk-src-be": checks("    source 127.0.0.8\n    server s 127.0.0.1:9002\n    server t 127.0.0.1:9002 source 127.0.0.9\n"),
 "chk-src-range": checks("    server s 127.0.0.1:9002 source 127.0.0.9:21000-21010\n"),
 "chk-src-md5": checks("    server s 127.0.0.1:9005 source 127.0.0.9 tcp-md5sig secretkey\n"),
 "chk-src-bad": checks("    server s 127.0.0.1:9002 source 10.9.9.9\n"),
 "chk-usesrc-client": checks("    server s 127.0.0.1:9002 source 127.0.0.9 usesrc client\n"),
 "chk-usesrc-addr": checks("    server s 127.0.0.1:9002 source 127.0.0.9 usesrc 127.0.0.7\n"),
 "chk-usesrc-clientip": checks("    server s 127.0.0.1:9002 source 127.0.0.9 usesrc clientip\n"),
 "chk-addr": checks("    server s 10.0.0.1:1 addr 127.0.0.1 port 9001 source 127.0.0.9 tcp-md5sig secretkey\n"),
 "chk-agent": checks("    server s 127.0.0.1:9002 agent-check agent-port 9005 agent-inter 300 source 127.0.0.9 tcp-md5sig secretkey agent-send x\\n\n"),
}
def srv(body):
    def f(b):
        def act():
            return [ask()[0] for _ in range(2)]
        out,o=run(b,"frontend f\n    bind 127.0.0.1:18500\n    default_backend x\nbackend x\n"+body,act,wait=0.4)
        return [out,{t:peers_of(t) for t in seen},lineof(o)]
    return f
CASES.update({
 "srv-md5": srv("    server s 127.0.0.1:9001 tcp-md5sig secretkey\n"),
 "srv-md5-src": srv("    server s 127.0.0.1:9005 source 127.0.0.9 tcp-md5sig secretkey\n"),
 "srv-md5-h2": srv("    retries 0\n    server s 127.0.0.1:9001 tcp-md5sig wrong\n"),
})
def peers_case(line,extra="",tag="keyed"):
    def f(b):
        cfg="peers p\n    bind 127.0.0.1:18600\n    server me\n    "+line+"\nbackend t\n    stick-table type ip size 100 store gpc0 peers p\n"
        out,o=run(b,cfg,None,wait=1.5,args=("-L","me"))
        return [{t:sorted({(a,d.split(b"\n")[0][:20]) for a,p,d,s in seen.get(t,[])}) for t in seen},lineof(o)]
    return f
def ring_case(line):
    def f(b):
        cfg="ring r\n    format raw\n    maxlen 200\n    "+line+"\nfrontend f\n    bind 127.0.0.1:18500\n    log ring@r local0\n    http-request return status 200\n"
        out,o=run(b,cfg,lambda:[ask()[0]],wait=0.5)
        return [out,{t:sorted({a for a,p,d,s in seen.get(t,[])}) for t in seen},lineof(o)]
    return f
def logbe_case(line):
    def f(b):
        cfg="backend l\n    mode log\n    "+line+"\nfrontend f\n    bind 127.0.0.1:18500\n    log backend@l local0\n    http-request return status 200\n"
        out,o=run(b,cfg,lambda:[ask()[0]],wait=0.5)
        return [out,{t:sorted({a for a,p,d,s in seen.get(t,[])}) for t in seen},lineof(o)]
    return f
CASES.update({
 "peers-md5": peers_case("server other 127.0.0.1:9001 tcp-md5sig secretkey"),
 "peers-md5-wrong": peers_case("server other 127.0.0.1:9001 tcp-md5sig nope"),
 "peers-src": peers_case("server other 127.0.0.1:9002 source 127.0.0.9"),
 "peers-src-md5": peers_case("server other 127.0.0.1:9005 source 127.0.0.9 tcp-md5sig secretkey"),
 "peers-default": peers_case("default-server tcp-md5sig secretkey source 127.0.0.9\n    server other 127.0.0.1:9005"),
 "peers-usesrc": peers_case("server other 127.0.0.1:9002 source 127.0.0.9 usesrc client"),
 "peers-src-bad": peers_case("server other 127.0.0.1:9002 source 10.9.9.9"),
 "ring-md5": ring_case("server c 127.0.0.1:9001 tcp-md5sig secretkey"),
 "ring-src": ring_case("server c 127.0.0.1:9002 source 127.0.0.9"),
 "ring-src-md5": ring_case("server c 127.0.0.1:9005 source 127.0.0.9 tcp-md5sig secretkey"),
 "ring-usesrc": ring_case("server c 127.0.0.1:9002 source 127.0.0.9 usesrc client"),
 "ring-src-range": ring_case("server c 127.0.0.1:9002 source 127.0.0.9:22000-22001"),
 "logbe-md5": logbe_case("server c tcp@127.0.0.1:9001 tcp-md5sig secretkey"),
 "logbe-src": logbe_case("server c tcp@127.0.0.1:9002 source 127.0.0.9"),
 "logbe-besrc": logbe_case("source 127.0.0.8\n    server c tcp@127.0.0.1:9002"),
})
def l7(body,n=1,meth=b"GET",pl=b""):
    def f(b):
        def act():
            df[0]=n
            return [ask(method=meth,body=pl)[0]]
        out,o=run(b,"frontend f\n    bind 127.0.0.1:18500\n    default_backend x\nbackend x\n    retry-on all-retryable-errors\n    "+body+"\n",act,wait=0.4)
        return [out,[(d.split(b"\r")[0],s) for a,p,d,s in seen.get("l7",[])]]
    return f
CASES.update({
 "l7-tfo": l7("server s 127.0.0.1:9004 tfo"),
 "l7-tfo-2": l7("server s 127.0.0.1:9004 tfo",n=2),
 "l7-tfo-post": l7("server s 127.0.0.1:9004 tfo",n=1,meth=b"POST",pl=b"abc"),
 "l7-plain": l7("server s 127.0.0.1:9004",n=1),
 "l7-tfo-reuse": l7("http-reuse always\n    server s 127.0.0.1:9004 tfo",n=1),
})
CASES.update({
 "peers-usesrc-addr": peers_case("server other 127.0.0.1:9002 source 127.0.0.9 usesrc 127.0.0.7"),
 "peers-usesrc-clientip": peers_case("server other 127.0.0.1:9002 source 127.0.0.9 usesrc clientip"),
 "peers-usesrc-hdr": peers_case("server other 127.0.0.1:9002 source 127.0.0.9 usesrc hdr_ip(x)"),
 "ring-usesrc-addr": ring_case("server c 127.0.0.1:9002 source 127.0.0.9 usesrc 127.0.0.7"),
 "logbe-usesrc": logbe_case("server c tcp@127.0.0.1:9002 source 127.0.0.9 usesrc client"),
 "logbe-usesrc-addr": logbe_case("source 127.0.0.8 usesrc 127.0.0.6\n    server c tcp@127.0.0.1:9002"),
 "chk-usesrc-hdr": checks("    server s 127.0.0.1:9002 source 127.0.0.9 usesrc hdr_ip(x)\n"),
})
def addresses(): return {t:sorted({a for a,p,d,s in v}) for t,v in seen.items()}
open(f"{T}/spoe.conf","w").write("""[agent]
spoe-agent a
    messages m
    option var-prefix v
    timeout processing 500ms
    use-backend agents
spoe-message m
    args ip=src
    event on-frontend-http-request
""")
def spoe(line,fe="",extra=""):
    def f(b):
        cfg=f"frontend f\n    bind 127.0.0.1:18500\n{fe}    log-format \"%ST %ts %si %sp\"\n    filter spoe engine agent config {T}/spoe.conf\n    http-request return status 200\nbackend agents\n    mode spop\n    retries 0\n    log-format \"A %ST %ts %si %bi %rc\"\n    timeout server 500ms\n    {line}\n"
        out,o=run(b,cfg,lambda:[ask(hdr=b"x-ip: 127.0.0.77\r\n")[0]],wait=0.4)
        return [out,addresses(),sorted(l for l in o.splitlines() if re.match("(A )?\\d\\d\\d ",l) or "ALERT" in l and "main" not in l)]
    return f
def fcgi(line,extra=""):
    def f(b):
        cfg=f"fcgi-app app\n    docroot {T}\n    index index.php\nfrontend f\n    bind 127.0.0.1:18500\n    log-format \"%ST %ts %si %bi %rc %U %B\"\n    default_backend x\nbackend x\n    use-fcgi-app app\n    retries 1\n    timeout server 200ms\n    {line}\n"
        out,o=run(b,cfg,lambda:[ask(hdr=b"x-ip: 127.0.0.77\r\n")[0]],wait=0.4)
        return [out,addresses(),[re.sub(r"\(\d+\)","(N)",re.sub(r"\d+$","N",l)) for l in o.splitlines() if re.match("\\d\\d\\d ",l) or "ALERT" in l and "main" not in l]]
    return f
for use in ("", "source 127.0.0.9","source 127.0.0.9 usesrc client","source 127.0.0.9 usesrc clientip","source 127.0.0.9 usesrc 127.0.0.7","source 127.0.0.9 usesrc hdr_ip(x-ip)","tcp-md5sig secretkey","source 127.0.0.9 tcp-md5sig secretkey", "source 127.0.0.9 usesrc client tcp-md5sig secretkey"):
    port=9001 if "md5" in use else 9002
    CASES["spoe "+use]=spoe(f"server s 127.0.0.1:{port} {use}")
    CASES["fcgi "+use]=fcgi(f"server s 127.0.0.1:{port} {use} proto fcgi")
def udp(port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",port))
    def run():
        while True:
            d,a=s.recvfrom(4000); seen.setdefault("udp",[]).append((a[0],a[1],d[:1],False))
    threading.Thread(target=run,daemon=True).start()
udp(9010)
def quic(line,extra="",retries=0):
    def f(b):
        cfg=f"global\n    expose-experimental-directives\nfrontend f\n    bind 127.0.0.1:18500\n    log-format \"%ST %ts %si %bi %rc\"\n    default_backend x\nbackend x\n    retries {retries}\n    timeout connect 300ms\n    {extra}\n    server s quic4@127.0.0.1:9010 ssl verify none alpn h3 {line}\n"
        out,o=run(b,cfg,lambda:[ask(hdr=b"x-ip: 127.0.0.77\r\n")[0]],wait=0.4)
        return [out,addresses().get("udp"),[re.sub(r"\(\d+\)","(N)",l) for l in o.splitlines() if re.match("\\d\\d\\d ",l) or ("ALERT" in l or "server socket" in l or "Connect" in l or "Cannot" in l) and "main" not in l]]
    return f
for use in ("", "source 127.0.0.9","source 127.0.0.9 usesrc client","source 127.0.0.9 usesrc clientip","source 127.0.0.9 usesrc 127.0.0.7","source 127.0.0.9 usesrc hdr_ip(x-ip)","source 10.9.9.9","source 127.0.0.9:23000-23001","source 127.0.0.9 check inter 10s"):
    CASES["quic "+use]=quic(use,retries=1)
ONLY=sys.argv[3:]
differing=[]
try:
    for n,f in CASES.items():
        if ONLY and n not in ONLY: continue
        # The first connection of all asks for the TFO cookie the later ones use.
        if n=="l7-tfo": f(BINS[0])
        a=f(BINS[0]); time.sleep(0.2); b=f(BINS[1])
        print("==",n,"same" if a==b else "DIFF",flush=True)
        if a!=b: differing.append(n)
        if a!=b or os.environ.get("SHOW"): print(" R",a,"\n O",b)
finally:
    shutil.rmtree(T,ignore_errors=True)
print("differing:",differing)
