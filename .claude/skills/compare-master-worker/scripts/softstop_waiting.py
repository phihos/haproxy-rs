#!/usr/bin/env python3
"""What becomes of connections which wait for a request or for the rest of a head as a soft stop comes, with
`close-spread-time`: what each is sent, when it is closed, the frontend's counters and the log. Some sixty cases of
what was sent, the options, `grace`, TLS, PROXY, HTTP/2, a switch from TCP, and requests answered after the stop.

    python3 -B softstop_waiting.py <reference haproxy> <ours> [case...]      SHOW=1 prints the cases which agree too

The moments are random: `window` is within it, another figure is seconds after the signal. The h2 cases, `busy*`
(whether the response says `connection: close` is drawn too) and the time of `upgrade-*` in the log may differ
between two runs of the reference.
"""
import os,sys,socket,ssl,subprocess,time,tempfile,signal,threading,shutil,re
from concurrent.futures import ThreadPoolExecutor
H=b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n"
# name: (global, defaults, bindopts, steps-before, steps-after)
S="close-spread-time 1s"
def c(g=S,d="",b="",pre=(),post=(),mode="http"): return (g,d,b,pre,post,mode)
NL="    option dontlognull\n"
CASES={
 "nothing":c(),
 "nothing-dln":c(d=NL),
 "nothing-ignp":c(d="    option http-ignore-probes\n"),
 "nothing-icr":c(d="    option idle-close-on-response\n"),
 "nothing-req":c(d="    timeout http-request 3s\n"),
 "nothing-reqshort":c(g="close-spread-time 3s",d="    timeout http-request 800ms\n"),
 "nothing-nospread":c(g=""),
 "nothing-inf":c(g="close-spread-time infinite"),
 "nothing-grace":c(g=S+"\n    grace 500ms"),
 "nothing-grace-send":c(g=S+"\n    grace 300ms",post=(0.7,b"GET /a HT")),
 "nothing-send-part":c(post=(0.05,b"GET /a HT")),
 "nothing-icr-send":c(d="    option idle-close-on-response\n",post=(0.05,b"GET /a HT")),
 "nothing-send":c(g="close-spread-time 3s",post=(0.1,H)),
 "nothing-notimeout":c(d="    timeout client 0\n"),
 "crlf":c(pre=(b"\r\n",)),
 "part":c(pre=(b"GET /a HT",)),
 "part-dln":c(d=NL,pre=(b"GET /a HT",)),
 "part-icr":c(d="    option idle-close-on-response\n",pre=(b"GET /a HT",)),
 "part-req":c(d="    timeout http-request 3s\n",pre=(b"GET /a HT",)),
 "part-ignp":c(d="    option http-ignore-probes\n",pre=(b"GET /a HT",)),
 "part-grace":c(g=S+"\n    grace 500ms",pre=(b"GET /a HT",)),
 "part-grace-more":c(g=S+"\n    grace 300ms",pre=(b"GET /a HT",),post=(0.7,b"TP/1.1\r\nho")),
 "part-nospread":c(g="",pre=(b"GET /a HT",)),
 "part-rest":c(g="close-spread-time 3s",pre=(b"GET /a HT",),post=(0.1,b"TP/1.1\r\nhost: x\r\n\r\n")),
 "part-more":c(g="close-spread-time 3s",d="    timeout http-request 1s\n",pre=(b"GET /a HT",),post=(0.1,b"TP/1.1\r\n")),
 "line-done":c(pre=(b"GET /a HTTP/1.1\r\nhost: x\r\n",)),
 "preface-part":c(pre=(b"PRI * HTTP/2.0\r\n\r\n",)),
 "preface-part1":c(pre=(b"PRI",)),
 "body-part":c(pre=(b"POST /a HTTP/1.1\r\nhost: x\r\ncontent-length: 10\r\n\r\nab",)),
 "ka-idle":c(pre=(H,"rd")),
 "ka-halfnext":c(pre=(H,"rd",b"GET /b HT")),
 "ka-halfnext-after":c(pre=(H,"rd"),post=(0.0,b"GET /b HT")),
 "ka-halfnext-icr":c(d="    option idle-close-on-response\n",pre=(H,"rd",b"GET /b HT")),
 "ka-halfnext-kato":c(d="    timeout http-keep-alive 3s\n",pre=(H,"rd",b"GET /b HT")),
 "tcp-nothing":c(mode="tcp"),
 "tls-nothing":c(b="tls"),
 "tls-part":c(b="tls",pre=(b"GET /a HT",)),
 "tls-shaking":c(b="tlsraw"),
 "tls-late":c(g="close-spread-time 3s",b="tlslate"),
 "h2-nothing":c(b="proto h2"),
 "h2-nothing-dln":c(b="proto h2",d=NL),
 "h2-halfpreface":c(b="proto h2",pre=(b"PRI * HT",)),
 "h2-preface":c(b="proto h2",pre=(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",)),
 "h2-nothing-icr":c(b="proto h2",d="    option idle-close-on-response\n"),
 "proxyhdr-part":c(b="accept-proxy",pre=(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nGET /a HT",)),
 "proxyhdr-only":c(b="accept-proxy",pre=(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n",)),
 "proxyhdr-wait":c(b="accept-proxy"),
 "upgrade-nothing":c(mode="upgrade"),
 "grace-send-late":c(g=S+"\n    grace 300ms",pre=(b"GET /a HT",),post=(0.1,b"TP")),
 "proxy-late":c(g="close-spread-time 3s",b="accept-proxy",post=(0.3,b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n")),
 "proxy-late-part":c(g="close-spread-time 3s",b="accept-proxy",post=(0.3,b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nGET /a HT")),
 "tls-late-nodata":c(g="close-spread-time 3s",b="tlslate0"),
 **{"busy%d"%i:c(g="close-spread-time 3s",pre=(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n",)) for i in range(6)},
 "busy-icr":c(g="close-spread-time 3s",d="    option idle-close-on-response\n",pre=(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n",)),
 "grace-ka":c(g=S+"\n    grace 300ms",pre=(H,"rd")),
 "grace-ka-part":c(g=S+"\n    grace 300ms",pre=(H,"rd"),post=(0.6,b"GET /b HT")),
 "upgrade-part":c(mode="upgrade",pre=(b"GET /a HT",)),
}
def freeport():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
def run(binary,name):
    g,dflt,bind,pre,post,mode=CASES[name]
    d=tempfile.mkdtemp(dir=WORK)
    port=freeport()
    srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(20); sport=srv.getsockname()[1]
    def serve():
        while True:
            try: s,_=srv.accept()
            except OSError: return
            def h(s):
                b=b""
                try:
                    while x:=s.recv(4096):
                        b+=x
                        while b"\r\n\r\n" in b:
                            hd,b=b.split(b"\r\n\r\n",1); b"/slow" in hd and time.sleep(0.8); s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                except OSError: pass
            threading.Thread(target=h,args=(s,),daemon=True).start()
    threading.Thread(target=serve,daemon=True).start()
    tls=bind.startswith("tls"); b=bind
    if tls:
        shutil.copy(PEM,d+"/pem"); b=f"ssl crt {d}/pem"
    m="tcp" if mode in("tcp","upgrade") else "http"
    up="    tcp-request content switch-mode http\n    tcp-request inspect-delay 100ms\n" if mode=="upgrade" else ""
    logfmt=("    option httplog\n" if m=="http" else "    option tcplog\n")
    cfg=f"global\n    {g}\n    log stdout format raw local0\n    stats socket {d}/sock level admin\n    stats timeout 30s\ndefaults\n    mode {m}\n    log global\n{logfmt}    timeout client 4s\n    timeout server 5s\n    timeout connect 5s\n{dflt}frontend f\n    bind 127.0.0.1:{port} {b}\n{up}    default_backend b\nbackend b\n    mode {'tcp' if mode=='tcp' else 'http'}\n    server s 127.0.0.1:{sport}\n"
    open(d+"/c.cfg","w").write(cfg)
    lf=open(d+"/log","w")
    p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=lf,stderr=lf)
    out=[]
    try:
        for _ in range(100):
            if os.path.exists(d+"/sock"): break
            time.sleep(0.05)
        cli=socket.socket(socket.AF_UNIX); cli.settimeout(3); cli.connect(d+"/sock")
        def ask(cmd):
            cli.sendall(cmd+b"\n"); r=b""
            while not r.endswith(b"\n> "):
                x=cli.recv(65536)
                if not x: break
                r+=x
            return r.decode(errors="replace")
        ask(b"prompt")
        time.sleep(0.2)
        s=socket.create_connection(("127.0.0.1",port)); s.settimeout(6)
        if bind=="tls":
            ctx=ssl._create_unverified_context(); s=ctx.wrap_socket(s)
        if bind=="tlsraw": pass
        def rd():
            r=b""
            while not r.endswith(b"ok"):
                x=s.recv(4096)
                if not x: break
                r+=x
        for x in pre:
            if x=="rd": rd()
            else: s.sendall(x); time.sleep(0.05)
        time.sleep(0.25)
        t0=time.time(); p.send_signal(signal.SIGUSR1)
        if bind.startswith("tlslate"):
            time.sleep(0.2); ctx=ssl._create_unverified_context(); s=ctx.wrap_socket(s)
            if bind=="tlslate": s.sendall(b"GET /a HT")
        if post:
            time.sleep(post[0]); s.sendall(post[1])
        got=b""; end="closed"
        try:
            while True:
                x=s.recv(4096)
                if not x: break
                got+=x
                if got.endswith(b"ok"): 
                    out.append("reply "+repr(got[:60])); got=b""
        except socket.timeout: end="timeout"
        except OSError as e: end=type(e).__name__
        t=time.time()-t0
        win=float(re.search(r"(\d+)s",g).group(1)) if g and "inf" not in g else 1.0
        gr=re.search(r"grace (\d+)ms",g); gr=int(gr.group(1))/1000 if gr else 0
        when="window" if t<=win+gr+0.15 else ("at %.1fs"%t)
        if "proto h2" in bind: got=got[:40]+b"..." if len(got)>40 else got
        got=re.sub(rb"date: [^\r]*",b"date",got)
        out.append(f"got {got!r}")
        out.append(f"{end} {when}")
        try:
            st=ask(b"show stat f 1 -1")
            for line in st.splitlines():
                if line.startswith("f,FRONTEND"):
                    hdr=ask(b"show stat f 1 -1").splitlines()[0].lstrip("# ").split(",")
                    v=dict(zip(hdr,line.split(",")))
                    out.append("stat "+" ".join(f"{k}={v.get(k)}" for k in "stot ereq req_tot hrsp_4xx hrsp_5xx eint cli_abrt bin bout conn_tot".split()))
        except OSError as e: out.append("cli "+type(e).__name__)
        cli.close(); s.close()
        try: p.wait(7); out.append(f"exit {p.returncode}")
        except subprocess.TimeoutExpired: out.append("still running")
    except Exception as e: out.append(f"script error {e!r}")
    finally:
        p.kill(); p.wait(); srv.close()
    log=open(d+"/log").read()
    log=log.replace(d,"D")
    log=re.sub(r":\d{4,5} ",":P ",log); log=re.sub(r"\[\d\d/\w+/\d{4}:[\d:.]+\]","[date]",log)
    log=re.sub(r"\(\d+\)","(pid)",log)
    log=re.sub(r"[-+]?\d+/[-+]?\d+/[-+]?\d+/[-+]?\d+/\+?\d+ ","Ta ",log)
    log=re.sub(r" \d+/\d+/\+?\d+ "," T ",log)
    out.append("log "+" | ".join(l for l in log.splitlines() if "NOTICE" not in l and "WARNING" not in l and "missing timeouts" not in l and not l.startswith(" |")))
    shutil.rmtree(d)
    return "\n".join(out)
WORK=tempfile.mkdtemp(prefix="softstop-")
PEM=WORK+"/pem"
subprocess.run(f"cd {WORK}; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=a -keyout k -out c 2>/dev/null; cat c k > pem",shell=True,check=True)
names=sys.argv[3:] or list(CASES)
with ThreadPoolExecutor(8) as pool:
    res=list(pool.map(lambda a:run(*a),[(b,n) for n in names for b in sys.argv[1:3]]))
n_diff=0
for n,x,y in zip(names,res[::2],res[1::2]):
    if x!=y:
        n_diff+=1; print("==",n); print("  ref ",x.replace("\n","\n       ")); print("  ours",y.replace("\n","\n       "))
    elif os.environ.get("SHOW"): print("== same",n,"\n  ",x.replace("\n","\n   "))
print(n_diff,"of",len(names),"differ")
shutil.rmtree(WORK)
