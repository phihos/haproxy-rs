#!/usr/bin/env python3
"""Answers in pieces from a QUIC server and to the internal HTTP client, through
the reference and ours side by side.

    python3 -B pieces_quic_httpclient.py [binary of ours]      # 30 s

A scripted HTTP/1 server sends heads, bodies and interim responses with pauses
(longer and shorter than `timeout server 2s`). For QUIC the reference is the
server both proxies connect to, a gateway in front of the script; for the HTTP
client a Lua task per case fetches from the script, with `timeout=2000` and
without. Status, sizes, times (within 0.4 s) and log lines are compared.
"""
import difflib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

REF = os.environ.get("REF", "/home/user/upstream/ref/haproxy")
OURS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "target/debug/haproxy")
os.chdir(tempfile.mkdtemp(prefix="pieces-"))
subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 "
               "-keyout k -out c -subj /CN=localhost 2>/dev/null && cat c k > cert.pem", shell=True, check=True)
H=b"HTTP/1.1 200 OK\r\n"
CASES={
 "silent":([b""],1),
 "head-late15":([b"",H+b"content-length: 2\r\n\r\nok"],1.5),
 "head-late3":([b"",H+b"content-length: 2\r\n\r\nok"],3),
 "body-bytes":([H+b"content-length: 8\r\n\r\n"]+[b"x"]*8,0.7),
 "body-stall":([H+b"content-length: 8\r\n\r\nx",b"x"],2.5),
 "interim":([b"HTTP/1.1 102 P\r\n\r\n"]*4+[H+b"content-length: 2\r\n\r\nok"],1.2),
 "chunks":([H+b"transfer-encoding: chunked\r\n\r\n"]+[b"1\r\nx\r\n"]*6+[b"0\r\n\r\n"],0.9),
 "trailers":([H+b"transfer-encoding: chunked\r\n\r\n1\r\nx\r\n",b"0\r\nt: 1\r\n\r\n"],1.5),
 "close-early":([H+b"content-length: 8\r\n\r\nx",None],0.5),
 "upload-silent":([b""],1),
 "upload-then-head":([H,b"x: 1\r\n",b"x: 1\r\n",b"content-length: 0\r\n\r\n"],0.5),
}
def origin():
    s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(100)
    def one(c):
        try:
            buf=b""
            while b"\r\n\r\n" not in buf:
                d=c.recv(9999)
                if not d: return
                buf+=d
            name=buf.split()[1].decode()[1:]
            if name=="upload-then-head":
                while b"0\r\n\r\n" not in buf:
                    d=c.recv(9999)
                    if not d: return
                    buf+=d
            parts,pause=CASES[name]
            for i,p in enumerate(parts):
                if i: time.sleep(pause)
                if p is None: c.close(); return
                if p: c.sendall(p)
            while c.recv(999): pass
        except OSError: pass
        c.close()
    def loop():
        while True:
            c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
    return s.getsockname()[1]
def port(kind=socket.SOCK_STREAM):
    s=socket.socket(socket.AF_INET,kind); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
print("== QUIC server")
op=origin(); qp=port(socket.SOCK_DGRAM)
open("gw.cfg","w").write(f"""global
    stats socket {os.getcwd()}/gwsock
defaults
    mode http
    timeout connect 3s
    timeout client 20s
    timeout server 20s
frontend gw
    bind quic4@127.0.0.1:{qp} ssl crt {os.getcwd()}/cert.pem alpn h3
    default_backend b
backend b
    server o 127.0.0.1:{op}
""")
gw=subprocess.Popen([REF,"-db","-f","gw.cfg"],stdout=subprocess.DEVNULL,stderr=open("gw.err","w"))
def run(binary,tag):
    p=port()
    open(tag+".cfg","w").write(f"""global
    log stdout format raw local0
    expose-experimental-directives
defaults
    mode http
    log global
    log-format "%HP %ST %TR/%Tw/%Tc/%Tr/%Ta %tsc %B"
    timeout connect 1s
    timeout client 9s
    timeout server 2s
listen l
    bind 127.0.0.1:{p}
    server s quic4@127.0.0.1:{qp} ssl verify none alpn h3 sni str(localhost)
""")
    log=open(tag+".log","w")
    pr=subprocess.Popen([binary,"-db","-f",tag+".cfg"],stdout=log,stderr=subprocess.STDOUT)
    time.sleep(0.8)
    out={}
    def client(name):
        start=time.time(); got=b""
        c=socket.create_connection(("127.0.0.1",p))
        if name.startswith("upload"):
            c.sendall(b"POST /"+name.encode()+b" HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n")
            def up():
                try:
                    for i in range(5): time.sleep(0.7); c.sendall(b"1\r\nx\r\n")
                    time.sleep(0.7); c.sendall(b"0\r\n\r\n")
                except OSError: pass
            threading.Thread(target=up,daemon=True).start()
        else: c.sendall(b"GET /"+name.encode()+b" HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        c.settimeout(12); times=[]
        try:
            while True:
                d=c.recv(65536)
                if not d: break
                got+=d; times.append(time.time()-start)
        except OSError: pass
        times.append(time.time()-start)
        out[name]=(got[9:12].decode(),len(got),round(times[0],1),round(times[-1],1))
    ts=[threading.Thread(target=client,args=(n,)) for n in CASES]
    for t in ts: t.start()
    for t in ts: t.join()
    time.sleep(0.5); pr.kill(); pr.wait()
    logs={}
    for l in open(tag+".log"):
        w=l.split()
        if len(w)==5 and w[0].startswith("/"): logs[w[0][1:]]=w[1:]
    return {n:(out.get(n),logs.get(n)) for n in CASES}
res={}
time.sleep(0.6)
ts=[threading.Thread(target=lambda b=b,t=t: res.__setitem__(t,run(b,t))) for b,t in ((REF,"ref"),(OURS,"ours"))]
for t in ts: t.start()
for t in ts: t.join()
gw.kill(); gw.wait()
for n in CASES:
    a,b=res["ref"][n],res["ours"][n]
    def same(a,b):
        if not a[0] or not b[0] or a[0][:2]!=b[0][:2] or abs(a[0][2]-b[0][2])>0.4 or abs(a[0][3]-b[0][3])>0.4: return False
        if not a[1] or not b[1]: return a[1]==b[1]
        return a[1][0]==b[1][0] and a[1][2]==b[1][2] and abs(int(a[1][1].split('/')[-1])-int(b[1][1].split('/')[-1]))<400
    print("same " if same(a,b) else "DIFF ", n, a, b if not same(a,b) else "")


print("== HTTP client")
names=[n for n in CASES if not n.startswith("upload")]
op=origin()
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
lua=""
for n in names:
    for t in ("2000","0"):
        lua+=f"""core.register_task(function()
  local t0 = core.now()
  local r = core.httpclient():get{{url="http://127.0.0.1:{op}/{n}"{', timeout='+t if t!='0' else ''}}}
  local t1 = core.now()
  local ms = (t1.sec - t0.sec)*1000 + (t1.usec - t0.usec)//1000
  if r then core.Info(string.format("R {n} {t} %d %d %s %d", r.status, #r.body, r.reason, ms))
  else core.Info(string.format("R {n} {t} nil %d", ms)) end
end)
"""
open("hc.lua","w").write(lua)
def run(b,tag,out):
    p=port()
    open(tag+".cfg","w").write(f"""global
    log stdout format raw local0
    lua-load hc.lua
defaults
    mode http
    log global
    timeout connect 1s
    timeout client 9s
    timeout server 2s
listen l
    bind 127.0.0.1:{p}
""")
    log=open(tag+".log","w")
    pr=subprocess.Popen([b,"-db","-f",tag+".cfg"],stdout=log,stderr=subprocess.STDOUT)
    time.sleep(12); pr.kill(); pr.wait()
    for l in open(tag+".log"):
        m=re.search(r"R (\S+) (\S+) (.*) (\d+)$",l.strip())
        if m: out[m[1],m[2]]=(m[3],int(m[4]))
    out["lines"]=[re.sub(r".*?(<\S+>)? *","",l.strip(),count=0)[:0] for l in []]
    out["http"]=sorted(re.sub(r"^.*? <HTTPCLIENT> -/- ", "", l.strip()) for l in open(tag+".log") if "HTTPCLIENT" in l)
a,b={},{}
ts=[threading.Thread(target=run,args=(REF,"ref",a)),threading.Thread(target=run,args=(OURS,"ours",b))]
for t in ts:t.start()
for t in ts:t.join()
for n in names:
    for t in ("2000","0"):
        x,y=a.get((n,t)),b.get((n,t))
        eq = (x is None and y is None) or (x and y and x[0]==y[0] and abs(x[1]-y[1])<400)
        print("same" if eq else "DIFF", n,t,x,"" if eq else y)
print(len(a["http"]),len(b["http"]))
def norm(l): return re.sub(r"\d+/\d+/\d+/-?\d+/\d+","T",l)
import difflib
print("\n".join(list(difflib.unified_diff(sorted(map(norm,a["http"])),sorted(map(norm,b["http"])),lineterm="",n=0))[:40]))

shutil.rmtree(os.getcwd())
