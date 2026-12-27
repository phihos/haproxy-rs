#!/usr/bin/env python3
"""What clients see around a soft stop (SIGUSR1), and when the process ends: HTTP/1, HTTP/2, TCP and TLS
connections which have sent nothing, are part way, idle or busy, without and with `hard-stop-after`.

    python3 -B softstop_clients.py <reference haproxy> <ours>        every case, both binaries
    python3 -B softstop_clients.py <haproxy> --one <case> [hard]     one of them

The `spread` cases close at a random time, and may differ by half a second.
"""
import os,sys,socket,ssl,subprocess,time,tempfile,signal,threading,shutil
from concurrent.futures import ThreadPoolExecutor
CASES="h1-nothing h1-nothing-send h1-part h1ka-nothing tcp-nothing tcp-idle tcp-idle-send h2-nothing h2-nothing-send h2-preface h2-preface-send h2-idle h2-idle-send h2-busy h2-busy-send h2ka-idle h2icr-idle-send h2auto-idle h2auto-busy h2spread-idle h2noactive-idle-send tls-nothing tls-nothing-send tls-raw tls-idle tls-h2-nothing tlsh2-idle tlsh2-busy tcpspread-idle h1spread-idle h1noactive-idle-send h1icr-idle-send".split()
if len(sys.argv)<3: sys.exit(__doc__)
if sys.argv[2]!="--one":
    def one(a):
        r=subprocess.run(["timeout","30",sys.executable,"-B",__file__,a[0],"--one",*a[1]],capture_output=True,text=True)
        return r.stdout+r.stderr[-300:]
    cases=[[c]+h for c in CASES for h in ([],["hard"])]
    # Both binaries at once: the cases mostly sleep. It takes about two minutes.
    with ThreadPoolExecutor(6) as pool:
        all=list(pool.map(one,[(b,c) for c in cases for b in sys.argv[1:3]]))
    ref,ours=all[0::2],all[1::2]
    for c,x,y in zip(cases,ref,ours):
        if x!=y: print("==",*c,"\n  ref ",x.replace("\n"," / "),"\n  ours",y.replace("\n"," / "))
    print(sum(x!=y for x,y in zip(ref,ours)),"of",len(cases),"cases differ")
    sys.exit()
binary=os.path.abspath(sys.argv[1]); case=sys.argv[3]; hard=len(sys.argv)>4; d=tempfile.mkdtemp()
def freeport():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
port,sport=freeport(),freeport()
srv=socket.socket(); srv.bind(("127.0.0.1",sport)); srv.listen(20)
def serve():
    while True:
        c,_=srv.accept()
        def h(c):
            b=b""
            try:
                while x:=c.recv(4096):
                    if case.startswith("tcp"): c.sendall(x); continue
                    b+=x
                    while b"\r\n\r\n" in b:
                        head,b=b.split(b"\r\n\r\n",1)
                        if b"/slow" in head: time.sleep(0.8)
                        c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            except OSError: pass
        threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=serve,daemon=True).start()
tls = case.startswith("tls"); h2 = "h2" in case
if tls:
    subprocess.run(f"cd {d}; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=a -keyout k -out c 2>/dev/null; cat c k > pem",shell=True,check=True)
bind = f"ssl crt {d}/pem" + (" alpn h2" if h2 else "") if tls else ("proto h2" if h2 and "auto" not in case else "")
mode = "tcp" if case.startswith("tcp") else "http"
extra = ("    hard-stop-after 1500ms\n" if hard else "")
ka = "    timeout http-keep-alive 4s\n" if "ka" in case else ""
opt = "    option idle-close-on-response\n" if "icr" in case else ""
if "spread" in case: extra += "    close-spread-time 1s\n"
if "noactive" in case: extra += "    close-spread-time infinite\n"
open(d+"/c.cfg","w").write(f"global\n{extra}defaults\n    mode {mode}\n    timeout client 3s\n    timeout server 5s\n    timeout connect 5s\n{ka}{opt}frontend f\n    bind 127.0.0.1:{port} {bind}\n    default_backend b\nbackend b\n    server s 127.0.0.1:{sport}\n")
p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(0.5)
c=socket.create_connection(("127.0.0.1",port)); c.settimeout(9)
if tls and "raw" not in case:
    ctx=ssl._create_unverified_context()
    if h2: ctx.set_alpn_protocols(["h2"])
    c=ctx.wrap_socket(c)
t0=time.time()
def now(): return int((time.time()-t0)*2+0.5)/2
def frame(t,f,s,pl=b""): return len(pl).to_bytes(3,"big")+bytes([t,f])+s.to_bytes(4,"big")+pl
PRE=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+frame(4,0,0)
def headers(stream,path): 
    return frame(1,5,stream,b"\x82\x86\x04"+bytes([len(path)])+path+b"\x01\x01x")
buf=b""
def rd(label, until=None):
    """reads until the end of a response, or of the connection"""
    global buf
    while True:
        if h2:
            while len(buf)>=9 and len(buf)>=9+int.from_bytes(buf[:3],"big"):
                n=int.from_bytes(buf[:3],"big"); t,f=buf[3],buf[4]; s=int.from_bytes(buf[5:9],"big"); pl=buf[9:9+n]; buf=buf[9+n:]
                name={0:"DATA",1:"HEADERS",3:"RST",4:"SETTINGS",6:"PING",7:"GOAWAY",8:"WU"}.get(t,str(t))
                print(label,name,f,s,pl[:8].hex() if t in (3,7) else "",now())
                if t==4 and not f&1: c.sendall(frame(4,1,0))
                if until and t==0 and f&1: return True
        try: x=c.recv(4096)
        except OSError as e: x=b""; print(label,type(e).__name__,now())
        if not x: print(label,"closed",now()); return False
        if h2: buf+=x; continue
        print(label,x.replace(b"\r\n",b"|")[:200],now())
        if until and x.endswith(until): return True
def stop():
    global t0
    p.send_signal(signal.SIGUSR1); t0=time.time()
kind=case.split("-")[1]
def request(path,stream):
    if h2: c.sendall(headers(stream,path))
    elif case.startswith("tcp"): c.sendall(b"ping"+path)
    else: c.sendall(b"GET "+path+b" HTTP/1.1\r\nhost: x\r\n\r\n")
until = True if h2 else (b"ping/a" if case.startswith("tcp") else b"ok")
try:
    if kind=="nothing" or kind=="raw":          # accepted, nothing sent
        time.sleep(0.2); stop()
        if kind!="raw" and "send" in case: time.sleep(0.3); (h2 and c.sendall(PRE)); request(b"/a",1); rd("r1",until)
        rd("end")
    elif kind=="preface":
        c.sendall(PRE); time.sleep(0.3); stop(); time.sleep(0.3)
        if "send" in case: request(b"/a",1); rd("r1",until)
        rd("end")
    elif kind=="part":
        c.sendall(b"GET /a HT"); time.sleep(0.3); stop(); time.sleep(0.3); c.sendall(b"TP/1.1\r\nhost: x\r\n\r\n"); rd("r1",until); rd("end")
    elif kind=="idle":
        if h2: c.sendall(PRE)
        request(b"/a",1); rd("r1",until); time.sleep(0.2); stop()
        if "send" in case: time.sleep(0.3); request(b"/a",3); rd("r2",until)
        rd("end")
    elif kind=="busy":
        if h2: c.sendall(PRE)
        request(b"/slow",1); time.sleep(0.2); stop(); rd("r1",True if h2 else b"ok")
        if "send" in case: request(b"/a",3); rd("r2",until)
        rd("end")
except OSError as e: print("error",type(e).__name__,now())
try: p.wait(8); print("exit",p.returncode,now())
except subprocess.TimeoutExpired: print("still running")
p.kill(); shutil.rmtree(d)
