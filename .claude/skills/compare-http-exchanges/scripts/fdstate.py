#!/usr/bin/env python3
"""`fd.state` of `show sess all` and `st=` of `show fd`, per way a request came: at once, late, split, on a kept
connection, pipelined, in the clear, over TLS and HTTP/2, `mode tcp`, idle and with a response nobody reads.

    fdstate.py BINARY        # one line per case and connection; diff the reference's run and ours
"""
import os,socket,subprocess,sys,time,re,threading,tempfile,ssl
BIN=sys.argv[1]; D=tempfile.mkdtemp(prefix="fdstate-")
def free():
    while True:
        p=20000+int.from_bytes(os.urandom(2),'big')%12000
        s=socket.socket()
        try: s.bind(("127.0.0.1",p)); s.close(); return p
        except OSError: pass
hp,tp,sp,tlsp=free(),free(),free(),free()
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(("127.0.0.1",sp)); srv.listen(100)
conns=[]
def serve(c):
  try: serve1(c)
  except OSError: pass
def serve1(c):
    b=b""
    while True:
        try: d=c.recv(65536)
        except OSError: return
        if not d: return
        b+=d
        while b"\r\n\r\n" in b:
            head,b=b.split(b"\r\n\r\n",1)
            if b"/hold" in head: time.sleep(1.0)
            if b"/big" in head:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 40000000\r\n\r\n"+b"x"*40000000); continue
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
pem=os.path.join(D,"c.pem")
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout {D}/k -out {D}/c -subj /CN=x -days 1 2>/dev/null; cat {D}/c {D}/k > {pem}",shell=True,check=True)
cfg=f"""global
 nbthread 1
 stats socket {D}/s level admin
defaults
 mode http
 timeout client 20s
 timeout server 20s
 timeout connect 5s
frontend h
 bind 127.0.0.1:{hp}
 bind 127.0.0.1:{tlsp} ssl crt {pem} alpn h2,http/1.1
 default_backend b
listen t
 mode tcp
 bind 127.0.0.1:{tp}
 server s 127.0.0.1:{sp}
backend b
 server s 127.0.0.1:{sp}
"""
open(D+"/c.cfg","w").write(cfg)
p=subprocess.Popen([BIN,"-db","-f",D+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def cli(cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(D+"/s"); s.sendall((cmd+"\n").encode()); o=b""
    while True:
        d=s.recv(65536)
        if not d: break
        o+=d
    return o.decode("latin1")
def states(label,port):
    o=cli("show sess all"); 
    for block in re.split(r"\n(?=0x)",o):
        if "frontend=h" in block or "frontend=t" in block:
            r=re.findall(r"(co\d)=.*?\n\s+flags=(0x\w+) fd=\S+ fd.state=(\w+)",block)
            print(label, " ".join(f"{n}:{s}" for n,f,s in r))
    o=cli("show fd")
    for l in o.splitlines():
        if "fe=h" in l or "fe=t" in l or "back=1" in l:
            if "l.st" in l: continue
            m=re.search(r"st=(0x\w+\(.*?\))",l); print(label,"  fd",("back" if "back=1" in l else "front"),m.group(1) if m else l)
try:
    for i in range(100):
        try: socket.create_connection(("127.0.0.1",hp),0.2).close(); break
        except OSError: time.sleep(0.05)
    time.sleep(0.2)
    REQ=b"GET /hold HTTP/1.1\r\nHost: a\r\n\r\n"
    QUICK=b"GET /q HTTP/1.1\r\nHost: a\r\n\r\n"
    def run(label,port,steps,tls=None,wait=0.4):
        s=socket.create_connection(("127.0.0.1",port),3)
        if tls:
            x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=ssl.CERT_NONE; x.set_alpn_protocols(tls)
            s=x.wrap_socket(s)
        for st in steps:
            if isinstance(st,float): time.sleep(st)
            elif st=="read": s.recv(65536)
            else: s.sendall(st)
        time.sleep(wait); states(label,port); s.close(); time.sleep(1.2)
    for port,n in ((hp,"http"),(tp,"tcp")):
        run(n+" now",port,[REQ])
        run(n+" late",port,[0.2,REQ])
        run(n+" split",port,[REQ[:10],0.2,REQ[10:]])
        run(n+" kept",port,[QUICK,"read",0.2,REQ])
        run(n+" kept-now",port,[QUICK,"read",REQ])
        run(n+" pipe",port,[QUICK+REQ])
    run("tls now",tlsp,[REQ],tls=["http/1.1"])
    run("tls late",tlsp,[0.2,REQ],tls=["http/1.1"])
    pre=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    hdr=b"\x82\x86\x04\x05/hold\x41\x01a"; fr=len(hdr).to_bytes(3,'big')+b"\x01\x05\x00\x00\x00\x01"+hdr
    BIG=b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n"
    run("bigunread now",hp,[BIG],wait=1.0)
    run("bigunread late",hp,[0.2,BIG],wait=1.0)
    run("bigunread tcp late",tp,[0.2,BIG],wait=1.0)
    run("bighalf",hp,[0.2,BIG,0.3,"read","read",0.3],wait=1.0)
    run("upload",hp,[b"POST /hold HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n",0.2,b"01234",0.2],wait=0.3)
    run("upload full",hp,[b"POST /hold HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n",0.2,b"0123456789"],wait=0.3)
    Q=b"GET /q HTTP/1.1\r\nHost: a\r\n\r\n"
    run("idle silent",hp,[])
    run("idle part",hp,[b"GET / HT"])
    run("idle after",hp,[Q,"read"])
    run("idle after late",hp,[0.2,Q,"read"])
    run("idle tcp silent",tp,[])
    run("idle tcp done",tp,[Q,"read"])
    run("idle tls",tlsp,[Q,"read"],tls=["http/1.1"])
    run("idle h2",tlsp,[b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"],tls=["h2"])
    run("h2 now",tlsp,[pre+fr],tls=["h2"])
    run("h2 late",tlsp,[pre,0.2,fr],tls=["h2"])
    run("http halfclosed-late",hp,[0.2,REQ])
finally:
    p.kill(); p.wait()
    subprocess.run(["rm","-rf",D])
