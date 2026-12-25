#!/usr/bin/env python3
"""`silent-drop` in every rule set, with and without `rst-ttl`: what the client sees and the flags and TTL of
the packets the proxy sends (a raw socket on `lo`, needs root)."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import OURS, REF, free_port

import socket, subprocess, struct, threading, time, sys, os
CFG="""
defaults
 mode http
 timeout client 2s
 timeout server 2s
 timeout connect 1s
listen li
 bind 127.0.0.1:{fe}
 http-request silent-drop if {{ path /drop }}
 http-request silent-drop rst-ttl 7 if {{ path /ttl }}
 http-response silent-drop if {{ capture.req.uri /rdrop }}
 http-response silent-drop rst-ttl 9 if {{ capture.req.uri /rttl }}
 http-response set-header x %[capture.req.uri]
 server s1 127.0.0.1:{s1}
listen tcp
 mode tcp
 bind 127.0.0.1:{fet}
 tcp-request inspect-delay 200ms
 tcp-request connection silent-drop if {{ src 127.0.0.2 }}
 tcp-request connection silent-drop rst-ttl 3 if {{ src 127.0.0.3 }}
 tcp-request session silent-drop if {{ src 127.0.0.4 }}
 tcp-request content silent-drop if {{ req.payload(0,3) -m str DRP }}
 tcp-request content silent-drop rst-ttl 5 if {{ req.payload(0,3) -m str TTL }}
 tcp-response content silent-drop if {{ res.payload(0,0) -m found }} {{ src 127.0.0.5 }}
 server s1 127.0.0.1:{s1}
"""
def run(prog):
    srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(50); s1=srv.getsockname()[1]
    def serve(c):
        while True:
            try: d=c.recv(65536)
            except OSError: return
            if not d: return
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    def acc():
        while True:
            c,a=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    fe,fet=free_port(),free_port()
    open(f"{os.getpid()}.cfg","w").write(CFG.format(fe=fe,fet=fet,s1=s1))
    sniff=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)); sniff.bind(("lo",0)); sniff.settimeout(0.2)
    pk={}; stop=[]
    def cap():
        while not stop:
            try: p,addr=sniff.recvfrom(65535)
            except OSError: continue
            if addr[2]==4: continue
            ip=p[14:]; ihl=(ip[0]&15)*4
            if ip[9]!=6: continue
            sp,dp=struct.unpack("!HH",ip[ihl:ihl+4]); fl=ip[ihl+13]; data=len(ip)-ihl-(ip[ihl+12]>>4)*4
            if sp in (fe,fet):
                pk.setdefault(dp,[]).append(("".join(n for b,n in ((1,"F"),(2,"S"),(4,"R"),(8,"P"),(16,".")) if fl&b), ip[8], data))
    t=threading.Thread(target=cap); t.start()
    p=subprocess.Popen([prog,"-db","-f",f"{os.getpid()}.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    out=[]
    try:
        time.sleep(0.6)
        def one(name,port,payload,src="127.0.0.1",more=False):
            c=socket.socket(); c.bind((src,0)); c.settimeout(0.6)
            me=c.getsockname()[1]
            try:
                c.connect(("127.0.0.1",port))
                if payload: c.sendall(payload)
                try: d=c.recv(1000); r="eof" if not d else "data %d"%len(d)
                except socket.timeout: r="silence"
                except OSError as e: r="reset"
                if more:
                    try:
                        c.sendall(b"more")
                        d=c.recv(1000); r+=" / eof" if not d else " / data"
                    except socket.timeout: r+=" / silence"
                    except OSError: r+=" / reset"
            except OSError as e: r="err %s"%e
            time.sleep(0.2)
            seen=pk.get(me,[])
            out.append((name,r,[x for x in seen if x[0]!="." ]))
            s=c; s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0)); s.close()
        g=lambda p: b"GET "+p+b" HTTP/1.1\r\nHost: a\r\n\r\n"
        for n in (b"/drop",b"/ttl",b"/rdrop",b"/rttl"):
            one(n.decode(),fe,g(n),more=True)
        for src in ("127.0.0.2","127.0.0.3","127.0.0.4"):
            one("tcp "+src,fet,b"hello",src)
        one("content",fet,b"DRPxx",more=True); one("content-ttl",fet,b"TTLxx",more=True)
        one("response",fet,b"GET / HTTP/1.1\r\n\r\n","127.0.0.5",more=True)
    finally:
        p.terminate(); p.wait(); stop.append(1); t.join()
    return out
REF, OURS = map(os.path.abspath, (REF, OURS))
os.chdir(tempfile.mkdtemp())
a=run(REF); b=run(OURS)
for x,y in zip(a,b):
    print("same" if x==y else "DIFF"); print("  ref ",x); 
    if x!=y: print("  ours",y)
