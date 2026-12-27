#!/usr/bin/env python3
"""`set-fc-tos`, `set-bc-tos`, the marks and what a pooled server connection carries, compared with the
reference: the TOS byte of every packet on `lo` (a raw socket, needs root) and the `setsockopt` calls
(`strace`). `OURS=` names our binary. The differences left are lines which say DIFF, and the two lists."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import OURS, REF, free_port

import socket, subprocess, sys, threading, time, struct, re, os
CFG="""
global
 nbthread 1
defaults
 mode http
 timeout client 2s
 timeout server 2s
 timeout connect 1s
listen li
 bind 127.0.0.1:{fe}
 http-request set-fc-tos 40 if {{ path /fc }}
 http-request set-tos req.hdr(x-ctos),add(0) if {{ req.hdr(x-ctos) -m found }}
 http-request set-mark 5 if {{ path /fc }}
 http-request set-fc-mark str(77) if {{ path /fc }}
 http-request set-bc-tos req.hdr(x-tos),add(0) if {{ req.hdr(x-tos) -m found }}
 http-request set-bc-mark req.hdr(x-mark),add(0) if {{ req.hdr(x-mark) -m found }}
 http-response set-fc-tos 48 if {{ capture.req.uri /res }}
 server s1 127.0.0.1:{s1}
 http-reuse always
listen tcp
 mode tcp
 bind 127.0.0.1:{fet}
 tcp-request connection set-fc-tos 64
 tcp-request connection set-fc-mark 9
 tcp-request content set-bc-tos 72
 tcp-request content set-bc-mark 11
 tcp-request inspect-delay 100ms
 server s1 127.0.0.1:{s1}
"""
def run(prog):
    srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(50); s1=srv.getsockname()[1]
    conns=[]
    def serve(c,n):
        buf=b""
        while True:
            d=c.recv(65536)
            if not d: return
            buf+=d
            while b"\r\n\r\n" in buf:
                _,buf=buf.split(b"\r\n\r\n",1)
                body=b"c%d"%n
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"%len(body)+body)
    def acc():
        n=0
        while True:
            c,a=srv.accept(); n+=1; conns.append(a[1]); threading.Thread(target=serve,args=(c,n),daemon=True).start()
    threading.Thread(target=acc,daemon=True).start()
    fe,fet=free_port(),free_port()
    open(f"{os.getpid()}.cfg","w").write(CFG.format(fe=fe,fet=fet,s1=s1))
    sniff=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)); sniff.bind(("lo",0))
    tos={}
    def cap():
        while True:
            p,addr=sniff.recvfrom(65535)
            if addr[2]==4: continue  # outgoing copy
            ip=p[14:]; ihl=(ip[0]&15)*4
            if ip[9]!=6: continue
            sp,dp=struct.unpack("!HH",ip[ihl:ihl+4])
            if len(ip)-ihl-(ip[ihl+12]>>4)*4<=0: continue
            tos.setdefault((sp,dp),[]).append(ip[1])
    threading.Thread(target=cap,daemon=True).start()
    log=f"{os.getpid()}.strace"
    p=subprocess.Popen(["strace","-f","-o",log,"-e","trace=setsockopt",prog,"-db","-f",f"{os.getpid()}.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    out=[]
    try:
        time.sleep(0.8)
        def req(path,hdrs=b"",port=fe):
            c=socket.create_connection(("127.0.0.1",port)); c.settimeout(1)
            c.sendall(b"GET "+path+b" HTTP/1.1\r\nHost: a\r\n"+hdrs+b"\r\n")
            d=c.recv(65536); me=c.getsockname()[1]; time.sleep(0.15); c.close(); time.sleep(0.1)
            body=d.split(b"\r\n\r\n",1)[-1]
            seen=sorted(set(tos.get((port,me),[])))
            out.append((path, hdrs, body, "client", seen))
            if body[:1]==b"c":
                sport=conns[int(body[1:])-1]
                out.append((path, "server", sorted(set(tos.get((sport,s1),[])))))
                tos.pop((sport,s1),None)
        req(b"/plain"); req(b"/fc"); req(b"/x",b"x-ctos: 8\r\n"); req(b"/res"); req(b"/after")
        req(b"/a",b"x-tos: 16\r\n"); req(b"/b",b"x-tos: 32\r\n"); req(b"/c",b""); req(b"/d",b"x-tos: 16\r\n")
        req(b"/e",b"x-mark: 3\r\n"); req(b"/f",b"x-mark: 3\r\n"); req(b"/g",b"x-mark: 4\r\n")
        req(b"/tcp",port=fet)
    finally:
        os.killpg(p.pid,15); p.wait()
    marks=[re.sub(r"^\d+\s+setsockopt\(\d+, ","",l).strip() for l in open(log) if "SO_MARK" in l or "IP_TOS" in l]
    return out, marks
REF, OURS = map(os.path.abspath, (REF, OURS))
os.chdir(tempfile.mkdtemp())
a=run(REF); b=run(OURS)
for x,y in zip(a[0],b[0]):
    print("same" if x==y else "DIFF", x, "" if x==y else y)
print("ref ", a[1]); print("ours", b[1])
