#!/usr/bin/env python3
"""The processor time one request costs a haproxy, which a busy machine
disturbs far less than requests a second do.

    python3 -B reqcost.py <haproxy binary> keep|close

A frontend passes each request to a server which is a second frontend of the
same process, so the number covers both sides. `keep` pipelines on two
connections, `close` makes one connection per request. Run the binaries to be
compared in turn, three times each."""

import multiprocessing as mp
import os
import socket
import subprocess
import sys
import tempfile
import time


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    number = s.getsockname()[1]
    s.close()
    return number


def client(p, n, pipe, close, q):
    got=0
    req=b"GET /x HTTP/1.1\r\nhost: a\r\n" + (b"connection: close\r\n" if close else b"") + b"\r\n"
    if close:
        for _ in range(n):
            s=socket.create_connection(("127.0.0.1",p)); s.sendall(req)
            while s.recv(65536): pass
            s.close(); got+=1
    else:
        s=socket.create_connection(("127.0.0.1",p))
        while got<n:
            s.sendall(req*pipe); c=0; rest=b""
            while c<pipe:
                d=rest+s.recv(65536); c+=d.count(b"HTTP/1.1 200"); rest=d[-11:]
            got+=pipe
    q.put(got)
def cpu(pid):
    f=open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split()
    return (int(f[11])+int(f[12]))/os.sysconf("SC_CLK_TCK")
def main(binary, mode):
    fe,be=port(),port(); d=tempfile.mkdtemp()
    open(d+"/c.cfg","w").write(f"""
global
    nbthread 2
    stats socket {d}/s level admin
defaults
    mode http
    timeout client 30s
    timeout server 30s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:{fe}
    default_backend be
backend be
    server s1 127.0.0.1:{be}
frontend origin
    bind 127.0.0.1:{be}
    http-request return status 200 content-type text/plain string hello
""")
    p=subprocess.Popen([binary,"-f",d+"/c.cfg","-db"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        close = mode=="close"
        n, pipe = (1500,1) if close else (30000,20)
        q=mp.Queue(); c0=cpu(p.pid); t=time.time()
        ps=[mp.Process(target=client,args=(fe,n,pipe,close,q)) for _ in range(2 if not close else 4)]
        for x in ps: x.start()
        total=sum(q.get(timeout=120) for _ in ps)
        for x in ps: x.join()
        dt=time.time()-t; used=cpu(p.pid)-c0
        print(f"{os.path.basename(binary)} {mode} requests={total} req/s={total/dt:.0f} cpu_us/req={used*1e6/total:.1f}",flush=True)
    finally:
        p.kill(); p.wait()
if __name__=="__main__": main(sys.argv[1], sys.argv[2])
