#!/usr/bin/env python3
"""An HTTP/2 server which sends its response and closes in one go, so that the
proxy's WINDOW_UPDATEs meet a closed socket: how many bytes reach the client?

    python3 -B h2bclose.py BINARY close|fin ROUNDS [BODY]
    J=32 ...    that many clients at once (4)
    TLS=1 ...   to the server over TLS with `alpn h2`

`close` closes with the request's rest unread, which may reset the connection:
data is then lost in the reference too, so compare the counts of both. `fin`
shuts its side down and closes later: every byte must arrive.
"""
import collections
import os
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
threading.stack_size(1<<18)
binary, mode, rounds = sys.argv[1], sys.argv[2], int(sys.argv[3])
size = int(sys.argv[4]) if len(sys.argv) > 4 else 40010
def frame(t,f,s,p=b''): return struct.pack('>I',len(p))[1:]+bytes([t,f])+struct.pack('>I',s)+p
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
ls=socket.socket(); ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); ls.bind(('127.0.0.1',0)); ls.listen(64)
TLS=os.environ.get('TLS')
if TLS:
    import ssl
    pem=tempfile.mkdtemp()+'/pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=a','-keyout',pem,'-out',pem+'.crt'],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(pem+'.crt',pem); ctx.set_alpn_protocols(['h2'])
def serve(c):
    try:
        if TLS:
            c=ctx.wrap_socket(c,server_side=True)
        buf=b''
        need=24
        while True:
            d=c.recv(65536)
            if not d: break
            buf+=d
            i=24; got=None
            while len(buf)>=i+9:
                n=int.from_bytes(buf[i:i+3],'big')
                if len(buf)<i+9+n: break
                if buf[i+3]==1: got=int.from_bytes(buf[i+5:i+9],'big')
                i+=9+n
            if got: break
        hdr=b'\x88\x0f\x0d\x06100000'
        out=frame(4,0,0)+frame(4,1,0)+frame(1,4,got,hdr)
        left=size
        while left:
            n=min(left,16000); left-=n
            out+=frame(0,0,got,b'x'*n)
        c.sendall(out)
        if mode=='fin':
            c.shutdown(socket.SHUT_WR); time.sleep(0.3)
    except OSError: pass
    c.close()
def accept():
    while True:
        c,_=ls.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=accept,daemon=True).start()
port=free()
cfg=f"""global
  nbthread 4
defaults
  mode http
  timeout connect 3s
  timeout client 3s
  timeout server 3s
listen l
  bind 127.0.0.1:{port}
  server s 127.0.0.1:{ls.getsockname()[1]} {'ssl verify none alpn h2' if TLS else 'proto h2'}
"""
f=tempfile.NamedTemporaryFile('w',suffix='.cfg',delete=False); f.write(cfg); f.close()
p=subprocess.Popen([binary,'-db','-f',f.name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
res=collections.Counter()
lock=threading.Lock()
def one(_):
    try:
        c=socket.create_connection(('127.0.0.1',port),timeout=5)
        c.sendall(b'GET / HTTP/1.1\r\nhost: a\r\n\r\n')
        b=b''
        while True:
            d=c.recv(65536)
            if not d: break
            b+=d
        c.close()
        i=b.find(b'\r\n\r\n')
        k=(b[:12], len(b)-i-4 if i>=0 else -1)
    except OSError as e: k=type(e).__name__
    with lock: res[k]+=1
try:
    for _ in range(100):
        try: socket.create_connection(('127.0.0.1',port),timeout=1).close(); break
        except OSError: time.sleep(0.05)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(int(os.environ.get('J','4'))) as ex: list(ex.map(one,range(rounds)))
finally:
    p.kill(); os.unlink(f.name)
for k,v in sorted(res.items(),key=str): print(v,k)
