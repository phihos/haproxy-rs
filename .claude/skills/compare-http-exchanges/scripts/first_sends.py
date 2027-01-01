#!/usr/bin/env python3
"""first_sends.py BINARY never|always: the proxy's reads and sends (`r15360 s16051`: bytes read, bytes sent, `c` connect) for
the first piece of uploads, by strace. `never` makes a server connection for each request, `always` uses a kept one: the
reference sends at once on a kept one and reads on while it connects. Compare the lines of both proxies."""
import socket,subprocess,sys,time,threading,os,re,tempfile
b=sys.argv[1]; d=tempfile.mkdtemp(prefix='first-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(100); sp=srv.getsockname()[1]
def serve(c):
    buf=b''
    while True:
        while b'\r\n\r\n' not in buf:
            x=c.recv(65536)
            if not x: return
            buf+=x
        h,buf=buf.split(b'\r\n\r\n',1)
        if b'chunked' in h:
            while b'0\r\n\r\n' not in buf:
                x=c.recv(65536)
                if not x: return
                buf+=x
            buf=b''
        else:
            m=re.search(rb'content-length: (\d+)',h,re.I); n=int(m.group(1)) if m else 0
            while len(buf)<n:
                x=c.recv(65536)
                if not x: return
                buf+=x
            buf=buf[n:]
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
P=free()
MODE=sys.argv[2]
open(d+'/c','w').write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n http-reuse {MODE}\nfrontend f\n bind 127.0.0.1:{P}\n default_backend b\nbackend b\n server s 127.0.0.1:{sp}\n")
p=subprocess.Popen(['strace','-f','-o',d+'/tr','-e','trace=sendto,sendmsg,recvfrom,recvmsg,writev,write,connect,read',b,'-db','-f',d+'/c'],stdout=-3,stderr=-3)
time.sleep(0.7)
def case(name,req):
    print('==',name,flush=True)
    return req
def resp(s):
    r=b''
    while b'ok' not in r:
        x=s.recv(1000)
        if not x: break
        r+=x
def mark(m):
    try:
        s=socket.create_connection(('127.0.0.1',sp)); s.close()
    except OSError: pass
def cl(n): return b'POST / HTTP/1.1\r\nHost: x\r\ncontent-length: %d\r\n\r\n'%n+b'a'*n
def ch(n): return b'POST / HTTP/1.1\r\nHost: x\r\ntransfer-encoding: chunked\r\n\r\n%x\r\n'%n+b'a'*n+b'\r\n0\r\n\r\n'
cases=[('cl16000',cl(16000)),('ch16000',ch(16000)),('cl40000',cl(40000))]
def pos():
    return os.path.getsize(d+'/tr')
out=[]
for reuse in (['fresh'] if MODE=='never' else ['kept']):
    for name,req in cases:
        s=socket.create_connection(('127.0.0.1',P))
        if reuse=='kept':
            s.sendall(cl(0)); resp(s)
        time.sleep(0.2); a=pos()
        s.sendall(req); resp(s); time.sleep(0.2); s.close(); time.sleep(0.2)
        t=open(d+'/tr').read()[a:]
        sends=[]
        for l in t.split('\n'):
            m=re.search(r'(send|recv|connect|write|read)\w*\(.*= (-?\d+)',l)
            if m: sends.append(m.group(1)[0]+m.group(2))
        print(reuse,name,' '.join(sends))
for c in open(f'/proc/{p.pid}/task/{p.pid}/children').read().split(): os.kill(int(c),9)
p.wait(timeout=5)

import shutil; shutil.rmtree(d)
