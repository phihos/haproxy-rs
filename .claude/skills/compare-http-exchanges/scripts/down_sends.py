#!/usr/bin/env python3
"""down_sends.py BINARY: the sizes of the proxy's sends (strace) for responses of one and more chunks; compare both proxies'
lines. The first send is the head with what one read took of the body."""
import socket,subprocess,sys,time,threading,os,re,tempfile
b=sys.argv[1]; d=tempfile.mkdtemp(prefix='down-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(100); sp=srv.getsockname()[1]
def serve(c):
    while True:
        buf=b''
        while b'\r\n\r\n' not in buf:
            x=c.recv(4096)
            if not x: return
            buf+=x
        n=int(re.search(rb'/(\d+)',buf).group(1)); k=buf.split()[1].split(b'/')[1]
        m=k==b'two'
        if k==b'ch': c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n%x\r\n'%n+b'a'*n+b'\r\n0\r\n\r\n')
        elif m:
            sizes=[int(x) for x in buf.split()[1].split(b'/')[3].split(b'-')]
            c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n'+b''.join(b'%x\r\n'%z+b'a'*z+b'\r\n' for z in [n]+sizes)+b'0\r\n\r\n')
        else: c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%n+b'a'*n)
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
P=free()
open(d+'/c','w').write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{P}\n default_backend b\nbackend b\n server s 127.0.0.1:{sp}\n")
p=subprocess.Popen(['strace','-f','-o',d+'/tr','-e','trace=sendto,sendmsg,recvfrom,writev,recvmsg,read',b,'-db','-f',d+'/c'],stdout=-3,stderr=-3)
time.sleep(0.7)
try:
  cases=[('ch',n,'') for n in (100,15200,15300,15310,15320,15400,15900,16000,16200,16300,16340,16400,17000,31000,32000,32700)]+[('two',n,z) for n,z in ((15000,'100'),(15000,'2000'),(16000,'100'),(15300,'5-5-5'),(100,'16000'),(15000,'16000'),(16000,'16000'),(200,'200-16000-200'))]
  for kind,n,z in cases:
        s=socket.create_connection(('127.0.0.1',P)); time.sleep(0.1); a=os.path.getsize(d+'/tr')
        s.sendall(b'GET /%s/%d/%s HTTP/1.1\r\nHost: x\r\n\r\n'%(kind.encode(),n,z.encode()))
        got=0; r=b''
        s.settimeout(1)
        try:
            while not r.endswith(b'0\r\n\r\n'):
                x=s.recv(1<<20); r=(r+x)[-100:]; got+=len(x)
        except OSError: pass
        time.sleep(0.2); s.close(); time.sleep(0.1)
        t=open(d+'/tr').read()[a:]
        print(kind,n,z,' '.join(m.group(1)[0]+m.group(2) for m in (re.search(r'(send|writev)\w*\(.*= (\d+)',l) for l in t.split('\n')) if m))
finally:
    for c in open(f'/proc/{p.pid}/task/{p.pid}/children').read().split(): os.kill(int(c),9)
    p.wait(timeout=5); import shutil; shutil.rmtree(d)
