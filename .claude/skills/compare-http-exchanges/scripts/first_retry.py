#!/usr/bin/env python3
"""first_retry.py BINARY: does an upload of N bytes which the first server connection leaves unanswered go again under
`retry-on empty-response`? It does only if the proxy had it whole when it chose to keep a copy, which is before it reads
on for the first send (first_sends.py). Compare both proxies' lines."""
import socket,subprocess,sys,time,threading,os,re,tempfile,shutil
b=sys.argv[1]; d=tempfile.mkdtemp(prefix='retry-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(100); sp=srv.getsockname()[1]
got=[]
def serve(c):
    first=len(got)==0; got.append(0); i=len(got)-1
    buf=b''
    c.settimeout(3)
    try:
        while b'\r\n\r\n' not in buf: buf+=c.recv(65536) or sys.exit()
        h,body=buf.split(b'\r\n\r\n',1)
        chunked=b'chunked' in h
        n=0 if chunked else int(re.search(rb'content-length: (\d+)',h,re.I).group(1))
        while (not body.endswith(b'0\r\n\r\n')) if chunked else len(body)<n:
            x=c.recv(65536)
            if not x: break
            body+=x
        got[i]=len(body)
        if first: c.close(); return
        c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok')
    except (OSError,SystemExit): pass
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
P=free()
open(d+'/c','w').write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n retry-on empty-response\n retries 2\nfrontend f\n bind 127.0.0.1:{P}\n default_backend b\nbackend b\n server s 127.0.0.1:{sp}\n")
p=subprocess.Popen([b,'-db','-f',d+'/c'],stdout=-3,stderr=-3)
time.sleep(0.5)
try:
    for n in (100,15000,15300,15400,15800,16000,16200,16300,16400,17000,40000):
        for kind in ('cl','ch'):
            for delay in (0,0.05):
                del got[:]
                head=b'POST / HTTP/1.1\r\nHost: x\r\n'+(b'content-length: %d\r\n\r\n'%n if kind=='cl' else b'transfer-encoding: chunked\r\n\r\n')
                body=b'a'*n if kind=='cl' else b'%x\r\n'%n+b'a'*n+b'\r\n0\r\n\r\n'
                s=socket.create_connection(('127.0.0.1',P)); s.settimeout(4)
                if delay: s.sendall(head+body[:50]); time.sleep(delay); s.sendall(body[50:])
                else: s.sendall(head+body)
                r=b''
                try:
                    while True:
                        x=s.recv(1000)
                        if not x or b'ok' in r+x: r+=x; break
                        r+=x
                except OSError: pass
                s.close(); time.sleep(0.05)
                print(kind,n,'delayed' if delay else '',r.split(b'\r\n')[0].decode(),len(got),got[-1] if len(got)>1 else '')
finally:
    p.kill(); p.wait(); shutil.rmtree(d)
