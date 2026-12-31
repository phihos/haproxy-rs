#!/usr/bin/env python3
"""sequence.py BINARY SIZE [--clear] [--ver 1.2|1.3] [--upload] [--chunked] [--close]: the recv and send calls of the proxy
for one exchange of a body, in order, as `rS16384 sC16406`: received from the server, sent to the client, and the bytes.
`GLOBAL="tune.bufsize 32768"` in the environment adds a line to `global`. Run it for the reference and ours and compare the
sizes: they show who reads how much before it writes, which record and packet sizes only hint at. The server sends the
whole response at once; over TLS only the client's side is encrypted."""
import os,socket,subprocess,sys,tempfile,time,re,shutil,ssl,argparse
a=argparse.ArgumentParser(); a.add_argument('binary'); a.add_argument('size',type=int); a.add_argument('--ver',default='1.3'); a.add_argument('--clear',action='store_true'); a.add_argument('--upload',action='store_true'); a.add_argument('--chunked',action='store_true'); a.add_argument('--close',action='store_true'); args=a.parse_args()
W=tempfile.mkdtemp(prefix='seq-')
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout {W}/k -out {W}/c 2>/dev/null && cat {W}/c {W}/k >{W}/p",shell=True,check=True)
import threading
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(5); sport=srv.getsockname()[1]
def serve():
    while True:
        c,_=srv.accept(); buf=b''
        while b'\r\n\r\n' not in buf:
            d=c.recv(65536)
            if not d: break
            buf+=d
        if b'\r\n\r\n' not in buf: continue
        head,body=buf.split(b'\r\n\r\n',1)
        if args.upload:
            got=len(body)
            while got<args.size:
                d=c.recv(65536)
                if not d: break
                got+=len(d)
            c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
        else:
            n=args.size
            if args.close:
                c.sendall(b'HTTP/1.1 200 OK\r\n\r\n'+b'a'*n)
            elif args.chunked:
                c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n'+b'%x\r\n'%n+b'a'*n+b'\r\n0\r\n\r\n')
            else:
                c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%n+b'a'*n)
        time.sleep(.3); c.close()
threading.Thread(target=serve,daemon=True).start()
port=free()
open(f'{W}/cfg','w').write(f"global\n nbthread 1\n {os.environ.get('GLOBAL','nbthread 1')}\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port}"+("" if args.clear else f" ssl crt {W}/p alpn http/1.1 ssl-max-ver TLSv{args.ver} ssl-min-ver TLSv{args.ver}")+f"\n default_backend b\nbackend b\n server s 127.0.0.1:{sport}\n")
p=subprocess.Popen([args.binary,'-db','-f',f'{W}/cfg'],stdout=-3,stderr=-3)
for _ in range(100):
    try: socket.create_connection(('127.0.0.1',port),1).close(); break
    except OSError: time.sleep(.05)
time.sleep(.3)
tr=subprocess.Popen(['strace','-f','-qq','-yy','-e','trace=sendto,sendmsg,recvfrom,recvmsg,write,read,writev','-o',f'{W}/t','-p',str(p.pid)]); time.sleep(.7)
s=socket.create_connection(('127.0.0.1',port),10)
if not args.clear:
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    s=ctx.wrap_socket(s,server_hostname='localhost')
if args.upload:
    body=b'b'*args.size
    if args.chunked:
        s.sendall(b'POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\ntransfer-encoding: chunked\r\n\r\n'+b'%x\r\n'%args.size+body+b'\r\n0\r\n\r\n')
    else:
        s.sendall(b'POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: %d\r\n\r\n'%args.size+body)
else:
    s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
got=0
while True:
    try: d=s.recv(65536)
    except OSError: break
    if not d: break
    got+=len(d)
time.sleep(.3); tr.send_signal(2); tr.wait(); p.kill(); p.wait()
out=[]
for line in open(f'{W}/t'):
    m=re.match(r'\d+\s+(<\.\.\. )?(\w+)(\(| resumed)',line)
    if not m: continue
    r=re.search(r'\) += (\d+)',line)
    if not r: continue
    side=''
    pm=re.search(r'->127\.0\.0\.1:(\d+)',line)
    if pm: side='S' if int(pm[1])==sport else 'C'
    out.append(f"{'r' if m[2].startswith('r') else 's'}{side}{r[1]}")
print(' '.join(out)); shutil.rmtree(W)
