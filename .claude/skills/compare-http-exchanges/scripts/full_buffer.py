"""What both proxies do with heads, targets, trailers and chunk lines around the size of the buffer, from the client and from the server.

usage: full_buffer.py OURS [OURS2 ..]     prints how often each differs from the reference, and the reference from itself."""
import socket,subprocess,sys,tempfile,threading,time,os
from concurrent.futures import ThreadPoolExecutor
def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); return s,s.getsockname()[1]
def run(binary):
    sv=socket.socket(); sv.bind(('127.0.0.1',0)); sv.listen(200); sp=sv.getsockname()[1]
    def one(c):
        c.settimeout(4)
        try:
            b=b''
            while b'\r\n\r\n' not in b:
                d=c.recv(65536)
                if not d: return
                b+=d
            line=b.split(b' ',2)[1].decode().split('/')
            if line[1]=='resp':
                kind,n=line[2],int(line[3]); 
                if kind=='head': c.sendall(b'HTTP/1.1 200 OK\r\nx: '+b'a'*(n-22)); time.sleep(3)
                elif kind=='headok': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx: '+b'a'*(n-46)+b'\r\n\r\nhi')
                elif kind=='trail': c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nx: '+b'a'*n); time.sleep(3)
                elif kind=='ext': c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2;'+b'a'*n); time.sleep(3)
            else:
                while c.recv(65536): pass
        except OSError: pass
        finally: c.close()
    def loop():
        while True:
            try: c,_=sv.accept()
            except OSError: return
            threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
    s,fp=port(); s.close()
    d=tempfile.mkdtemp(); open(d+'/c','w').write(f"""defaults
 mode http
 timeout connect 1s
 timeout client 2s
 timeout server 2s
 timeout http-request 1500ms
listen l
 bind 127.0.0.1:{fp}
 server s 127.0.0.1:{sp}
""")
    p=subprocess.Popen([binary,'-db','-f',d+'/c'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.2)
        def ask(k):
            side,kind,n=k
            if side=='c':
                q={'head':b'GET / HTTP/1.1\r\nhost: a\r\nx: '+b'a'*(n-28),
                   'uri':b'GET /'+b'a'*(n-5),
                   'trail':b'POST /u HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nx: '+b'a'*n,
                   'ext':b'POST /u HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n2;'+b'a'*n}[kind]
            else: q=f'GET /resp/{kind}/{n} HTTP/1.1\r\nhost: a\r\n\r\n'.encode()
            c=socket.create_connection(('127.0.0.1',fp)); c.settimeout(5); t=time.time(); b=b''
            try:
                c.sendall(q)
                while True:
                    r=c.recv(65536)
                    if not r: break
                    b+=r
            except OSError as e: b+=b'<%s>'%type(e).__name__.encode()
            e=round((time.time()-t)*2)/2
            c.close(); return (b.split(b'\r\n')[0][:30],len(b),e)
        ks=[(s,k,n) for s,kinds in(('c',('head','uri','trail','ext')),('s',('head','headok','trail','ext'))) for k in kinds for n in (15000,15300,15359,15360,15361,16200,16260,16300,16320,16328,16329,16343,16344,16345,16383,16384,16385,17000,33000)]
        with ThreadPoolExecutor(16) as x: return dict(zip(ks,x.map(ask,ks)))
    finally: p.kill(); p.wait(); sv.close()
R=[run('/home/user/upstream/ref/haproxy')]*1+[run('/home/user/upstream/ref/haproxy')]+[run(os.path.abspath(b)) for b in sys.argv[1:]]
for i,name in enumerate(['C again']+sys.argv[1:],1):
    d=[k for k in R[0] if R[0][k]!=R[i][k]]; print(name,len(d),'of',len(R[0]))
    for k in d[:14]: print('  ',k,R[0][k],R[i][k])
