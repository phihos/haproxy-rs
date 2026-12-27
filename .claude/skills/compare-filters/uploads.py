"""A numbered chunked/plain upload through every kind of server and filter: does it arrive whole?"""
import socket,subprocess,sys,threading,time,os
B=sys.argv[1]; D=os.environ.get('WORK') or __import__('tempfile').mkdtemp()
body=b''.join(b'%07d,'%i for i in range(5000))
got={}
def srv(port):
    s=socket.socket(); s.setsockopt(1,2,1); s.bind(('127.0.0.1',port)); s.listen(50)
    def one(c):
        c.settimeout(1.5); d=b''
        try:
            while True:
                x=c.recv(65536)
                if not x: break
                d+=x
                if b'\r\n\r\n' in d:
                    h,b=d.split(b'\r\n\r\n',1)
                    if b'chunked' in h.lower():
                        if b.endswith(b'0\r\n\r\n'): break
                    else:
                        n=[int(l.split(b':')[1]) for l in h.split(b'\r\n') if l.lower().startswith(b'content-length')]
                        if len(b)>=(n or [0])[0]: break
        except OSError: pass
        got['d']=d
        try: c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
        except OSError: pass
        c.close()
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
threading.Thread(target=srv,args=(18801,),daemon=True).start()
F={'none':'','compression':'filter compression\n compression algo gzip\n','trace':'filter trace name t quiet\n','bwlim':'filter bwlim-in bw default-limit 100m default-period 1s\n http-request set-bandwidth-limit bw\n','bwlim-unused':'filter bwlim-in bw default-limit 100m default-period 1s\n'}
cfg='global\n maxconn 100\ndefaults\n mode http\n timeout client 3s\n timeout server 3s\n timeout connect 3s\n'
p=18810; ports={}
for n,f in F.items():
    for proto in ('h1','h2'):
        cfg+=f'listen l{p}\n bind 127.0.0.1:{p}\n {f} server s 127.0.0.1:{18801 if proto=="h1" else 18802}{" proto h2" if proto=="h2" else ""}\n'
        ports[n,proto]=p; p+=1
cfg+='listen h2in\n bind 127.0.0.1:18802 proto h2\n server s 127.0.0.1:18801\n'
open(D+'/k.cfg','w').write(cfg)
P=subprocess.Popen([B,'-db','-f',D+'/k.cfg'],stderr=open(D+'/k.err','w'),stdout=subprocess.DEVNULL); time.sleep(.6)
bad=[]; count=0
try:
    for (n,proto),port in ports.items():
        for size in (1000,15200,15300,15500,16000,16200,16300,17000,33000):
            for kind in ('chunked','clen'):
                for cut in (0,300,9000):
                    got.clear()
                    h=b'POST /x HTTP/1.1\r\nhost: h\r\nconnection: close\r\n'
                    q=h+b'transfer-encoding: chunked\r\n\r\n%x\r\n'%size+body[:size]+b'\r\n0\r\n\r\n' if kind=='chunked' else h+b'content-length: %d\r\n\r\n'%size+body[:size]
                    c=socket.create_connection(('127.0.0.1',port)); c.settimeout(4)
                    if cut: c.sendall(q[:cut]); time.sleep(.02); c.sendall(q[cut:])
                    else: c.sendall(q)
                    try: a=c.recv(100)
                    except OSError as e: a=repr(e).encode()
                    c.close(); time.sleep(.003); d=got.get('d',b''); head,_,b=d.partition(b'\r\n\r\n')
                    if b'chunked' in head.lower():
                        o=b''
                        while b:
                            l,_,b=b.partition(b'\r\n')
                            k=int(l.split(b';')[0] or b'0',16)
                            if not k: break
                            o+=b[:k]; b=b[k+2:]
                        b=o
                    count+=1
                    if b!=body[:size] or a[9:12]!=b'200': bad.append((n,proto,size,kind,cut,len(b),a[9:12]))
finally: P.kill()
print(B,count,'cases, bad',len(bad)); [print(' ',x) for x in bad[:12]]
