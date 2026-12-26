#!/usr/bin/env python3
# bodies.py ref|ours one|mpx: 16 clients, 40 s, request and response bodies of random
# sizes, padding and splits, each checked byte for byte. REF, OURS, WORK as run.py.
import sys,socket,subprocess,time,random,threading,os
HERE=os.path.dirname(os.path.abspath(__file__))
D=os.environ.get('WORK','/tmp/compare-fastcgi')
os.makedirs(D,exist_ok=True)
which=sys.argv[1]; mpx=sys.argv[2]=='mpx'
B={'ref':os.environ.get('REF','../upstream/ref')+'/haproxy','ours':os.environ.get('OURS','target/debug/haproxy')}[which]
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
fe,ap=free(),free()
opts='    option keep-conn\n'+('    option mpxs-conns\n    option get-values\n' if mpx else '')
open(f'{D}/r-{which}.cfg','w').write(f'''global
    nbthread 4
defaults
    mode http
    timeout connect 3s
    timeout client 10s
    timeout server 10s
frontend fe
    bind 127.0.0.1:{fe}
    default_backend be
backend be
    use-fcgi-app app
    server s1 127.0.0.1:{ap} proto fcgi
fcgi-app app
    docroot /srv/www
{opts}''')
a=subprocess.Popen(['python3',HERE+'/app.py',str(ap),f'{D}/r-{which}.app']); h=subprocess.Popen([B,'-db','-f',f'{D}/r-{which}.cfg'],stderr=subprocess.DEVNULL); time.sleep(0.8)
bad=[];done=[0,0]
def chunked(n,body):
    out=b''; p=0
    while p<n:
        k=random.randrange(1,20000); c=body[p:p+k]; out+=b'%x\r\n%s\r\n'%(len(c),c); p+=k
    return out+b'0\r\n\r\n'
def client(seed,stop):
    r=random.Random(seed); s=None; buf=b''
    while time.time()<stop:
        if s is None: s=socket.create_connection(('127.0.0.1',fe)); s.settimeout(15); buf=b''
        n=r.choice([0,1,7,8,100,8192,16327,16328,16384,65535,65536,r.randrange(300000)])
        if r.random()<0.5:
            body=r.randbytes(n); q=b'b=echo'; want=body
        else:
            body=b''; q=b'b=big&n=%d&p=%d'%(n,r.randrange(256)); want=bytes((k*7)%251 for k in range(n))
        req=b'POST /a.php?%s HTTP/1.1\r\nHost: h\r\nContent-Length: %d\r\n\r\n'%(q,len(body))+body
        def send():
            p=0
            try:
                while p<len(req):
                    k=r.choice([1,50,4000,70000]) if p<200 else r.choice([4000,70000]); s.sendall(req[p:p+k]); p+=k
            except OSError: pass
        t=threading.Thread(target=send); t.start()
        try:
            def more():
                nonlocal buf
                d=s.recv(r.choice([100,5000,100000]) if len(buf)<2000 else 100000)
                if not d: raise EOFError
                buf+=d
            while b'\r\n\r\n' not in buf: more()
            head,_,buf=buf.partition(b'\r\n\r\n'); head=head.lower()
            got=[]
            if b'chunked' in head:
                while True:
                    while b'\r\n' not in buf: more()
                    line,_,buf=buf.partition(b'\r\n'); k=int(line,16)
                    while len(buf)<k+2: more()
                    got.append(buf[:k]); buf=buf[k+2:]
                    if not k: break
            else:
                k=int(head.split(b'content-length: ')[1].split(b'\r\n')[0])
                while len(buf)<k: more()
                got.append(buf[:k]); buf=buf[k:]
            got=b''.join(got)
            if got!=want or b' 200 ' not in head: bad.append((seed,q,n,len(got),head[:40]))
            done[0]+=1; done[1]+=len(got)+len(body)
        except Exception as e:
            bad.append((seed,q,n,type(e).__name__)); s.close(); s=None
        t.join()
try:
    stop=time.time()+40
    ts=[threading.Thread(target=client,args=(i,stop)) for i in range(16)]
    for t in ts: t.start()
    for t in ts: t.join()
    print(which,'mpx' if mpx else '','requests',done[0],'MB',done[1]//1000000,'bad',len(bad),bad[:8])
finally:
    h.kill(); a.kill(); h.wait(); a.wait(); os.remove(f'{D}/r-{which}.app')
