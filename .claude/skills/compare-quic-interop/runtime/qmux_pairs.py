# The same HTTP/1 requests through two proxies which speak QMux to each other,
# the client's side FRONT and the one which serves `proto qmux` BACK:
#   for p in "$REF $REF CC" "$REF $OURS Co" "$OURS $REF oC" "$OURS $OURS oo"; do
#     set -- $p; W=DIR python3 -B qmux_pairs.py $1 $2 clear|tls $3 > $3.out; done
# then diff each .out against CC.out. The `abort` cases differ from run to run.
import sys,time,random,threading,hashlib,re,os,socket,subprocess,tempfile
from concurrent.futures import ThreadPoolExecutor
sys.dont_write_bytecode=True
from qmux import *
threading.stack_size(256*1024)
FRONT,BACK=sys.argv[1],sys.argv[2]; TLS=sys.argv[3]=='tls'; DIR=os.environ.get('W') or tempfile.mkdtemp(prefix='qmux-')
certs=os.path.join(os.path.dirname(os.path.abspath(__file__)),'../../../../crates/hap-tls/src/client/testdata')
open(DIR+'/common.pem','w').write(open(certs+'/server.crt').read()+open(certs+'/server.key').read())
class Proxy:
    def __init__(self, cfg, port, binary):
        path=DIR+'/c%d.cfg'%port; open(path,'w').write(cfg); self.out=DIR+'/out%d'%port
        self.p=subprocess.Popen([binary,'-db','-f',path],stdout=open(self.out,'w'),stderr=subprocess.STDOUT)
        for _ in range(100):
            try: socket.create_connection(('127.0.0.1',port),0.1).close(); break
            except OSError: time.sleep(0.05)
    def stop(self): self.p.kill(); self.p.wait()
def freeport():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def server():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',0)); s.listen(256)
    def one(c):
        c.settimeout(20); buf=b''
        try:
            while True:
                while b'\r\n\r\n' not in buf:
                    d=c.recv(65536)
                    if not d: return
                    buf+=d
                head,buf=buf.split(b'\r\n\r\n',1)
                line=head.split(b'\r\n')[0].split(); method,path=line[0],line[1]
                hdrs={l.split(b':',1)[0].lower():l.split(b':',1)[1].strip() for l in head.split(b'\r\n')[1:]}
                body=b''
                if hdrs.get(b'transfer-encoding')==b'chunked':
                    while True:
                        while b'\r\n' not in buf: buf+=c.recv(65536)
                        n,buf=buf.split(b'\r\n',1); n=int(n.split(b';')[0],16)
                        while len(buf)<n+2: buf+=c.recv(65536)
                        body+=buf[:n]; buf=buf[n+2:]
                        if n==0: break
                else:
                    cl=int(hdrs.get(b'content-length',0))
                    while len(buf)<cl: buf+=c.recv(65536)
                    body,buf=buf[:cl],buf[cl:]
                p=path.decode().split('/')
                kind=p[1]; n=int(p[2]) if len(p)>2 else 0
                data=(b'abcdefghij'*(n//10+1))[:n]
                if kind=='len': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\nx-got: %d %s\r\n\r\n'%(n,len(body),hashlib.md5(body).hexdigest().encode())+(b'' if method==b'HEAD' else data))
                elif kind=='chunk':
                    c.sendall(b'HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nx-got: %d\r\ntrailer: x-t\r\n\r\n'%len(body))
                    for i in range(0,n,7000): c.sendall(b'%x\r\n%s\r\n'%(len(data[i:i+7000]),data[i:i+7000]))
                    c.sendall(b'0\r\nx-t: v\r\n\r\n')
                elif kind=='close': c.sendall(b'HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n'+data); return
                elif kind=='status': c.sendall(b'HTTP/1.1 %d X\r\ncontent-length: 0\r\nset-cookie: a=1\r\nset-cookie: b=2\r\n\r\n'%n)
                elif kind=='early': c.sendall(b'HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
                elif kind=='abort': c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n'%(n+10)+data); return
                elif kind=='none': return
                elif kind=='slow': time.sleep(n/1000); c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok')
        except OSError: pass
        finally: c.close()
    def loop():
        while True:
            c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
    return s.getsockname()[1]
sport=server(); qport=freeport(); hport=freeport()
common='''global
    expose-experimental-directives
    log stdout format raw local0
    nbthread 4
defaults
    mode http
    log global
    option httplog
    timeout client 5s
    timeout connect 3s
    timeout server 3s
'''
bs='ssl crt %s/common.pem alpn h3'%DIR if TLS else 'proto qmux'
ss='ssl verify none alpn h3 sni str(localhost)' if TLS else 'proto qmux'
b=Proxy(common+f'''frontend q
    bind 127.0.0.1:{qport} {bs}
    default_backend b
backend b
    server s 127.0.0.1:{sport}
''',qport,binary=BACK)
a=Proxy(common+f'''frontend f
    bind 127.0.0.1:{hport}
    default_backend b
backend b
    server s 127.0.0.1:{qport} {ss}
''',hport,binary=FRONT)
def exchange(req, pieces=None):
    s=connect(hport); out=b''
    try:
        if pieces:
            for k in pieces(req): s.sendall(k); time.sleep(0.002)
        else: s.sendall(req)
    except OSError: pass
    out,end=recv_all(s,8,lambda x: False); s.close()
    out=re.sub(rb'date: [^\r]*\r\n',b'',out)
    head,_,body=out.partition(b'\r\n\r\n')
    if b'transfer-encoding: chunked' in head:
        raw=body; body=b''
        while True:
            n,sep,raw=raw.partition(b'\r\n')
            if not sep: body+=b'<cut>'; break
            n=int(n,16)
            if n==0: body+=b'<end>'+raw; break
            body+=raw[:n]; raw=raw[n+2:]
    return (head.decode('latin1'),len(body),hashlib.md5(body).hexdigest()[:8],end)
def req(method,path,body=b'',chunked=False,extra=b''):
    h=b'%s %s HTTP/1.1\r\nHost: x\r\nconnection: close\r\n%s'%(method,path,extra)
    if chunked:
        h+=b'transfer-encoding: chunked\r\n\r\n'
        for i in range(0,len(body),5000): h+=b'%x\r\n%s\r\n'%(len(body[i:i+5000]),body[i:i+5000])
        return h+b'0\r\n\r\n'
    if body: h+=b'content-length: %d\r\n'%len(body)
    return h+b'\r\n'+body
cases=[]
for n in (0,1,100,16000,16375,16384,16385,32768,70000,400000,1700000,4000000):
    cases+=[('len%d'%n,req(b'GET',b'/len/%d'%n)),('chunk%d'%n,req(b'GET',b'/chunk/%d'%n)),('close%d'%n,req(b'GET',b'/close/%d'%n)),
            ('post%d'%n,req(b'POST',b'/len/5',b'z'*n)),('cpost%d'%n,req(b'POST',b'/len/5',b'y'*n,chunked=True))]
cases+=[('head',req(b'HEAD',b'/len/100')),('status204',req(b'GET',b'/status/204')),('status304',req(b'GET',b'/status/304')),('status500',req(b'GET',b'/status/500')),
  ('early',req(b'GET',b'/early')),('abort0',req(b'GET',b'/abort/0')),('abort20000',req(b'GET',b'/abort/20000')),('none',req(b'GET',b'/none')),('slow',req(b'GET',b'/slow/500')),('timeout',req(b'GET',b'/slow/3800')),
  ('te',req(b'GET',b'/chunk/10',extra=b'te: trailers\r\n')),('bighdr',req(b'GET',b'/len/1',extra=b'x-a: %s\r\n'%(b'v'*9000))),('manyhdr',req(b'GET',b'/len/1',extra=b''.join(b'x-%d: %d\r\n'%(i,i) for i in range(90)))),
  ('toomany',req(b'GET',b'/len/1',extra=b''.join(b'x-%d: %d\r\n'%(i,i) for i in range(110))))]
try:
    time.sleep(0.2)
    res=[]
    for name,r in cases: res.append((name,exchange(r)))
    with ThreadPoolExecutor(20) as ex:
        many=list(ex.map(lambda i: exchange(req(b'POST',b'/len/%d'%(i*97%30000),b'q'*(i*313%40000))), range(400)))
    res.append(('many',hashlib.md5(repr(many).encode()).hexdigest()+' '+str(sum(x[0].startswith('HTTP/1.1 200') for x in many))))
    data=req(b'POST',b'/len/10',b'hello')
    cut=set(exchange(data,lambda r:[r[:k],r[k:]]) for k in range(1,len(data),3))
    res.append(('cut',sorted(cut)))
    for r in res: print(r)
    print('ALIVE',a.p.poll(),b.p.poll())
finally:
    a.stop(); b.stop()
    for n,x in (('A',a),('B',b)):
        lines=[re.sub(r'127\.0\.0\.1:\d+ \[[^]]*\] ','',l) for l in open(x.out).read().split('configurationmanual).\n')[-1].splitlines() if '" ' in l or '"' in l]
        with open(x.out+'.'+n,'w') as f: pass
        open(DIR+'/pair_%s.%s.log'%(n,sys.argv[4]),'w').write('\n'.join(sorted(re.sub(r' \d+/\d+/-?\d+/-?\d+/\+?-?\d+ ',' T ',re.sub(r' \d+/\d+/\d+/\d+/\d+ ',' C ',l)) for l in lines))+'\n')
