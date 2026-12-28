"""race.py BIN: the origin closes D ms after its answer; how many of the client's next requests get 502, and how long after an answer the next request reaches the origin."""
import socket,threading,time,subprocess,sys,os,tempfile
b=sys.argv[1]; R='/home/user/upstream/ref/reg-tests/quic'; res={}
def port(t=socket.SOCK_STREAM):
    s=socket.socket(socket.AF_INET,t); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
D=[0]; conns=[0]
o=socket.socket(); o.bind(('127.0.0.1',0)); o.listen(50)
def one(c):
    conns[0]+=1
    c.setsockopt(6,1,1)
    d=c.recv(4096)
    if d: c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n')
    if D[0]:
        e=time.perf_counter()+D[0]/1000
        while time.perf_counter()<e: pass
    c.close()
def srv():
    while 1: one(o.accept()[0])
threading.Thread(target=srv,daemon=True).start()
c,q=port(),port(socket.SOCK_DGRAM)
cfg=f"""global
 expose-experimental-directives
 thread-groups 1
 crt-base {R}/certs
defaults
 mode http
 timeout connect 5s
 timeout client 5s
 timeout server 5s
listen clear-lst
 bind 127.0.0.1:{c}
 balance roundrobin
"""+''.join(f" server s{i} quic+127.0.0.1:{q} ssl verify none sni str(record{i}.bug940.domain.tld)\n" for i in (1,2,3,4))+f"""listen ssl-lst
 bind quic+127.0.0.1:{q} ssl strict-sni crt-list {R}/certs/simple.crt-list
 server s1 127.0.0.1:{o.getsockname()[1]}
"""
f=tempfile.mktemp(); open(f,'w').write(cfg)
p=subprocess.Popen([b,'-db','-f',f],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(1)
def req():
    s=socket.create_connection(('127.0.0.1',c)); s.sendall(b'GET / HTTP/1.1\r\nhost: x\r\n\r\n'); d=s.recv(4096); s.close(); return d[9:12].decode()
for d in (0,0.1,0.3,0.6,1,2,5):
    D[0]=d; r={}; t=time.perf_counter(); conns[0]=0
    for _ in range(200):
        k=req(); r[k]=r.get(k,0)+1
    print(d,r,'conns',conns[0],'%.2f ms each'%((time.perf_counter()-t)*5),flush=True); time.sleep(.1)
p.kill(); os.unlink(f)
