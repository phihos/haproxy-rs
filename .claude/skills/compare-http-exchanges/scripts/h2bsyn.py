#!/usr/bin/env python3
"""Connections to an HTTP/2 server which does not answer the SYN: what stays of them after `timeout connect`.

    python3 -B h2bsyn.py HAPROXY "http-reuse safe" [THREADS] [abort|none]      JOBS=60

The server's backlog is full, so connects hang. Prints the sockets of the proxy left in SYN_SENT 1, 4 and 10 s
after the last client, the statuses and the server's counts. Compare with the reference."""
import socket,subprocess,sys,threading,time,tempfile,os,random,collections
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port
binary=sys.argv[1]; reuse=sys.argv[2]; threads=sys.argv[3] if len(sys.argv)>3 else "4"; mode=sys.argv[4] if len(sys.argv)>4 else "abort"
l=socket.socket(); l.bind(("127.0.0.1",0)); l.listen(0); port=l.getsockname()[1]
fill=[]
for i in range(3):
    s=socket.socket(); s.setblocking(False); s.connect_ex(("127.0.0.1",port)); fill.append(s)
time.sleep(0.2)
fe=free_port(); d=tempfile.mkdtemp(prefix="syn-")
open(d+"/c","w").write("global\n chroot /\n nbthread %s\n stats socket %s/a level admin\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 500ms\n retries 2\nlisten li\n bind 127.0.0.1:%d\n bind 127.0.0.1:%d proto h2\n %s\n server s1 127.0.0.1:%d proto h2\n"%(threads,d,fe,free_port(),reuse,port))
p=subprocess.Popen([binary,"-db","-f",d+"/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(0.5)
def states():
    c=collections.Counter()
    # sockets of the proxy to the server
    inodes=set()
    for f in os.listdir("/proc/%d/fd"%p.pid):
        try:
            t=os.readlink("/proc/%d/fd/%s"%(p.pid,f))
            if t.startswith("socket:["): inodes.add(t[8:-1])
        except OSError: pass
    for line in open("/proc/net/tcp").read().split("\n")[1:]:
        x=line.split()
        if x and x[2].endswith(":%04X"%port) and x[9] in inodes: c[{"01":"estab","02":"synsent","08":"closewait"}.get(x[3],x[3])]+=1
    return dict(c)
codes=collections.Counter()
stop=time.time()+8
def client(n):
    rng=random.Random(n)
    while time.time()<stop:
        try:
            s=socket.create_connection(("127.0.0.1",fe),timeout=8)
            s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            if mode=="abort" and rng.random()<0.6:
                time.sleep(rng.random()*rng.choice([0.01,0.6,1.8]))
                codes["abort"]+=1
            else:
                codes[s.recv(100)[9:12].decode()]+=1
            s.close()
        except OSError as e: codes[type(e).__name__]+=1
ts=[threading.Thread(target=client,args=(n,)) for n in range(int(os.environ.get("JOBS","60")))]
[t.start() for t in ts]; [t.join() for t in ts]
out=[]
for wait in (1,3,6):
    time.sleep(wait); out.append(states())
a=socket.socket(socket.AF_UNIX); a.connect(d+"/a"); a.sendall(b"show stat\n"); txt=b""
while x:=a.recv(65536): txt+=x
rows=[r.split(",") for r in txt.decode().splitlines()]; names=rows[0]
r=[r for r in rows if len(r)>1 and r[1]=="s1"][0]
print(sys.argv[1][-10:],reuse,threads,mode,"left after 1/4/10s",out, dict(codes), {k:r[names.index(k)] for k in ("scur","econ","idle_conn_cur","used_conn_cur","need_conn_est","qcur")})
p.kill(); p.wait(); os.unlink(d+"/c")
try: os.unlink(d+"/a")
except OSError: pass
os.rmdir(d)
