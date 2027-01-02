#!/usr/bin/env python3
"""h2sums.py BINARY SECONDS SEED: checksums of bodies up to 10 MB over HTTP/2 (server and cache) with slow, stalled-then-resumed,
small-window and leaving clients, 1 and 10 streams. Exit 1 on a wrong, short or stalled body."""
import hashlib, os, random, resource, socket, struct, subprocess, sys, tempfile, threading, time
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
REF=os.environ.get("UPSTREAM","/home/user/upstream/ref")+"/haproxy"; binary=os.path.abspath(sys.argv[1]); seconds=float(sys.argv[2]); seed=int(sys.argv[3])
d=tempfile.mkdtemp(prefix="h2sums-")
def free():
    with socket.socket() as s: s.bind(("127.0.0.1",0)); return s.getsockname()[1]
up,front=free(),free()
SIZES=[0,1,100,16375,16376,16384,32768,65535,65536,200000,1000000,10000000]
rng=random.Random(seed); bodies={s:rng.randbytes(s) for s in SIZES}
for s,b in bodies.items(): open(f"{d}/{s}","wb").write(b)
open(d+"/o.cfg","w").write(f"global\n tune.bufsize 10100000\ndefaults\n mode http\n timeout client 60s\nfrontend f\n bind 127.0.0.1:{up}\n"+"".join(
 f" http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/{s} if {{ path_beg /{s}/ }}\n" for s in SIZES))
open(d+"/p.cfg","w").write(f"global\n nbthread 2\ndefaults\n mode http\n timeout client 60s\n timeout server 60s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{front} proto h2\n"
 f" http-request cache-use c if {{ path_end /c }}\n http-response cache-store c\n default_backend b\nbackend b\n server s 127.0.0.1:{up}\n"
 "cache c\n total-max-size 128\n max-object-size 10100000\n max-age 600\n")
def frame(k,f,s,p=b""): return struct.pack(">I",len(p))[1:]+bytes([k,f])+struct.pack(">I",s)+p
def lit(n,v): return b"\x00"+bytes([len(n)])+n+bytes([len(v)])+v
def wait(port):
    for _ in range(500):
        try: socket.create_connection(("127.0.0.1",port)).close(); return
        except OSError: time.sleep(0.02)
errors=[]; count={}
end=time.time()+seconds
def one(i):
    r=random.Random(seed*1000+i)
    while time.time()<end and not errors:
        kind=r.choice(["fast","slow","stall","window","leave","fast-close-window"])
        streams=r.choice([1,10])
        sizes=[r.choice(SIZES if streams==1 else SIZES[:-1]) for _ in range(streams)]
        via=r.choice("cs")
        what=f"{kind} {via} {sizes}"
        try:
            s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,r.choice([4096,65536,1<<20])); s.connect(("127.0.0.1",front)); s.settimeout(30)
            window={"window":r.choice([100,16384,70000]),"fast-close-window":65535}.get(kind,2**31-1)
            if kind=="window" and max(sizes)>1000000: window=70000
            if kind=="window" and max(sizes)>100000: window=max(window,16384)
            pre=frame(4,0,0,struct.pack(">HI",4,window))
            conn_window=window!=2**31-1 and r.random()<0.5
            if not conn_window: pre+=frame(8,0,0,struct.pack(">I",2**31-1-65535))
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+pre)
            want={}
            for n,size in enumerate(sizes):
                sid=1+2*n
                head=b"".join(lit(a,b) for a,b in ((b":method",b"GET"),(b":scheme",b"http"),(b":path",f"/{size}/{via}".encode()),(b":authority",b"a")))
                s.sendall(frame(1,5,sid,head)); want[sid]=(size,hashlib.sha256(),[0])
            buf=b""; got=0; stalls=r.randrange(1,4); leave=r.randrange(0,sum(sizes)+1)
            while want:
                if time.time()>end+15: raise Exception(f"deadline: {got}/{sum(sizes)} window {window} open {len(want)}")
                while len(buf)<9 or len(buf)<9+int.from_bytes(buf[:3],"big"):
                    if kind=="slow": time.sleep(0.001)
                    x=s.recv(r.choice([100,4096,16384,65536]) if sum(sizes)<300000 else 65536)
                    if not x: raise Exception("closed with %d open"%len(want))
                    buf+=x
                n=int.from_bytes(buf[:3],"big"); k,f=buf[3],buf[4]; sid=int.from_bytes(buf[5:9],"big"); p=buf[9:9+n]; buf=buf[9+n:]
                if k==0 and sid in want:
                    size,h,c=want[sid]; h.update(p); c[0]+=n; got+=n
                    if window!=2**31-1 and n:
                        inc=n
                        s.sendall(frame(8,0,sid,struct.pack(">I",inc)))
                        if conn_window: s.sendall(frame(8,0,0,struct.pack(">I",inc)))
                    if kind=="stall" and stalls and r.random()<0.02: stalls-=1; time.sleep(r.choice([0.01,0.2,1.0]))
                    if kind=="leave" and got>=leave: break
                if k in (3,7): raise Exception(f"frame {k} {p!r}")
                if k in (0,1) and f&1 and sid in want:
                    size,h,c=want.pop(sid)
                    if c[0]!=size or h.hexdigest()!=hashlib.sha256(bodies[size]).hexdigest(): raise Exception(f"wrong body {c[0]}/{size}")
                if k==4 and not f&1: s.sendall(frame(4,1,0))
            s.close(); count[kind]=count.get(kind,0)+1
        except Exception as e:
            errors.append(f"{what}: {e!r}")
o=subprocess.Popen([REF,"-db","-f",d+"/o.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
p=subprocess.Popen([binary,"-db","-f",d+"/p.cfg"],stdout=subprocess.DEVNULL,stderr=open(d+"/p.log","w"))
try:
    wait(up); wait(front)
    ts=[threading.Thread(target=one,args=(i,)) for i in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]
    alive=p.poll() is None
    rss=[l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1] if alive else 0
    print("connections",count,"alive",alive,"rss",rss,"errors",errors[:5])
finally:
    p.kill(); o.kill(); p.wait(); o.wait()
    print(open(d+"/p.log").read()[-500:]); subprocess.run(["rm","-rf",d])
sys.exit(1 if errors or not alive else 0)
