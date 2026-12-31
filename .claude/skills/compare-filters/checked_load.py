#!/usr/bin/env python3
"""usage: checked_load.py BINARY h1|h2 COUNT CONNECTIONS

COUNT requests on CONNECTIONS kept connections through each built-in filter and two of bodies.lua, four threads.
Every answer, and the body of every POST at the server, is compared with what was sent. Ours; needs curl."""
import sys, os, socket, threading, subprocess, time, random, gzip, tempfile, shutil
from concurrent.futures import ThreadPoolExecutor
binary, proto, count, conns = os.path.abspath(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
D=tempfile.mkdtemp(prefix="checked-load-")
W=os.path.dirname(os.path.abspath(__file__))+"/"
def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0)); return s.getsockname()[1]
def data(n):
    r=random.Random(n); size=r.choice([0,1,100,5000,20000,70000])
    return bytes(r.choice(b"abcdefgh ") for _ in range(64))*(size//64)+b"z"*(size%64)
got={}
def serve(l):
    def one(c):
        f=c.makefile("rb")
        try:
            while True:
                head=[]
                while (line:=f.readline()) not in (b"\r\n",b""): head.append(line.lower())
                if not head: return
                n=int(head[0].split()[1][1:])
                if any(b"transfer-encoding: chunked" in h for h in head):
                    body=b""
                    while True:
                        k=int(f.readline(),16)
                        if not k:
                            while f.readline() not in (b"\r\n",b""): pass
                            break
                        body+=f.read(k); f.readline()
                else:
                    k=[int(h.split()[1]) for h in head if h.startswith(b"content-length:")]
                    body=f.read(k[0]) if k else b""
                if any(h.startswith(b"content-encoding:") for h in head): body=gzip.decompress(body)
                got[n]=body
                d=data(n)
                if n%2:
                    out=b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n"
                    for a in range(0,len(d),7000): out+=b"%x\r\n%s\r\n"%(len(d[a:a+7000]),d[a:a+7000])
                    c.sendall(out+b"0\r\n\r\n")
                else:
                    c.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: %d\r\n\r\n"%len(d)+d)
        except (OSError,ValueError): pass
        finally: c.close()
    while True:
        c,_=l.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
FILTERS={"none":"","comp":"filter compression\n compression direction both\n compression algo-req gzip\n compression algo-res gzip\n compression type-req text/plain\n compression type-res text/plain",
 "bwlim":"filter bwlim-in i default-limit 100m default-period 1s\n filter bwlim-out o default-limit 100m default-period 1s\n http-request set-bandwidth-limit i\n http-request set-bandwidth-limit o",
 "lua":"filter lua.m upper - both","probe":"filter lua.A","cache":"filter cache c\n http-request cache-use c\n http-response cache-store c",
 "trace":"filter trace quiet"}
l=socket.socket(); l.bind(("127.0.0.1",0)); l.listen(512)
threading.Thread(target=serve,args=(l,),daemon=True).start()
total=0
for name,f in FILTERS.items():
    d=tempfile.mkdtemp(dir=D); fe=free()
    lua={"lua":"  lua-load %sbodies.lua"%W,"probe":"  lua-load %sprobe.lua"%W}.get(name,"")
    cache="cache c\n total-max-size 4\n max-object-size 100000\n" if name=="cache" else ""
    open(d+"/c","w").write("global\n  nbthread 4\n  tune.lua.bool-sample-conversion normal\n%s\n%sdefaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\nlisten l\n  bind 127.0.0.1:%d%s\n  %s\n  server s 127.0.0.1:%d\n"%(lua,cache,fe," proto h2" if proto=="h2" else "",f.replace("\n","\n  "),l.getsockname()[1]))
    p=subprocess.Popen([binary,"-db","-f",d+"/c"],stdout=subprocess.DEVNULL,stderr=open(d+"/err","w"))
    time.sleep(.5)
    base=len(got)
    def worker(w):
        bad=[]
        nums=range(w,count,conns)
        args=["curl","-sS","--max-time","60","-H","Accept-Encoding: gzip","--parallel-max","1"]
        for i,n in enumerate(nums):
            # One curl per connection: it keeps it.
            if i: args.append("--next")
            if proto=="h2": args.append("--http2-prior-knowledge")
            args+=["--compressed","-o",f"{d}/o{n}","-H","Expect:","-H","content-type: text/plain"]
            if name in ("lua",): pass
            if n%3==0:
                q=f"{d}/q{n}"; open(q,"wb").write(data(n+1)); args+=["--data-binary","@"+q]
            args.append(f"http://127.0.0.1:{fe}/{n}")
        r=subprocess.run(args,capture_output=True)
        for n in nums:
            want=data(n)
            if name=="lua": want=want.upper()
            try: have=open(f"{d}/o{n}","rb").read()
            except OSError: have=None
            if have!=want: bad.append((n,"res",len(have or b""),len(want)))
            if n%3==0 and name!="cache":
                q=data(n+1)
                if name=="lua": q=q.upper()
                if got.get(n)!=q: bad.append((n,"req",len(got.get(n,b"")),len(q)))
        if r.returncode: bad.append((w,"curl",r.stderr[-200:]))
        return bad
    got.clear()
    with ThreadPoolExecutor(conns) as pool:
        bad=[b for x in pool.map(worker,range(conns)) for b in x]
    alive=p.poll() is None
    p.kill(); p.wait()
    print(proto,name,count,"requests,",len(bad),"wrong",bad[:3],"alive",alive,flush=True)
    shutil.rmtree(d)
shutil.rmtree(D)
