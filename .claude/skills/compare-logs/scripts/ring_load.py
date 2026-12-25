"""Many writers on four threads, a ring with one slow server and two `show events -w`: what arrives is whole and in
order, and what is missing was counted.

ring_load.py <reference haproxy> <ours>"""
from common import *

def one(b, size, delay, proto, conns=32, per=600, watchers=2):
    d=D
    ls=socket.socket(); ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); ls.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); ls.bind(("127.0.0.1",0)); sp=ls.getsockname()[1]; ls.listen(8)
    hp=free()
    cfg=f"global\n    stats socket {d}/s.sock level admin\n    nbthread 4\nring r\n    format raw\n    size {size}\n    timeout connect 2s\n    timeout server 30s\n    server s1 127.0.0.1:{sp} {proto}\ndefaults\n    mode http\n    timeout client 60s\n    timeout connect 5s\n    timeout server 5s\nfrontend fe\n    bind 127.0.0.1:{hp}\n    declare capture request len 2000\n    http-request capture req.hdr(x) id 0\n    http-request return status 200\n    log-format \"%[capture.req.hdr(0)]\"\n    log ring@r len 65000 format raw local0\n"
    p=Proxy(b,cfg,d)
    ls.settimeout(5); c,_=ls.accept()
    got=bytearray(); stop=[False]
    def read():
        c.settimeout(1); idle=0
        while idle<3:
            try: x=c.recv(1500)
            except socket.timeout:
                idle+=1 if stop[0] else 0; continue
            except OSError: break
            if not x: break
            got.extend(x); idle=0
            if not stop[0] and delay: time.sleep(delay)
    r=threading.Thread(target=read); r.start()
    ready(d+"/s.sock")
    watch=[]
    def watcher():
        s=socket.socket(socket.AF_UNIX); s.connect(d+"/s.sock"); s.sendall(b"show events r -w\n"); s.settimeout(1); w=bytearray(); watch.append(w)
        n=0
        while not stop[0]:
            try:
                x=s.recv(65536)
                if not x: break
                w.extend(x)
            except socket.timeout: pass
        s.close()
    ws=[threading.Thread(target=watcher) for _ in range(watchers)]; [w.start() for w in ws]
    def writer(k):
        h=socket.create_connection(("127.0.0.1",hp)); h.settimeout(20); buf=b""
        for i in range(per):
            m=b"m%03d.%05d."%(k,i)+bytes([65+k%26])*((i*37+k*11)%300)
            h.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nx: "+m+b"."+m[1:10]+b"\r\n\r\n")
            while b"\r\n\r\n" not in buf: buf+=h.recv(4096)
            buf=buf[buf.index(b"\r\n\r\n")+4:]
        h.close()
    t0=time.time()
    ts=[threading.Thread(target=writer,args=(k,)) for k in range(conns)]; [t.start() for t in ts]; [t.join() for t in ts]
    took=time.time()-t0
    stop[0]=True; r.join(40); [w.join() for w in ws]
    p.kill(); c.close(); ls.close()
    def parse(data, octet):
        if octet:
            msgs=[]; i=0
            while i<len(data):
                j=data.find(b" ",i)
                if j<0: break
                n=int(data[i:j]); msgs.append(bytes(data[j+1:j+1+n])); i=j+1+n
        else: msgs=bytes(data).split(b"\n")[:-1]
        real=0; dropped=0; torn=[]; seen={}
        order=True
        for m in msgs:
            x=re.fullmatch(rb"m(\d{3})\.(\d{5})\.([A-Z]*)\.(\d{3}\.\d{5})",m)
            if x:
                k,i=int(x[1]),int(x[2])
                if x[3]!=bytes([65+k%26])*((i*37+k*11)%300) or x[4]!=b"%03d.%05d"%(k,i): torn.append(m[:80])
                if seen.get(k,-1)>=i: order=False
                seen[k]=i; real+=1
            elif y:=re.fullmatch(rb"(\d+) events? dropped",m): dropped+=int(y[1])
            elif not re.match(rb"Proxy|Server",m): torn.append(m[:80])
        return real,dropped,torn[:3],order
    octet="octet" in proto
    res=parse(got,octet)
    return res, [parse(w,False) for w in watch], round(took,1), conns*per
if __name__=="__main__":
    REF,OURS=sys.argv[1:3]
    for size,delay,proto in ((2000000,0,""),(20000,0.002,""),(2000,0.001,"log-proto octet-count"),(400,0,"")):
        for b,n in ((REF,"ref "),(OURS,"ours")):
            res,w,took,sent=one(b,size,delay,proto)
            print(n,size,delay,proto,"sent",sent,"server(real,dropped,torn,order)",res,"sum",res[0]+res[1]//2,"watchers",w,took,"s",flush=True)
