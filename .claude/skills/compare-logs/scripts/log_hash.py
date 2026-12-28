"""What the converters of `log-hash` leave of a received message: random chains, through both proxies.

log_hash.py <reference haproxy> <ours> <first seed> <seconds>
C's converters write into the trash chunks, and a `log-forward` message lies in one of them: what arrives at
the servers is compared byte for byte. A failing seed again: the same seed and 1 second."""
import random, select
from common import *

SAME=["lower","upper",'word(1," ")','word(2," ")','word(-1," ",2)','field(2," ")','field(-1,":")',"bytes(0,4)",
      "bytes(3)","bytes(2,9)","ltrim(ab)","rtrim(c2)","cut_crlf",'param(k,";")',"reverse","reverse_dom","url_enc",
      "url_dec","url_dec(1)","json","regsub(a,XYZ,g)","regsub(b,)",'tr(a-c,x-z)','tr(a-b,"",d)',"host_only",
      'concat("-",,x)','add_item(":",,zz)',"debug(x,r1)"]
MAKE=["hex","base64","ub64enc","base2","sha1","sha2","sha2(512)","digest(md5)","hmac(sha1,a2V5)",
      'be2hex(":",2)',"be2hex",'be2dec(",",2)','le2dec(".",4)',"be_sort(2)","b64dec","ub64dec",
      "aes_cbc_enc(128,MTIzNDU2Nzg5MDEyMzQ1Ng==,MTIzNDU2Nzg5MDEyMzQ1Ng==)"]
NUMBER=["crc32","djb2","sdbm","length","wt6","xxh32","hex2i","port_only"]
AFTER=["add(1)","htonl","ltime(%S)","utime(%s)","ms_utime(%M)","http_date","bool","and(7)"]

def chain(r):
    out=[]
    for _ in range(r.choice([1,2,2,3,3,4])):
        k=r.random()
        out.append(r.choice(SAME if k<0.4 else MAKE if k<0.75 else NUMBER) )
        if out[-1] in NUMBER and r.random()<0.6: out.append(r.choice(AFTER))
    return ",".join(out)

def message(r):
    words=["a","bb","ccc","abcabc","k=v;k=w","12","x:80","[::1]:5","a.b.c","é",'"q\\',"%41+%2f","YWI=","cafe", ""]
    m=" ".join(r.choice(words) for _ in range(r.randrange(1,7))).encode()
    if r.random()<0.04: m*=r.choice([40,400])
    head=r.choice([b"<13>Jan  1 00:00:00 h t: ",b"<13>Jan  1 00:00:00 hh tag[12]: ",
                   b"<13>1 2020-01-01T00:00:00Z host app 7 m1 [a b] ",b"<13>1 - h app - - - ",b"<13>",b""])
    return head+m

def run(binary,d,seed,expr,checked=False):
    r=random.Random(seed)
    os.makedirs(d,exist_ok=True)
    socks=[]
    for i in range(3):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); socks.append(s)
    ports=[s.getsockname()[1] for s in socks]
    up,tp=free(socket.SOCK_DGRAM),free()
    fmt=lambda: r.choice(["format raw","format rfc5424","format rfc3164","format priority","format short",""])
    loggers=[f"log backend@be len 4000 {fmt()} local0"]
    if r.random()<0.35: loggers.append(f"log backend@be len 2000 {fmt()} local1")
    if r.random()<0.3: loggers.insert(r.randrange(len(loggers)+1),f"log 127.0.0.1:{ports[2]} len 4000 {fmt()} local2")
    cfg=("global\n    nbthread 1\nring r1\n    size 100000\n"
         f"log-forward f\n    dgram-bind 127.0.0.1:{up}\n    bind 127.0.0.1:{tp}\n    "+"\n    ".join(loggers)+
         f"\nbackend be\n    mode log\n    balance log-hash '{expr}'\n"
         f"    server a udp@127.0.0.1:{ports[0]}\n    server b udp@127.0.0.1:{ports[1]}\n")
    open(f"{d}/h.cfg","w").write(cfg)
    if checked:
        return subprocess.run([binary,"-c","-f",f"{d}/h.cfg"],capture_output=True,timeout=10).returncode==0
    p=Proxy(binary,cfg,d)
    res=[]
    for i in range(100):
        try: c=socket.create_connection(("127.0.0.1",tp),timeout=1); break
        except OSError: time.sleep(0.03)
    else:
        p.kill(); return ["no start"]
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    def poll():
        got=[]; end=time.time()+0.08
        while True:
            ready_,_,_=select.select(socks,[],[],max(0,end-time.time()))
            if not ready_: return got
            for s in ready_: got.append((socks.index(s),mask(s.recv(70000))))
            if got: end=min(end,time.time()+0.004)
    for step in range(r.randrange(3,9)):
        # Or a busy proxy finds the next datagram in the same read, and takes its chunks on from there.
        time.sleep(0.03)
        m=message(r)
        if r.random()<0.35:
            c.sendall(m+b"\n" if m.startswith(b"<") else b"%d %s"%(len(m),m) if m else b"1 x")
        else:
            u.sendto(m,("127.0.0.1",up))
        res.append((step,m,sorted(poll(),key=lambda g:g[0])))
    if not p.alive(): res.append("died")
    c.close(); p.kill()
    for s in socks+[u]: s.close()
    return res

if __name__=="__main__":
    ref,ours,first,seconds=sys.argv[1],sys.argv[2],int(sys.argv[3]),float(sys.argv[4])
    end=time.time()+seconds; seed=first; bad=cases=arrived=0
    while True:
        expr=chain(random.Random(seed*7+1))
        d=f"{D}/{seed}"
        if run(ref,d+"c",seed,expr,True):
            a=run(ref,d+"a",seed,expr); b=run(ours,d+"b",seed,expr)
            cases+=1; arrived+=any(len(x)==3 and x[2] for x in a)
            if a!=b:
                bad+=1
                print("seed",seed,"DIFFERS",expr)
                print(open(f"{d}a/h.cfg").read())
                for x,y in zip(a,b):
                    if x!=y: print("  ref ",repr(x)[:500]); print("  ours",repr(y)[:500]); break
                else: print("  lengths",len(a),len(b),a[len(b):],b[len(a):])
        for k in "abc": shutil.rmtree(d+k,True)
        seed+=1
        if time.time()>=end or bad>=6: break
    print(seed-first,"seeds",cases,"accepted",arrived,"arrived",bad,"differ")
