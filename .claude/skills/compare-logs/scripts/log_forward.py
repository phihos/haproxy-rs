"""Random syslog messages through `log-forward` (UDP, unix datagrams, TCP split anywhere) of both proxies.

log_forward.py <reference haproxy> <ours> <first seed> <seconds>
A failing seed again: the same seed and 1 second."""
import random
from common import *

def pick(r,*a): return r.choice(a)
def gen(r):
    words=lambda: r.choice([b"h",b"host.example",b"-",b"app",b"a b",b"x"*r.choice([1,60,200]),b"",b"tag:",b"t[1]:",b"[",b"]",b":",b"\xc3\xa9",b"\x00",b"a\nb",b"\r"])
    pri=pick(r,b"<134>",b"<0>",b"<191>",b"<192>",b"<13>",b"<7>",b"<>",b"<1a>",b"<",b"",b"<00134>",b"<999999999999>")
    if r.random()<0.45:
        date=pick(r,b"2026-10-06T01:02:03Z",b"2026-10-06T01:02:03.123456+02:00",b"2026-10-06T01:02:03-05:30",b"-",b"2026-10-06T01:02:03.Z",b"2026-10-06T01:02:03.12x",b"2026-10-06T01:02:03+0200",b"2026-13-99T99:99:99Z",b"garbage-garbage-garbage",b"2026",b"2026-10-06T01:02:03")
        sd=pick(r,b"-",b"[a b=\"c\"]",b"[a][b]",b"[a b=\"]\\]\"]",b"[",b"[a]x",b"x",b"",b"[a] [b]",b"-x")
        parts=[pri+pick(r,b"1",b"1",b"2",b"",b"11"),date]+[words() if r.random()<0.3 else pick(r,b"h",b"-",b"app",b"42") for _ in range(4)]+[sd]
        if r.random()<0.2: parts=parts[:r.randrange(1,len(parts))]
        m=b" ".join(parts)+pick(r,b" msg",b" ",b"",b" two words",b"  lead")
    else:
        date=pick(r,b"Oct  6 01:02:03",b"Jan 31 23:59:59",b"Foo  6 01:02:03",b"Oct 6 01:02:03",b"Oct  6 01:02:03.5",b"Dec 99 99:99:99")
        host=pick(r,b"h",b"",words())
        tag=pick(r,b"tag: ",b"tag[12]: ",b"tag[: ",b"[12]: ",b"tag]: ",b"tag[1]x: ",b"a[1][2]: ",b"tag:x ",b"tag ",b"",b"t[]: ",b"ta[g: ",b":  ",b"tag:")
        m=pri+date+pick(r,b" ",b"  ",b"")+host+pick(r,b" ",b"")+tag+pick(r,b"hello",b"",b"x y ")
    if r.random()<0.15:
        m=bytearray(m)
        for _ in range(r.randrange(1,4)):
            if m: m[r.randrange(len(m))]=r.randrange(256)
        m=bytes(m)
    if r.random()<0.15: m=m[:r.randrange(len(m)+1)]
    if r.random()<0.02: m+=b"z"*r.choice([1000,20000])
    return m
def run(b,seed,tag):
    r=random.Random(seed)
    d=f"{D}/{tag}"; os.makedirs(d,exist_ok=True)
    tp=free(); hp=free(socket.SOCK_DGRAM)
    out=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); out.bind(("127.0.0.1",0)); out.settimeout(0.25); op=out.getsockname()[1]
    ux=d+"/in.sock"
    fmts=["","format rfc5424 ","format rfc3164 ","format raw ","format priority ","format short ","format iso ","format local ","format timed "]
    opts=""
    if r.random()<0.6: opts+="    option host "+r.choice(["replace","fill","keep","append"])+"\n"

    if r.random()<0.1: opts+="    option dont-parse-log\n"
    ntf=r.random()<0.2
    if ntf: opts+="    option assume-rfc6587-ntf\n"
    logs=f"    log 127.0.0.1:{op} len 65000 {r.choice(fmts)}local0\n"
    if r.random()<0.3: logs+=f"    log 127.0.0.1:{op} len {r.choice([80,100,300])} {r.choice(fmts)}local7 {r.choice(['info','debug','err','notice debug','info emerg'])}\n"
    if r.random()<0.2: logs+=f"    log 127.0.0.1:{op} {r.choice(fmts)}sample 1,3:4 daemon\n"
    ring=""; kinds=["raw","rfc5424","rfc3164","short","priority","iso","timed","local"]
    if r.random()<0.4:
        ring=f"ring r\n    format {r.choice(kinds)}\n    size {r.choice([300,4000,100000])}\n"
        logs+=f"    log ring@r len 65000 {r.choice(fmts)}local1\n"
    cfg=f"global\n    stats socket {d}/s.sock level admin\n    nbthread 1\n{ring}log-forward f\n    bind 127.0.0.1:{tp}\n    dgram-bind 127.0.0.1:{hp}\n    dgram-bind {ux}\n    timeout client 2s\n{opts}{logs}"
    p=Proxy(b,cfg,d)
    if not ready(d+"/s.sock"):
        p.kill(); return [open(d+"/h.err","rb").read()]
    res=[]
    def got():
        g=[]
        while True:
            try: g.append(mask(out.recv(70000)))
            except socket.timeout: return sorted(g)
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    uu=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
    for i in range(60):
        m=gen(r)
        if r.random()<0.1:
            time.sleep(0.02)
            try: uu.sendto(m,ux); time.sleep(0.02)
            except OSError as e: res.append(str(e))
        else: u.sendto(m,("127.0.0.1",hp))
        if i%20==19: res.append(got())
    for i in range(8):
        data=b""
        for _ in range(r.randrange(1,6)):
            m=gen(r)
            if r.random()<0.45: data+=(b"%d "%(len(m)+r.choice([0]*12+[1,-1])))+m
            elif r.random()<0.03: data+=pick(r,b"0 ",b"x",b"99999999999 ",b"500 ",b"12a ")+m
            else:
                if not ntf and not m.startswith(b"<"): m=b"<5>"+m
                data+=m.replace(b"\n",b" ")+pick(r,b"\n",b"\r\n",b"\n",b"")
        rc=random.Random(seed*100+i)
        s=socket.create_connection(("127.0.0.1",tp))
        try:
            at=0
            while at<len(data):
                n=rc.choice([1,2,3,7,50,500,5000,30000])
                s.sendall(data[at:at+n]); at+=n
                if n<50 and at<200: time.sleep(0.002)
            s.shutdown(socket.SHUT_WR); s.settimeout(1.5)
            try: end=s.recv(10)
            except socket.timeout: end="open"
            except OSError as e: end="closed"
        except OSError: end="closed"
        s.close(); res.append((end if end!=b"" else "closed",got()))
    if ring: res.append(mask(cli(d+"/s.sock","show events r -r")))
    res.append([l for l in cli(d+"/s.sock","show info").split(b"\n") if l.startswith(b"CumRecv")])
    res.append(p.alive()); p.kill()
    return res
if __name__=="__main__":
    ref,ours=sys.argv[1:3]; base=int(sys.argv[3]); secs=float(sys.argv[4])
    bad=0; n=0; t=time.time()
    sample=Sample()
    while not sample.over(n, t+secs, 0):
        seed=base+n; n+=1
        a={}
        th=threading.Thread(target=lambda: a.__setitem__(0,run(ref,seed,"r"))); th.start()
        b=run(ours,seed,"o"); th.join(); a=a[0]
        # The point: something the reference was sent came out again.
        sample.add(seed, any(isinstance(x,tuple) and x[1] or isinstance(x,list) and x for x in a[:-2]), a!=b)
        if a!=b:
            bad+=1
            if bad<=2:
                print("SEED",seed,len(a),len(b))
                print(open(D+"/o/h.cfg").read())
                for i,(x,y) in enumerate(zip(a,b)):
                    if x!=y:
                        print(" step",i,"\n  ref",repr(x)[:900],"\n  our",repr(y)[:900])
                        break
    print("bad",bad,"of",n)
    sample.print()
