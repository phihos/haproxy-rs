"""Which server of a `mode log` backend each message reaches, under server state changes, through both proxies.

log_backend.py <reference haproxy> <ours> <first seed> <seconds> [udp|tcp]
Messages go in through a `log-forward` section, one at a time. A failing seed again: the same seed and 1 second.
`random` balance is compared by what arrives at all, not by the server."""
import random, select, collections
from common import *

HASHES=["'field(1,\" \")'","'word(2,\" \")'","'field(-1,\" \")'","sdbm","'field(2,:),djb2'","'regsub([0-9],,g)'","'bytes(2,3)'","'word(3,\" \")'","'sha1,hex,bytes(0,4)'","length","'field(9,\" \")'"]

def unframed(data):
    """Without the octet count or the line feed, whichever the server has."""
    n,_,rest=data.partition(b" ")
    return rest if n.isdigit() and int(n)==len(rest) else data.rstrip(b"\n")

def messages_of(data, counted):
    """The messages of one server's stream."""
    if not counted: return data.split(b"\n")[:-1]
    out=[]
    while b" " in data:
        n,_,data=data.partition(b" ")
        if not n.isdigit(): return out+[n+b" "+data]
        out.append(data[:int(n)]); data=data[int(n):]
    return out

def gen_cfg(r,d,transport,ports,spare):
    algo=r.choice(["roundrobin","sticky","log-hash","random",None,"roundrobin","log-hash","sticky"])
    lines=["mode log"]
    if algo=="log-hash": lines.append("balance log-hash "+r.choice(HASHES))
    elif algo: lines.append("balance "+algo)
    if r.random()<0.4: lines.append("hash-type map-based "+r.choice(["sdbm","djb2","wt6","crc32","none"])+r.choice([""," avalanche"]))
    if r.random()<0.3: lines.append("option allbackups")
    pre="udp@" if transport=="udp" else "tcp@"
    servers=[]
    for i,p in enumerate(ports):
        o=""
        if r.random()<0.5: o+=f" weight {r.choice([0,1,2,3,7,256])}"
        if r.random()<0.25: o+=" backup"
        if r.random()<0.08: o+=" disabled"
        if transport=="tcp" and r.random()<0.3: o+=" log-proto octet-count"
        if transport=="tcp" and r.random()<0.2: o+=f" max-reuse {r.choice([0,1,3])}"
        if transport=="tcp" and r.random()<0.2: o+=f" log-bufsize {r.choice([250,400,100000])}"
        lines.append(f"server s{i} {pre}127.0.0.1:{p}{o}")
        servers.append(f"s{i}")
    return algo,lines,servers

def run(binary,seed,tag,transport):
    r=random.Random(seed)
    d=f"{D}/{tag}"; os.makedirs(d,exist_ok=True)
    n=r.choice([1,2,3,3,4])
    kind=socket.SOCK_DGRAM if transport=="udp" else socket.SOCK_STREAM
    socks=[]
    for i in range(n+1):  # the last one is where `set server addr` moves to
        s=socket.socket(socket.AF_INET,kind); s.bind(("127.0.0.1",0))
        if kind==socket.SOCK_STREAM: s.listen(16)
        socks.append(s)
    ports=[s.getsockname()[1] for s in socks[:n]]; spare=socks[n].getsockname()[1]
    algo,lines,servers=gen_cfg(r,d,transport,ports,spare)
    hp=free(socket.SOCK_DGRAM)
    fmt=r.choice(["","format rfc5424 ","format raw ","format rfc3164 "])
    cfg=(f"global\n    stats socket {d}/s.sock level admin\n    nbthread 1\n"
         f"log-forward f\n    dgram-bind 127.0.0.1:{hp}\n    log backend@be len {r.choice([1024,80,4000])} {fmt}local0\n"
         f"backend be\n    "+"\n    ".join(lines)+"\n    timeout connect 1s\n    timeout server 5s\n")
    p=Proxy(binary,cfg,d)
    res=[]
    streams=collections.defaultdict(bytes)
    if not ready(d+"/s.sock"):
        p.kill(); return [b"\n".join(re.sub(rb"\(\d+\)",b"",l) for l in open(d+"/h.err","rb").read().replace(d.encode(),b"D").split(b"\n") if b"NOTICE" not in l)],algo
    conns={}; buffers=collections.defaultdict(bytes)
    def poll(wait):
        """What has arrived, as (server, message)."""
        got=[]; end=time.time()+wait
        while True:
            rs=socks+list(conns)
            ready_,_,_=select.select(rs,[],[],max(0,end-time.time()))
            if not ready_: return got
            for s in ready_:
                if kind==socket.SOCK_DGRAM:
                    got.append((socks.index(s),s.recv(70000)))
                elif s in socks:
                    c,_=s.accept(); conns[c]=socks.index(s)
                else:
                    b=s.recv(70000)
                    if not b: s.close(); buffers.pop(s,None); del conns[s]; continue
                    got.append((conns[s],b))
            if got: end=min(end,time.time()+0.004)
    if kind==socket.SOCK_STREAM: poll(0.3)
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    words=["a","bb","ccc","GET","/x","k:v","12","7","42","é",""]
    for step in range(r.randrange(20,70)):
        if r.random()<0.2:
            s=r.choice(servers)
            cmd=r.choice([f"disable server be/{s}",f"enable server be/{s}",f"set server be/{s} state drain",f"set server be/{s} state ready",
                f"set server be/{s} state maint",f"set weight be/{s} {r.choice(['0','1','3','50%','100%','256'])}",
                f"set server be/{s} addr 127.0.0.1 port {r.choice(ports+[spare])}",f"set server be/{s} health down",f"set server be/{s} health up"])
            if transport=="tcp" and " addr " in cmd: cmd=f"disable server be/{s}"
            def port(m): return b"port #%d"%(ports+[spare]).index(int(m[1])) if int(m[1]) in ports+[spare] else m[0]
            out=re.sub(rb"port (\d+)",port,cli(d+"/s.sock",cmd))
            # C moves a log server's target in a task which may run only after
            # the next message has been read. A second round trip lets it run.
            if " addr " in cmd: cli(d+"/s.sock","show info")
            out=re.sub(rb"from '(\d+)' to '(\d+)'",lambda m:b"from #%d to #%d"%tuple((ports+[spare]).index(int(x)) for x in m.groups()),out)
            res.append((re.sub(r"port (\d+)",lambda m:f"port #{(ports+[spare]).index(int(m[1]))}",cmd),out))
            continue
        m=" ".join(r.choice(words) for _ in range(r.randrange(1,6))).encode()
        u.sendto(b"<13>Jan  1 00:00:00 h t: "+m+r.choice([b"",b"",b"\n"]),("127.0.0.1",hp))
        got=poll(0.15 if kind==socket.SOCK_DGRAM else 0.25)
        if kind==socket.SOCK_STREAM:
            # When a connection delivers is chance: what each server has had is compared at the end.
            for to,b in got: streams[to]+=b
            res.append((step,m))
            continue
        # the framing is the server's, which chance decides here
        if algo in ("random",None): got=[("any",unframed(g[1])) for g in got]
        # only now: the octet count is that of the unmasked message
        got=[(to,mask(b)) for to,b in got]
        res.append((step,m,got))
    if kind==socket.SOCK_STREAM:
        for to,b in poll(1.5): streams[to]+=b
        had={to:[mask(x) for x in messages_of(b,any(l.startswith(f"server s{to} ") and "octet-count" in l for l in lines))] for to,b in streams.items()}
        if algo in ("random",None): had={"any":sorted(x for v in had.values() for x in v)}
        res.append(("delivered",sorted(had.items())))
    for cmd in ["show info","show events","show stat be"]:
        out=cli(d+"/s.sock",cmd)
        if cmd=="show info": out=b"\n".join(l for l in out.split(b"\n") if l.startswith(b"DroppedLogs"))
        if cmd=="show stat be":
            # names, status, weight, act, bck
            out=b"\n".join(b",".join(f for i,f in enumerate(l.split(b",")) if i in (0,1,17,18,19,20)) for l in out.split(b"\n")[1:])
        if cmd=="show events": out=b"\n".join(sorted(l for l in out.split(b"\n") if l.startswith(b"    "))) if False else out
        res.append((cmd,out.replace(d.encode(),b"D")))
    p.kill()
    for s in socks+list(conns): s.close()
    return res,algo

if __name__=="__main__":
    ref,ours,first,seconds=sys.argv[1],sys.argv[2],int(sys.argv[3]),float(sys.argv[4])
    transports=sys.argv[5:] or ["udp","tcp"]
    end=time.time()+seconds; seed=first; bad=0
    count=collections.Counter()
    sample=Sample()
    while True:
        t=transports[seed%len(transports)]
        a,algo=run(ref,seed,f"a{seed}",t); b,_=run(ours,seed,f"b{seed}",t)
        messages=[x for x in a if len(x)==3 or isinstance(x[0],int)]
        had=[x[2] for x in messages if len(x)==3]+[v for x in a if x[0]=="delivered" for _,v in x[1]]
        # The point: a server of the reference got a message.
        sample.add(seed, any(had), a!=b)
        count[(t,algo,"sent")]+=len(messages); count[(t,algo,"arrived")]+=sum(len(v) if t=="tcp" else bool(v) for v in had)
        if a!=b:
            bad+=1
            print("seed",seed,t,algo,"DIFFERS")
            print(open(f"{D}/a{seed}/h.cfg").read())
            for x,y in zip(a,b):
                if x!=y: print("  ref ",repr(x)[:600]); print("  ours",repr(y)[:600]); break
            else: print("  lengths",len(a),len(b),repr((a[len(b):] or b[len(a):])[0])[:600])
        shutil.rmtree(f"{D}/a{seed}",True); shutil.rmtree(f"{D}/b{seed}",True)
        seed+=1
        if sample.over(seed-first, end, bad): break
    for k in sorted(count,key=str): print(*k,count[k])
    print(seed-first,"runs,",bad,"differ")
    sample.print()
