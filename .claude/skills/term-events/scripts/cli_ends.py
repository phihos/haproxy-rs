#!/usr/bin/env python3
"""Streams of an HTTP/2 server under `set server ... state`, `shutdown sessions`, `addr` and a soft stop: log with
`term_events`, CLI answers, server frames. `python3 -B cli_ends.py BINARY [name-part...]`. A run or two differ by
when the client closed or a port was taken."""
import sys,os,socket,struct,subprocess,time,threading,signal,re,shutil,tempfile
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'compare-http-exchanges', 'scripts'))
from h2frames import *
from exchange import free_port
from concurrent.futures import ThreadPoolExecutor
NAMES={0:"DATA",1:"HEADERS",3:"RST",4:"SETTINGS",6:"PING",7:"GOAWAY",8:"WU"}
def server(l, log, held, t0):
    n=0
    def serve(s,i):
        buf=b""; pre=False
        s.sendall(settings())
        while True:
            try: p=s.recv(65536)
            except OSError as e: log.append("s%d %s"%(i,type(e).__name__)); return
            if not p: log.append("s%d eof"%i); s.close(); return
            buf+=p
            if not pre and len(buf)>=24: buf=buf[24:]; pre=True
            while pre and len(buf)>=9:
                ln=int.from_bytes(buf[:3],"big")
                if len(buf)<9+ln: break
                ft,fl,sid=buf[3],buf[4],int.from_bytes(buf[5:9],"big"); pl,buf=buf[9:9+ln],buf[9+ln:]
                if ft==SETTINGS and not fl&ACK: s.sendall(settings(ack=True))
                elif ft==PING and not fl&ACK: s.sendall(ping(pl,ack=True))
                elif ft==HEADERS:
                    text=decode(pl); log.append("s%d HEADERS %d %s"%(i,sid,text.split(":path=")[-1].split()[0]))
                    if "/hold" in text: held.append((s,sid,False))
                    elif "/part" in text: s.sendall(frame(HEADERS,EH,sid,field(":status","200"))+data(sid,b"part")); held.append((s,sid,True))
                    else: s.sendall(frame(HEADERS,EH,sid,field(":status","200"))+data(sid,b"ok",es=True))
                elif ft in (RST,GOAWAY): log.append("s%d %s %d %s"%(i,NAMES[ft],sid,pl.hex()))
    while True:
        s,_=l.accept(); threading.Thread(target=serve,args=(s,n),daemon=True).start(); n+=1
def cli(path,cmd):
    s=socket.socket(socket.AF_UNIX); s.connect(path); s.sendall(cmd.encode()+b"\n"); o=b""
    while True:
        p=s.recv(65536)
        if not p: break
        o+=p
    return o.decode()
def client(fe,path,out,name):
    def go():
        try:
            s=socket.create_connection(("127.0.0.1",fe)); s.settimeout(3)
            s.sendall(b"GET %s HTTP/1.1\r\nhost: a\r\n\r\n"%path.encode()); got=b""
            while True:
                p=s.recv(4096)
                if not p: out.append("%s eof %r"%(name,got.split(b"\r\n")[0])); break
                got+=p
                if got.endswith(b"0\r\n\r\n") or got.endswith(b"ok"): out.append("%s %r"%(name,got.split(b"\r\n")[0])); break
        except socket.timeout: out.append("%s timeout %r"%(name,got.split(b"\r\n")[0]))
        except OSError as e: out.append("%s %s"%(name,type(e).__name__))
    t=threading.Thread(target=go); t.start(); return t
def run(binary,case):
    name,cmds,reuse,paths,extra=case
    l=socket.socket(); l.bind(("127.0.0.1",0)); l.listen(64); port=l.getsockname()[1]
    log,held,out=[],[],[]
    threading.Thread(target=server,args=(l,log,held,time.time()),daemon=True).start()
    d=tempfile.mkdtemp(); fe=free_port()
    cfg="global\n nbthread 1\n log stdout format raw daemon\n stats socket %s/s level admin\ndefaults\n mode http\n log global\n log-format \"%%HP %%ST %%tsc %%B srv=%%s te=%%[term_events]\"\n timeout client 2s\n timeout server 2s\n timeout connect 1s\n %s\nlisten li\n bind 127.0.0.1:%d\n server s1 127.0.0.1:%d proto h2 %s\n"%(d,reuse,fe,port,extra)
    open(d+"/c.cfg","w").write(cfg)
    lf=open(d+"/log","w")
    p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=lf,stderr=subprocess.STDOUT)
    res=[]
    try:
        time.sleep(0.4); ts=[]
        for i,path in enumerate(paths):
            ts.append(client(fe,path,out,"c%d"%i)); time.sleep(0.15)
        for c in cmds:
            if c=="USR1": p.send_signal(signal.SIGUSR1)
            elif c=="answer":
                for s,sid,begun in held:
                    try: s.sendall((b"" if begun else frame(HEADERS,EH,sid,field(":status","200")))+data(sid,b"ok",es=True))
                    except OSError: pass
            elif c=="new": ts.append(client(fe,"/new",out,"new"))
            elif isinstance(c,float): time.sleep(c)
            else:
                r=cli(d+"/s",c).strip()
                if r: res.append("cli: "+re.sub(r"(127\.0\.0\.1'? (to ')?|port changed from ')\d{3,}","\\1N",r)[:300])
            time.sleep(0.15)
        for t in ts: t.join()
        time.sleep(0.2)
        try:
            st=cli(d+"/s","show stat").splitlines(); names=st[0][2:].split(",")
            for row in st[1:]:
                if not row: continue
                m=dict(zip(names,row.split(",")))
                if m["svname"] in ("s1","BACKEND"): res.append("stat %s "%m["svname"]+" ".join("%s=%s"%(k,m.get(k)) for k in ("status","scur","stot","econ","eresp","wretr","cli_abrt","srv_abrt","idle_conn_cur","safe_conn_cur","used_conn_cur","connect","reuse")))
        except OSError: res.append("stat gone")
        alive=p.poll()
        res.append("exit %s"%alive)
    finally:
        p.kill(); p.wait(); lf.close()
    logs=[re.sub(r"\(\d+\)","(P)",re.sub(r"\[\S+\] ","",x)) for x in open(d+"/log").read().splitlines() if "NOTICE" not in x and "started as the root" not in x and "Automatically" not in x]
    shutil.rmtree(d)
    return sorted(out)+res+sorted(log)+sorted(logs)
CASES=[]
for reuse in ("http-reuse never","http-reuse safe","http-reuse always"):
    r=reuse.split()[1]
    for n,cmds in (("maint",["set server li/s1 state maint",0.2,"show servers conn li","new",0.3,"answer"]),
                   ("kill",["shutdown sessions server li/s1",0.3,"new",0.3,"answer"]),
                   ("softstop",["USR1",0.3,"answer"]),
                   ("drain",["set server li/s1 state drain",0.2,"new",0.3,"answer"]),
                   ("addr",["set server li/s1 addr 127.0.0.2 port 9",0.2,"new",0.3,"answer"]),
                   ("idlemaint",["answer",0.5,"set server li/s1 state maint",0.3,"set server li/s1 state ready",0.2,"new",0.5]),
                   ("idlestop",["answer",0.5,"USR1",0.5])):
        for pn,paths in (("hold",["/hold"]),("two",["/hold","/part"])):
            if n.startswith("idle") and pn=="two": continue
            CASES.append(("%s-%s-%s"%(n,pn,r),cmds,reuse,paths,""))
if __name__=="__main__":
    names=sys.argv[2:]
    cs=[c for c in CASES if not names or any(x in c[0] for x in names)]
    ours=sys.argv[1]; R=os.environ.get('REF','/home/user/upstream/ref/haproxy')
    def one(c): return c[0],run(R,c),run(ours,c)
    bad=0
    with ThreadPoolExecutor(6) as ex:
        for n,a,b in ex.map(one,cs):
            if a!=b:
                bad+=1; print("===",n)
                import difflib
                print("\n".join(list(difflib.unified_diff(a,b,lineterm="",n=0))[2:]))
    print(len(cs),"cases,",bad,"differ")
