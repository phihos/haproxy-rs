#!/usr/bin/env python3
"""`term_events` and `bc_err` of a stream which gets no connection: no server, connect() failing at once,
refused, timed out. `python3 -B noserver.py BINARY [case...]`, from anywhere; prints what differs from the reference."""
import sys,os,socket,subprocess,time,re,tempfile,threading,difflib,shutil
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'compare-http-exchanges', 'scripts'))
from exchange import free_port
from concurrent.futures import ThreadPoolExecutor
def run(b,case):
    name,mode,back,srv=case
    d=tempfile.mkdtemp(); fe=free_port(); dead=free_port()
    u=socket.socket(socket.AF_UNIX); u.bind(d+"/dead.sock")
    l=socket.socket(); l.bind(("127.0.0.1",0)); l.listen(0); full=l.getsockname()[1]
    hold=[]
    for _ in range(3):
        c=socket.socket(); c.setblocking(False); c.connect_ex(("127.0.0.1",full)); hold.append(c)
    srv=srv.format(dead=dead,d=d,full=full)
    cfg="global\n log stdout format raw daemon\ndefaults\n mode %s\n log global\n timeout client 2s\n timeout server 1s\n timeout connect 300ms\n timeout queue 300ms\n retries 2\nfrontend f\n bind 127.0.0.1:%d\n default_backend b\n log-format \"%%ST %%tsc %%rc te=%%[term_events] e=%%[bc_err] %%[bc_err_str] s=%%s r=%%[bc_reused]\"\nbackend b\n%s%s\n"%(mode,fe,back,srv)
    open(d+"/c.cfg","w").write(cfg)
    p=subprocess.Popen([b,"-db","-f",d+"/c.cfg"],stdout=open(d+"/log","w"),stderr=subprocess.STDOUT)
    time.sleep(0.4); out=[]
    for i in range(2):
        try:
            s=socket.create_connection(("127.0.0.1",fe),timeout=3); s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"); out.append(repr(s.recv(100).split(b"\r\n")[0])); s.close()
        except OSError as e: out.append(type(e).__name__)
        time.sleep(0.2)
    p.kill(); p.wait()
    out+=[x for x in open(d+"/log").read().splitlines() if " te=" in x]
    shutil.rmtree(d)
    return out
CASES=[]
for mode in ("http","tcp"):
    for n,back,srv in (("nosrv",""," server s 127.0.0.1:{dead} disabled"),("none","",""),("dead",""," server s 127.0.0.1:{dead}"),
        ("dead-h2",""," server s 127.0.0.1:{dead} proto h2"),("unix-gone",""," server s unix@/nonexistent"),("unix-dead",""," server s unix@{d}/dead.sock"),
        ("unix-dead-h2",""," server s unix@{d}/dead.sock proto h2"),("timeout",""," server s 127.0.0.1:{full}"),
        ("unix-redispatch"," option redispatch\n"," server s unix@/nonexistent\n server t 127.0.0.1:{dead} disabled"),
        ("usesrv"," http-request set-nice 0\n"," server s 127.0.0.1:{dead} disabled weight 0")):
        if mode=="tcp" and ("h2" in n or n=="usesrv"): continue
        CASES.append((mode+"-"+n,mode,back,srv))
ours=sys.argv[1]; bad=0
names=sys.argv[2:]
cs=[c for c in CASES if not names or c[0] in names]
with ThreadPoolExecutor(4) as ex:
    for c,(a,b) in zip(cs,ex.map(lambda c:(run(os.environ.get('REF','/home/user/upstream/ref/haproxy'),c),run(ours,c)),cs)):
        if a!=b:
            bad+=1; print("===",c[0]); print("\n".join(list(difflib.unified_diff(a,b,lineterm="",n=0))[2:]))
        elif os.environ.get("SHOW"): print(c[0],a)
print(len(cs),"cases",bad,"differ")
