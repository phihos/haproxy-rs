"""Random sequences of commands about servers and backends, sent to the stats
sockets of both proxies; each pair ends at its first different answer.

    cmd_random.py REFERENCE OURS SEED SECONDS [THREADS]

Prints one example of each kind of difference and how many commands were
compared. With one thread (the default) no answer is left to chance. A pair also
ends where ours refuses what it does not serve yet, which is counted apart from
the differences: add such words to the lists to see that nothing gets through.
Directories are made below TMPDIR and removed.
"""
import collections
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = [os.path.abspath(p) for p in sys.argv[1:3]]
seed = int(sys.argv[3])
T = float(sys.argv[4])
THREADS = sys.argv[5] if len(sys.argv) > 5 else "1"
R = random.Random(seed)
CFG="""global
 stats socket %s level admin
 nbthread THREADS
defaults d1
 mode http
 timeout connect 1s
 timeout client 1s
 timeout server 1s
 balance roundrobin
defaults d2 from d1
 mode tcp
 balance leastconn
 default-server weight 7 maxconn 9
defaults d3 from d1
 balance static-rr
defaults d4 from d1
 option httpchk
frontend f
 bind 127.0.0.1:%d
 use_backend b2 if { path /x }
 default_backend b1
backend b1
 default-server inter 5s
 server s1 127.0.0.1:1 check
 server s2 127.0.0.1:2 track s1
 server s3 127.0.0.1:3 disabled weight 5
 use-server s1 if { path /y }
backend b2
 balance static-rr
 server s1 127.0.0.1:1
backend b3
 balance source
 hash-type consistent
 server-template t 1-3 127.0.0.1:80
backend b4
 stick-table type ip size 1k
"""
BE=["b1","b1","b1","b2","b3","b4","f","n1","n1","n2","n2","zz"]; SV=["s1","s2","s3","a","a","b","c","t1","#1","#4","","x"*70,"a!"]
KW=["","check","check inter 100","weight 0","weight 300","weight 256","weight -1","maxconn 5 maxqueue 3","minconn 2","backup","cookie z","id 1","id 9","id 0","id x","track s1","track b1/s1","track b1/s2","track a","track nope/x","disabled","enabled","ssl","ssl verify none","ssl verify none sni str(x) alpn h2","proto h2","proto h1","proto xx","send-proxy","send-proxy-v2","foo","port 80","addr 127.0.0.9","slowstart 5s","on-marked-down shutdown-sessions","observe layer7","observe layer4","error-limit 0","pool-max-conn 0","resolvers r","redir /x","init-addr none","check port 0","rise 0","fall 3","hash-key addr","hash-key id","ws h2","shard 1","init-state up","inter 0","strict-maxconn"]
AD=["127.0.0.1:80"]*8+["127.0.0.1","127.0.0.1:0","127.0.0.1:+1","nohost.invalid:80","","[::1]:80",":80","127.0.0.1:70000","/tmp/x.sock","127.0.0.1:1-5"]
def cmd():
    b=R.choice(BE); n=R.choice(BE[4:]); s=R.choice(SV); bs=f"{b}/{s}"
    return R.choice([lambda:f"add server {bs} {R.choice(AD)} "+" ".join(R.choice(KW) for _ in range(R.choice([0,0,1,1,2,3])))]*8+[lambda:f"del server {bs}",lambda:f"disable server {bs}",lambda:f"disable server {bs}; del server {bs}",lambda:f"enable server {bs}",lambda:f"disable server {bs};purge server {bs}",lambda:f"purge server {bs}",lambda:f"purge all servers {R.choice(['b3','n1','n2','zz','','f'])}",
     lambda:f"add backend {n} from {R.choice(['d1','d1','d2','d3','d4','zz','',''])} {R.choice(['','','mode tcp','mode http','mode log','guid gb','guid','mode','foo bar'])}",lambda:f"add backend {n} from d1",lambda:f"unpublish backend {n}; del backend {n}",lambda:f"unpublish backend {n}; purge backend {n}",lambda:f"publish backend {b}",lambda:f"unpublish backend {b}",lambda:f"del backend {b}",lambda:f"purge backend {b}",
     lambda:f"set server {bs} name {R.choice(['a','r1','s1','a!','','y'*65,'#3'])}",lambda:f"disable server {bs};set server {bs} name {R.choice(['a','b','r1'])}",lambda:f"set server {bs} state {R.choice(['ready','drain','maint','x'])}",lambda:f"set server {bs} weight {R.choice(['5','50%','0','x','300'])}",lambda:f"set server {bs} ssl {R.choice(['on','off','x',''])}",lambda:f"set server {bs} addr 127.0.0.{R.randint(1,9)} port {R.choice(['80','x','0'])}",
     lambda:f"wait 1ms {R.choice(['srv-removable','srv-unknown'])} {bs}",lambda:f"wait 1ms {R.choice(['be-removable','be-unknown'])} {n}",lambda:R.choice(["wait 0","wait","wait -u","wait 1ms","kill","kill unintr","kill x","show defaults","add backend","add server","add server help","show servers state x","show servers conn zz"]),lambda:f"show servers state {b}",lambda:f"get weight {bs}"])()
def ask(p,c):
    u=socket.socket(socket.AF_UNIX);u.settimeout(8);u.connect(p);u.sendall(c.encode()+b"\n");r=b""
    try:
        while (x:=u.recv(65536)): r+=x
    except OSError as e: r+=repr(e).encode()
    return r.decode("latin1")
def norm(c,s):
    s=re.sub(r"\S*/cr\w+/","T/",s)
    if "servers state" in c: s="\n".join(" ".join(f for i,f in enumerate(l.split(" ")) if i not in(9,14)) for l in s.splitlines())
    return s
end=time.time()+T; n=bad=refused=runs=0; kinds=collections.Counter()
# One case of a sample: so many sessions instead of a time.
rounds=int(os.environ.get("ROUNDS", "0")); changed=0; crashed=False
while runs<rounds if rounds else time.time()<end:
    runs+=1; P=[];S=[]
    for i,b in enumerate(BIN):
        d=tempfile.mkdtemp(prefix="cr"); p=d+"/s"; open(d+"/c","w").write(CFG.replace("THREADS", THREADS)%(p,19000+seed%100*2+i)); P.append(subprocess.Popen([b,"-db","-f",d+"/c"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)); S.append(p)
    time.sleep(.4); hist=[]
    for k in range(60):
        c=cmd(); hist.append(c)
        try: a,o=[norm(c,ask(p,c)) for p in S]
        except OSError as e: print("LOST",e,[q.poll() for q in P],hist[-3:]); bad+=1; break
        n+=1
        changed+=any(w in a for w in ("registered", "deleted", "Server removed", "IP changed"))
        if a!=o and "is not served yet" in o:
            refused+=1; break
        if a!=o:
            bad+=1; key=(c.split()[0]+" "+(c.split()[1] if len(c.split())>1 else ""),a[:70] if len(a)<300 else "long"); kinds[key]+=1
            if kinds[key]==1 and len(kinds)<=14:
                x,y=a.splitlines(),o.splitlines(); print("CMD",c[:150],"\n  C   ",[l[:200] for l in x if l not in y][:3],"\n  ours",[l[:200] for l in y if l not in x][:3])
            break
    crashed=crashed or (P[0].poll() or 0)<0
    for q in P: q.kill(); q.wait()
    for p in S: shutil.rmtree(os.path.dirname(p), ignore_errors=True)
print("seed",seed,"runs",runs,"commands",n,"different",bad,"refused",refused)
if rounds:
    # The point: a command of the session changed something in the reference.
    print("SAMPLE "+json.dumps({"cases":[seed],"reached":[seed] if changed else [],"differ":[seed] if bad or refused else [],"crashed":[seed] if crashed else []}))
