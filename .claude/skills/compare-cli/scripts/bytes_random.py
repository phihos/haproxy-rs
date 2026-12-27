#!/usr/bin/env python3
"""Random commands whose arguments hold bytes above 127 and control characters,
against a configuration whose names hold such bytes where C allows them.

    bytes_random.py <reference haproxy> <ours> <seed> <commands>

Prints the first example of each kind of difference, then the count. The
reference against itself gives 0. Masked: help lists after an unknown command
(they depend on which commands each side has), clocks and addresses. Left out:
`#` in words (`disable frontend #x` finds by id in C, and pauses the CLI).
"""
import collections,os,random,re,shutil,socket,subprocess,sys,tempfile,time
A,B=sys.argv[1],sys.argv[2]; seed=int(sys.argv[3]); cases=int(sys.argv[4])
CFG=b'''global
  stats socket @D@/s.sock level admin
  nbthread 1
  lua-load @D@/r.lua
resolvers r
  nameserver n1 127.0.0.1:1
defaults
  mode http
  timeout client 3s
  timeout server 3s
  timeout connect 1s
cache c\xe9\x01\xff
  total-max-size 1
frontend f
  bind 127.0.0.1:@P@ name l\xe9\xff
  default_backend b
backend b
  server s \xe9h\xff.test:80 resolvers r init-addr none
  server s2 127.0.0.1:1 cookie ck\xe9
  cookie SRV insert
  stick-table type string size 10
  http-request set-header x %[str(a),map(@D@/m\xe9)]
backend b2
  server a 127.0.0.1:1
'''
LUA=b'''core.register_cli({"do\xe9","th\x01g"}, "do\xe9 th\x01g : a bytes command \xff", function(a) a:send("cli ran\\n") end)
core.register_cli({"doe","\xff\xfe"}, "doe \xff\xfe : \xc3\xa9", function(a) a:send("plain ran\\n") end)
'''
R=random.Random(seed)
ATOMS=[b";",b"a",b"b",b"z",b"\xe9",b"\xff",b"\x80",b"\xc3\xa9",b"\xc3",b"\x01",b"\x7f",b"\t",b"\r",b"%",b"s",b"'",b'"',b"\\",b".",b"-",b"/",b"<",b">",b"*",b"1",b"80",b":",b"_",b"=",b"%s",b"{}"]
def word():
    return b"".join(R.choice(ATOMS) for _ in range(R.randint(1,6)))
def pick(*l):
    return R.choice(list(l)+[word()])
T=[
 lambda:b"set server b/s fqdn "+pick(b"x.test",b"\xe9h\xff.test"),
 lambda:b"set server b/s2 fqdn "+word(),
 lambda:b"set server "+pick(b"b/s",b"b/s2")+b" addr "+word()+pick(b"",b" port 80",b" port "+word()),
 lambda:b"set server b/s2 agent-addr "+word(),
 lambda:b"set server b/s2 "+pick(b"agent-port",b"check-port",b"check-addr",b"agent-send",b"health",b"agent",b"state",b"weight",b"ssl",b"name")+b" "+word(),
 lambda:b"set server "+word()+b" state ready",
 lambda:b"set server b/"+word()+b" state ready",
 lambda:b"set server b/s "+word(),
 lambda:b"add server b2/"+word()+b" 127.0.0.1:1",
 lambda:b"add server b2/n "+word(),
 lambda:b"add server b2/n 127.0.0.1:1 "+pick(b"cookie",b"weight",b"track",b"id",b"check",b"source",b"sni",b"namespace",b"resolvers",b"guid")+b" "+word(),
 lambda:b"add server b2/n 127.0.0.1:1 "+word(),
 lambda:b"del server b/"+word(),
 lambda:b"add backend "+word()+b" from "+pick(b"d",word()),
 lambda:b"purge backend "+word(),
 lambda:b"del backend "+word(),
 lambda:b"httpclient "+pick(b"-"+word(),b"GET",b"--")+pick(b"",b" "+word()),
 lambda:word(),
 lambda:b"show "+word(),
 lambda:b"help "+word()+b" "+word(),
 lambda:b"do\xe9 "+pick(b"th\x01g",word()),
 lambda:b"doe "+pick(b"\xff\xfe",word()),
 lambda:b"show servers state "+pick(b"b",b"",word()),
 lambda:b"show servers conn b",
 lambda:b"show cache",
 lambda:b"show stat",
 lambda:b"show stat "+word()+b" 7 -1",
 lambda:b"show map "+pick(b"@D@/m\xe9",word()),
 lambda:b"add map @D@/m\xe9 "+word()+b" "+word(),
 lambda:b"set map @D@/m\xe9 "+word()+b" "+word(),
 lambda:b"del map @D@/m\xe9 "+word(),
 lambda:b"get map @D@/m\xe9 "+word(),
 lambda:b"set table b key "+word()+b" data.gpc0 1",
 lambda:b"set table "+word()+b" key a data.gpc0 1",
 lambda:b"show table b key "+word(),
 lambda:b"show table "+word(),
 lambda:b"clear table b key "+word(),
 lambda:b"disable frontend "+word(),
 lambda:b"set maxconn frontend "+word()+b" 1",
 lambda:b"set maxconn frontend f "+word(),
 lambda:b"set severity-output "+word(),
 lambda:b"set timeout cli "+word(),
 lambda:b"shutdown sessions server "+word(),
 lambda:b"shutdown session "+word(),
 lambda:b"show sess "+word(),
 lambda:b"show errors "+word(),
 lambda:b"set var proc."+word()+b" str("+word()+b")",
 lambda:b"get var proc."+word(),
 lambda:b"get weight b/"+word(),
 lambda:b"wait 1ms srv-removable b/"+word(),
 lambda:b"wait "+word(),
 lambda:b"show events "+word(),
 lambda:b"clear map "+word(),
 lambda:b"show acl "+word(),
 lambda:b"set ssl cert "+word(),
 lambda:b"enable agent b/"+word(),
 lambda:b"debug counters "+word(),
 lambda:b"prompt "+word(),
 lambda:b"set rate-limit connections global "+word(),
 lambda:b"show resolvers "+pick(b"r",word()),
 lambda:b"show peers "+word(),
]
def ask(path,c):
    u=socket.socket(socket.AF_UNIX);u.settimeout(8);u.connect(path)
    try:
        u.sendall(c+b"\n");u.shutdown(socket.SHUT_WR);r=b""
        while (x:=u.recv(65536)): r+=x
    except OSError as e: r=repr(e).encode()
    return r
def norm(c,s,d):
    s=s.replace(d.encode(),b"@D@")
    s=re.sub(rb"0x[0-9a-f]+",b"0x?",s)
    s=re.sub(rb"\[\d\d/\w+/\d{4}:[\d:.]+\]",b"[T]",s)
    if c.startswith(b"show servers state"): s=b"\n".join(b" ".join(f for i,f in enumerate(l.split(b" ")) if i not in(9,)) for l in s.split(b"\n"))
    if c.startswith(b"show stat"): s=b"\n".join(b",".join(l.split(b",")[:2]+l.split(b",")[17:20]) for l in s.split(b"\n"))
    if c.startswith(b"show map") or c.startswith(b"show table"): s=re.sub(rb"exp=\d+",b"exp=?",s)
    if c.startswith(b"show servers state"): s=b"\n".join(b" ".join(f for i,f in enumerate(l.split(b" ")) if i!=6) for l in s.split(b"\n"))
    s=b"\n".join(l for l in s.split(b"\n") if not (l.startswith(b"  ") and (b":" in l or b"]" in l)) or b"bytes command" in l or b"doe " in l)
    out=[];drop=False
    for l in s.split(b"\n"):
        if l.startswith(b"Unknown command: '"): drop=not l.startswith(b"Unknown command: 'do")
        elif not l.startswith(b"  "): drop=False
        if not (drop and l.startswith(b"  ")): out.append(l)
    return b"\n".join(out)
n=bad=0; kinds={}; k=0
while k<cases:
    P=[];D=[]
    for i,b in enumerate((A,B)):
        d=tempfile.mkdtemp(prefix="rmb"); D.append(d)
        open(d+"/c","wb").write(CFG.replace(b"@D@",d.encode()).replace(b"@P@",str(20000+(seed%500)*2+i).encode()))
        open(d+"/r.lua","wb").write(LUA); open(os.fsencode(d)+b"/m\xe9","wb").write(b"a 1\n\xe9 \xff\n")
        P.append(subprocess.Popen([b,"-db","-f",d+"/c"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE))
    for d,p in zip(D,P):
        for _ in range(200):
            if os.path.exists(d+"/s.sock") or p.poll() is not None: break
            time.sleep(.02)
    time.sleep(.1)
    hist=[]
    for _ in range(40):
        if k>=cases: break
        c=R.choice(T)(); k+=1; hist.append(c)
        try: a,o=[norm(c,ask(d+"/s.sock",c.replace(b"@D@",d.encode())),d) for d in D]
        except OSError as e: print("LOST",e,[p.poll() for p in P],hist[-3:]); bad+=1; break
        n+=1
        if a!=o:
            bad+=1; key=b" ".join(c.split()[:2])[:30] if c else b""
            key=(c.split()[:1], a[:30])
            if str(key) not in kinds:
                kinds[str(key)]=1
                if len(kinds)<=25: print("CMD",c,"\n  A",a[-300:],"\n  B",o[-300:])
            if P[0].poll() is not None: break
    errs=[]
    for p,d in zip(P,D):
        p.kill(); e=p.communicate()[1]
        errs.append([norm(b"",re.sub(rb"\(\d+\)",b"",l),d) for l in e.split(b"\n") if (b"[ALERT]" in l or b"[WARNING]" in l or b"[NOTICE]" in l) and not any(w in l for w in (b"version is",b"path to",b"started as the root",b"set it",b"maxconn to"))])
        shutil.rmtree(d,ignore_errors=True)
    if errs[0]!=errs[1]:
        a,o=errs
        x=collections.Counter(a)-collections.Counter(o); y=collections.Counter(o)-collections.Counter(a)
        if x or y:
            bad+=1
            key=("stderr",str(list(x)[:1])[:40],str(list(y)[:1])[:40])
            if str(key) not in kinds:
                kinds[str(key)]=1; print("STDERR only A",list(x)[:4],"\n  only B",list(y)[:4])
print("seed",seed,"commands",n,"different",bad)
