#!/usr/bin/env python3
"""System calls a check costs, by call, each build in turn (strace attached once the checks run):
  quiet.sh python3 -B syscalls.py NAME=BINARY... [--servers=1000] [--inter=2s] [--threads=1] [--secs=6] [--kind=tcp|http|agent] [--settle=8]
The reference answers the checks."""
import os, signal, socket, subprocess, sys, tempfile, time, collections
import agent_server
REF="/home/user/upstream/ref/haproxy"
bins = dict(a.split("=",1) for a in sys.argv[1:] if not a.startswith("--"))
o = dict(a[2:].split("=",1) for a in sys.argv[1:] if a.startswith("--"))
servers=int(o.get("servers",1000)); inter=o.get("inter","2s"); threads=int(o.get("threads",1)); secs=float(o.get("secs",6)); kind=o.get("kind","tcp")
def free():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
with tempfile.TemporaryDirectory() as w:
    port=free()
    agent=free()
    globals_, frontend = agent_server.sections(w, agent) if kind=="agent" else ("", "")
    open(w+"/s.cfg","w").write(f"global\n{globals_}  maxconn 8000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port} backlog 4096\n  http-request return status 200\n{frontend}")
    q=dict(stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    a=subprocess.Popen(["taskset","-c","3",REF,"-db","-f",w+"/s.cfg"],stdout=open(w+"/a.log","w"),stderr=subprocess.STDOUT)
    time.sleep(0.5)
    if a.poll() is not None: sys.exit(open(w+"/a.log").read())
    try:
        for name,b in bins.items():
            how=f"agent-check agent-port {agent} agent-inter {inter}" if kind=="agent" else f"check inter {inter}"
            lines="".join(f"  server s{i} 127.0.0.1:{port} {how}\n" for i in range(servers))
            opt="  option httpchk\n" if kind=="http" else ""
            open(w+"/c.cfg","w").write(f"global\n  maxconn 4000\n  nbthread {threads}\ndefaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{free()}\nbackend b\n{opt}{lines}")
            p=subprocess.Popen(["taskset","-c","0-2" if threads>1 else "0",b,"-db","-f",w+"/c.cfg"],**q)
            time.sleep(1); assert p.poll() is None, "ended"
            time.sleep(float(o.get("settle",8)))
            t=subprocess.Popen(["strace","-f","-c","-p",str(p.pid),"-o",w+"/tr"],stderr=subprocess.DEVNULL)
            time.sleep(secs); t.send_signal(signal.SIGINT); t.wait(); p.kill(); p.wait()
            iv=float(inter[:-2])/1000 if inter.endswith("ms") else float(inter[:-1])
            checks=servers*secs/iv
            rows=[]
            for l in open(w+"/tr"):
                f=l.split()
                if len(f)>=5 and f[0].replace('.','').isdigit() and f[-1]!="total":
                    rows.append((f[-1],int(f[3]),int(f[4]) if len(f)==6 else 0))
            if not rows: sys.exit(open(w+"/tr").read()[-2000:] or "nothing traced: did the proxy end?")
            tot=sum(r[1] for r in rows)
            print(f"{name}: per check {tot/checks:.2f}  "+"  ".join(f"{n}={c/checks:.2f}"+(f"(err {e/checks:.2f})" if e else "") for n,c,e in sorted(rows,key=lambda r:-r[1]) if c/checks>=0.01))
    finally:
        a.kill(); a.wait()
