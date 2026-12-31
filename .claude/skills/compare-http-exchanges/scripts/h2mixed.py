#!/usr/bin/env python3
"""Latency of light HTTP/2 requests while other connections download bodies of 1 MB, over TLS.

    .claude/skills/catch-up/quiet.sh python3 -B h2mixed.py ROUNDS LABEL=BINARY...     THREADS=, HC= (heavy connections)

20 connections of 25 requests a second each for 5 s, beside `HC` connections of h2load which download all they can. A line:
p50, p99 and p999 of the light requests in microseconds, how many there were, and the downloads a second; then the medians.
A round whose downloads are far below the others' says nothing: the machine was busy."""
import os, socket, subprocess, sys, tempfile, time, statistics, shutil
d=tempfile.mkdtemp(prefix="h2mixed-")
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
O,F=port(),port()
H="global\n nbthread %s\ndefaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 5s\n"
open(d+"/o.cfg","w").write(H%1+f"frontend o\n mode haterm\n bind 127.0.0.1:{O}\n")
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -keyout {d}/k -out {d}/c 2>/dev/null; cat {d}/c {d}/k > {d}/pem",shell=True,check=True)
T=os.environ.get("THREADS","1")
open(d+"/p.cfg","w").write(H%T+f"frontend f\n bind 127.0.0.1:{F} ssl crt {d}/pem alpn h2\n default_backend b\nbackend b\n server s 127.0.0.1:{O}\n")
o=subprocess.Popen(["taskset","-c","1","/home/user/upstream/ref/haproxy","-db","-f",d+"/o.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
url=f"https://127.0.0.1:{F}/?s="
res={}
def ticks(pid):
    f=open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split(); return (int(f[11])+int(f[12]))/os.sysconf("SC_CLK_TCK")
try:
    for r in range(int(sys.argv[1])):
        for nb in sys.argv[2:]:
            n,b=nb.split("=",1)
            p=subprocess.Popen(["taskset","-c","0",b,"-db","-f",d+"/p.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(200):
                try: socket.create_connection(("127.0.0.1",F),1).close(); break
                except OSError: time.sleep(0.05)
            heavy=subprocess.Popen(["taskset","-c","2","h2load","-c",os.environ.get("HC","4"),"-m","2","-D","7",url+"1m"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            time.sleep(1)
            log=d+"/log"
            if os.path.exists(log): os.unlink(log)
            c0=ticks(p.pid)
            subprocess.run(["taskset","-c","3","h2load","-c","20","-m","1","--rps","25","-D","5","--log-file",log,url+"100"],capture_output=True,timeout=40)
            out=heavy.communicate(timeout=30)[0]
            cpu=ticks(p.pid)-c0
            p.kill(); p.wait()
            t=sorted(int(l.split("\t")[2]) for l in open(log))
            mb=[l for l in out.splitlines() if l.startswith("finished")]
            row=(t[len(t)//2],t[len(t)*99//100],t[len(t)*999//1000],len(t), float(mb[0].split(",")[1].split()[0]) if mb else 0)
            res.setdefault(n,[]).append(row)
            print(n,"p50 %d p99 %d p999 %d n %d heavy %.0f req/s"%row,flush=True)
    for n,v in res.items():
        print("MEDIAN",n,[statistics.median(c) for c in zip(*v)])
finally:
    o.kill(); o.wait(); shutil.rmtree(d,ignore_errors=True)
