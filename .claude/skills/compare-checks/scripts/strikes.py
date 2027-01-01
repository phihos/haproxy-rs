#!/usr/bin/env python3
"""How long after its connect a check with `timeout check 1ms` is given up, as the server sees it: the first check of many
new proxies, the builds in turn (`tcp-check_min-recv.vtc` fails when the server writes after that).
  python3 -B strikes.py NAME=BINARY... [--n=300]"""
import os,socket,select,subprocess,sys,tempfile,time
bins=dict(a.split("=",1) for a in sys.argv[1:] if not a.startswith("--"))
o=dict(a[2:].split("=",1) for a in sys.argv[1:] if a.startswith("--"))
n=int(o.get("n",200))
res={k:[] for k in bins}
def free():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
with tempfile.TemporaryDirectory() as w:
    l=socket.socket(); l.bind(("127.0.0.1",0)); l.listen(128); port=l.getsockname()[1]
    open(w+"/c.cfg","w").write(f"global\n  nbthread 1\ndefaults\n  mode tcp\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{free()}\nbackend b\n  timeout check 1ms\n  option tcp-check\n  tcp-check connect\n  tcp-check expect string valid\n  server s 127.0.0.1:{port} check inter 10s\n")
    for i in range(n):
        for name,b in bins.items():
            p=subprocess.Popen([b,"-db","-f",w+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                l.settimeout(3); c,_=l.accept(); t=time.monotonic_ns(); c.settimeout(3)
                try: c.recv(10)
                except OSError: pass
                res[name].append((time.monotonic_ns()-t)/1e6); c.close()
            finally:
                p.kill(); p.wait()
for name,took in res.items():
    took.sort(); q=lambda f: took[int(f*(len(took)-1))]
    print(f"{name:6} first check, accept->end ms: p1 {q(.01):.3f} p10 {q(.1):.3f} p25 {q(.25):.3f} p50 {q(.5):.3f} p75 {q(.75):.3f} p90 {q(.9):.3f} p99 {q(.99):.3f}")
