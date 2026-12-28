#!/usr/bin/env python3
"""Reloads one side of a reverse HTTP pair under load, the other being the
reference: how many requests fail and what is said of the preconnects.

    python3 -B rhttp_reload.py edge|dev EDGE_BINARY DEV_BINARY     # RL=12 reloads; 25 s
"""
import socket, subprocess, sys, time, os, tempfile, re, threading, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port as port  # noqa: E402
def req(p):
    try:
        s=socket.create_connection(('127.0.0.1',p)); s.settimeout(3)
        s.sendall(b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        out=b""
        while True:
            g=s.recv(4096)
            if not g: break
            out+=g
        return out[9:12].decode() or "empty"
    except OSError as e: return type(e).__name__
def cli(path, cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(path); s.sendall(cmd+b"\n"); o=b""
    try:
        while True:
            g=s.recv(65536)
            if not g: break
            o+=g
    except OSError: pass
    return o.decode()
def run(edge, dev, which, nbconn=2, delay=None, reloads=int(os.environ.get("RL","3"))):
    d=tempfile.mkdtemp(prefix="rhl-")
    pub, priv = port(), port()
    head='''global
    expose-experimental-directives
    nbthread 2
    uid 0
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %{+Q}r"
    timeout client 3s
    timeout connect 1s
    timeout server 3s
'''
    open(d+"/edge.cfg","w").write(head+f'''frontend pub
    bind 127.0.0.1:{pub}
    default_backend dev
backend dev
    server srv rhttp@
frontend reg
    bind 127.0.0.1:{priv} proto h2
    tcp-request session attach-srv dev/srv
''')
    open(d+"/dev.cfg","w").write(head+f'''backend be
    server gw 127.0.0.1:{priv} proto h2
frontend f
    bind rhttp@be/gw nbconn {nbconn}
    http-request return status 200
''')
    cfg={"edge":edge,"dev":dev}
    procs={}; out=[]
    try:
        for n,b in cfg.items():
            args=[b,"-f",d+f"/{n}.cfg"]
            args += ["-W","-db","-S",d+f"/{n}.sock"] if n==which else ["-db"]
            procs[n]=subprocess.Popen(args, stdout=open(d+f"/{n}.log","w"), stderr=subprocess.STDOUT)
            time.sleep(0.4)
        time.sleep(0.5)
        codes=collections.Counter(); stop=[False]
        def load():
            while not stop[0]:
                codes[req(pub)]+=1; time.sleep(0.01)
        ts=[threading.Thread(target=load) for _ in range(2)]
        for t in ts: t.start()
        for i in range(reloads):
            time.sleep(1.5)
            r=cli(d+f"/{which}.sock", b"reload")
            out.append("reload "+str(re.findall(r"Success=\d",r)))
        time.sleep(2)
        stop[0]=True
        for t in ts: t.join()
        sp=cli(d+f"/{which}.sock", b"show proc")
        out.append("old workers left %d" % len(re.findall(r"worker", sp.split("# old workers")[-1])) if "# old workers" in sp else "no old workers")
        out.append("after "+req(pub))
        out.append("codes "+str(dict(codes)))
    finally:
        for n,p in procs.items():
            p.send_signal(15)
        for p in procs.values():
            try: p.wait(5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
    for n in ("edge","dev"):
        c=collections.Counter()
        for l in open(d+f"/{n}.log").read().splitlines():
            if "preconnect" in l or "stopp" in l.lower() or "Loading success" in l or "exited" in l:
                l=re.sub(r"\(\d+\)","(P)",l); l=re.sub(r"\d+","N",l).replace("ours","haproxy"); c[l]+=1
        out += [n+": %s x%d"%(k,v) for k,v in sorted(c.items())]
    subprocess.run(["rm","-rf",d])
    return out
if __name__=="__main__":
  which=sys.argv[1]; edge=sys.argv[2]; dev=sys.argv[3]
  for n in run(edge,dev,which): print(n)
