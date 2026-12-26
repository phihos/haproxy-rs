#!/usr/bin/env python3
"""What `show table` and `show stat` say of one stream while it runs
(`option contstats`), sampled each second, for each binary side by side.

    python3 -B contstats.py <mode> <haproxy> [<haproxy>...]

Modes: down, up, chunk, comp (a data filter), tcp, tun (an upgrade), h2, h2up
(curl). The other side sends PIECE (1000) bytes every STEP (0.5) seconds, N (24)
times. CT is `timeout connect` (1s), EXTRA a line for the backend. Run several
modes at once; the lines of two binaries should match but for the first
seconds, where it is chance what arrived with the head."""
import os, socket, subprocess, sys, tempfile, threading, time, re
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
MODE=sys.argv[1]
STEP=float(os.environ.get("STEP","0.5")); N=int(os.environ.get("N","24")); PIECE=int(os.environ.get("PIECE","1000"))
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(("127.0.0.1",0)); srv.listen(64); SP=srv.getsockname()[1]
def pieces(c, stop):
    for i in range(N):
        if stop.is_set(): return
        d=b"x"*PIECE
        if MODE=="chunk": d=b"%x\r\n"%PIECE+d+b"\r\n"
        c.sendall(d); time.sleep(STEP)
def serve(c):
    try:
        if MODE!="tcp":
            data=b""
            while b"\r\n\r\n" not in data:
                d=c.recv(4096)
                if not d: return
                data+=d
        if MODE in("up","h2up"):
            while c.recv(65536): pass
            return
        if MODE=="tun":
            c.sendall(b"HTTP/1.1 101 x\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n")
        elif MODE=="chunk":
            c.sendall(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
        elif MODE=="comp":
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: %d\r\n\r\n"%(N*PIECE))
        elif MODE!="tcp":
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n"%(N*PIECE))
        pieces(c, threading.Event()); time.sleep(3)
    except OSError: pass
    finally: c.close()
def accept():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=accept,daemon=True).start()
CFG="""global
    stats socket {d}/s.sock level admin
    nbthread 1
defaults
    mode {mode}
    option contstats
    timeout client 30s
    timeout server 30s
    timeout connect {CT}
    timeout tunnel 30s
frontend fe
    bind 127.0.0.1:{FP}
    stick-table type string len 32 size 10 expire 30s store bytes_in_cnt,bytes_out_cnt,bytes_in_rate(2s),bytes_out_rate(2s)
    tcp-request content track-sc0 str(k)
    default_backend be
backend be
    {EXTRA}
    server s1 127.0.0.1:{SP}
"""
def cli(d,cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(d+"/s.sock"); s.sendall(cmd.encode()+b"\n"); out=b""
    while x:=s.recv(65536): out+=x
    s.close(); return out.decode()
def sample(d):
    t=cli(d,"show table fe"); m=re.search(r"bytes_in_cnt=(\d+).*?bytes_out_cnt=(\d+)",t)
    st=cli(d,"show stat"); cols=st.split("\n")[0].lstrip("# ").split(",")
    rows={}
    for l in st.split("\n")[1:]:
        v=l.split(",")
        if len(v)>9: rows[v[0]+"/"+v[1]]=(v[cols.index("bin")], v[cols.index("bout")])
    return (m.groups() if m else None, rows.get("fe/FRONTEND"), rows.get("be/s1"), rows.get("be/BACKEND"))
def run(binary,out):
    with tempfile.TemporaryDirectory() as d:
        FP=port()
        open(d+"/c.cfg","w").write(CFG.format(d=d,EXTRA="compression algo gzip" if MODE=="comp" else os.environ.get("EXTRA",""),CT=os.environ.get("CT","1s"),FP=FP,SP=SP,mode="tcp" if MODE=="tcp" else "http"))
        p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(200):
                if os.path.exists(d+"/s.sock"): break
                time.sleep(0.05)
            time.sleep(0.2)
            c=socket.create_connection(("127.0.0.1",FP))
            def feed():
                try:
                    if MODE=="up":
                        c.sendall(b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: %d\r\n\r\n"%(N*PIECE)); pieces(c,threading.Event())
                    elif MODE=="tun":
                        c.sendall(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\n")
                        pieces(c,threading.Event())
                    elif MODE=="comp": c.sendall(b"GET / HTTP/1.1\r\nhost: x\r\naccept-encoding: gzip\r\n\r\n")
                    elif MODE in ("h2","h2up"):
                        a=["curl","-s","--http2-prior-knowledge","-o","/dev/null","http://127.0.0.1:%d/"%FP]
                        if MODE=="h2up":
                            p=subprocess.Popen(a+["-T","-"],stdin=subprocess.PIPE)
                            for i in range(N): p.stdin.write(b"x"*PIECE); p.stdin.flush(); time.sleep(STEP)
                        else: subprocess.run(a)
                    elif MODE!="tcp": c.sendall(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
                except OSError: pass
            def drain():
                try:
                    while c.recv(65536): pass
                except OSError: pass
            if MODE.startswith("h2"): c.close()
            threading.Thread(target=feed,daemon=True).start()
            if not MODE.startswith("h2"): threading.Thread(target=drain,daemon=True).start()
            t0=time.time()
            for i in range(int(N*STEP)+2):
                time.sleep(max(0,t0+0.75+i-time.time()))
                out.append(sample(d))
            c.close(); time.sleep(0.3); out.append(sample(d))
        finally:
            p.kill(); p.wait()
outs=[[] for _ in sys.argv[2:]]
ts=[threading.Thread(target=run,args=(b,o)) for b,o in zip(sys.argv[2:],outs)]
for t in ts: t.start()
for t in ts: t.join()
for i,row in enumerate(zip(*outs)):
    print(i, "  ||  ".join("t=%s fe=%s s1=%s be=%s"%(tuple("/".join(x) if x else "-" for x in r)) for r in row))
