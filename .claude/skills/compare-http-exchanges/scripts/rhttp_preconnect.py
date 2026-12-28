#!/usr/bin/env python3
"""What `bind rhttp@` makes of what a server sends with its SETTINGS: frames,
how the connection ends, whether another follows, counters and log lines.

    python3 -B rhttp_preconnect.py HAPROXY     # once per proxy, then diff
"""
import socket, subprocess, sys, time, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import PREFACE, frame, settings, field
def req(sid=1):
    b = field(":method","GET")+field(":scheme","http")+field(":path","/")+field(":authority","a")
    return frame(1, 5, sid, b)
ACK = settings(ack=True)
CASES = {
 "plain": [settings()+ACK],
 "ping": [settings()+ACK+frame(6,0,0,b"12345678")],
 "badping": [settings()+ACK+frame(6,0,0,b"123")],
 "data0": [settings()+ACK+frame(0,0,1,b"x")],
 "goaway0": [settings()+ACK+frame(7,0,0,bytes(8))],
 "goaway5": [settings()+ACK+frame(7,0,0,b"\0\0\0\5\0\0\0\0")],
 "rst-idle": [settings()+ACK+frame(3,0,1,bytes(4))],
 "wu0": [settings()+ACK+frame(8,0,0,bytes(4))],
 "toolong": [settings()+ACK+b"\xff\xff\xff\0\0\0\0\0\0"],
 "req": [settings()+ACK+req()],
 "ping-req": [settings()+ACK+frame(6,0,0,b"12345678")+req()],
 "req-bad": [settings()+ACK+req()+frame(6,0,0,b"123")],
 "noack-bad": [settings()+frame(6,0,0,b"123")],
 "req-later": [settings()+ACK, req()],
}
def cli(path, c):
    s=socket.socket(socket.AF_UNIX); s.connect(path); s.sendall(c+b"\n"); o=b""
    while True:
        g=s.recv(65536)
        if not g: break
        o+=g
    return o.decode()
def run(binary, name):
    l = socket.create_server(("127.0.0.1", 0)); port = l.getsockname()[1]
    open("pre.cfg","w").write(f"""global
    expose-experimental-directives
    uid 0
    nbthread 1
    stats socket {os.getcwd()}/pre.sock level admin
    log stdout format raw daemon
defaults
    mode http
    log global
    timeout client 3s
    timeout server 3s
    timeout connect 1s
    log-format "%ST %tsc %{{+Q}}r"
backend be
    server gw 127.0.0.1:{port} proto h2
frontend f
    bind rhttp@be/gw
    http-request return status 200
""")
    p = subprocess.Popen([binary,"-db","-f","pre.cfg"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out=[]
    try:
        l.settimeout(3); c,a = l.accept(); c.settimeout(0.4)
        t=time.time()
        got=c.recv(1000)
        for chunk in CASES[name]:
            c.sendall(chunk); time.sleep(0.2)
        buf=b""; end="open"
        try:
            while True:
                d=c.recv(1000)
                if not d: end="eof"; break
                buf+=d
        except socket.timeout: pass
        except ConnectionResetError: end="reset"
        data = got[24:]+buf
        i=0
        while len(data)>=i+9:
            n=int.from_bytes(data[i:i+3],"big"); out.append((data[i+3],data[i+4],data[i+9:i+9+n].hex() if data[i+3] in (3,6,7) else "")); i+=9+n
        out.append(end)
        l.settimeout(1.6)
        try:
            c2,_=l.accept(); out.append("again after %d" % round(time.time()-t)); c2.close()
        except socket.timeout: out.append("no new one")
        for line in cli(os.getcwd()+"/pre.sock", b"show stat typed").splitlines():
            if ".h2_" in line and not line.rstrip().endswith(":0") and "open" not in line and "B.2" not in line[:3]: out.append(line.split(".")[0]+line.split(".")[4]+"="+line.split(":")[-1])
    finally:
        p.kill(); o=p.communicate()[0].decode(); l.close()
    out += [x for x in o.splitlines() if "preconnect" in x or '"' in x and "HTTP" in x]
    return out
binary = os.path.abspath(sys.argv[1])
os.chdir(tempfile.mkdtemp(prefix="rhttp-pre-"))
for n in CASES:
    print(n, run(binary, n))
