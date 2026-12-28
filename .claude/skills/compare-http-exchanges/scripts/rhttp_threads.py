#!/usr/bin/env python3
"""Where the connections of a `bind rhttp@` line are made, over thread groups,
`thread`, `shards` and `nbconn`: how many there are and which thread answers a
request on each.

    python3 -B rhttp_threads.py OUR_BINARY     # compares with the reference; 1 min
"""
import difflib, os, re, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port as port, REF  # noqa: E402
from h2frames import frame, field  # noqa: E402

GL = ["", "    nbthread 4", "    nbthread 4\n    thread-groups 2", "    nbthread 8\n    thread-groups 4"]
BIND = ["", "thread 1", "thread 2", "thread 2-3", "thread 3,4", "thread 1/1", "thread 2/1", "thread 2/1-2", "thread all", "thread odd", "thread even", "thread 9", "thread 1/1,2/1", "shards 2", "shards by-thread", "shards by-group", "nbconn 4", "nbconn 8 thread 2-3"]
def go(binary, g, b):
    d=tempfile.mkdtemp(prefix="thr-"); port_=port()
    srv=socket.create_server(("127.0.0.1",0), backlog=64); sp=srv.getsockname()[1]
    open(d+"/c.cfg","w").write(f'''global
    expose-experimental-directives
    uid 0
{g}
    stats socket {d}/s level admin
defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 1s
backend be
    server gw 127.0.0.1:{sp} proto h2
frontend f
    bind rhttp@be/gw {b}
    http-request return status 200 content-type text/plain lf-string "t=%[thread] g=0"
''')
    c=subprocess.run(["timeout","10",binary,"-c","-f",d+"/c.cfg"],capture_output=True,text=True)
    out=["c %d"%c.returncode]+[re.sub(r"\(\d+\)","(P)",l.replace(d,"D")).replace(str(sp),"SP") for l in c.stderr.splitlines() if "path to executable" not in l and "haproxy version" not in l]
    if c.returncode==0:
        p=subprocess.Popen([binary,"-db","-f",d+"/c.cfg"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        conns=[]
        try:
            srv.settimeout(0.5)
            try:
                while len(conns)<20:
                    x,_=srv.accept(); x.sendall(b"\0\0\0\4\0\0\0\0\0\0\0\0\4\1\0\0\0\0"); conns.append(x)
            except socket.timeout: pass
            out.append("conns %d"%len(conns))
            served=[]
            for x in conns:
                x.settimeout(0.5); req=field(":method","GET")+field(":scheme","http")+field(":path","/")+field(":authority","a")
                x.sendall(frame(1,5,1,req)); buf=b""
                try:
                    while b"g=" not in buf:
                        k=x.recv(4096)
                        if not k: break
                        buf+=k
                except OSError: pass
                m=re.search(rb"t=\d+ g=\d+",buf); served.append(m.group().decode() if m else "none")
            out.append("served "+str(sorted(served)))
        finally:
            p.kill(); o=p.communicate()[0].decode()
        out+=[re.sub(r"\(\d+\)","(P)",l.replace(d,"D")) for l in o.splitlines() if "path to" not in l and "version" not in l and "maxconn" not in l and "root" not in l]
    srv.close(); subprocess.run(["rm","-rf",d])
    return out


def one(case):
    return case, go(REF, *case), go(ours, *case)


ours = os.path.abspath(sys.argv[1])
CASES = [(g, b) for g in GL for b in BIND]
differ = 0
with ThreadPoolExecutor(3) as pool:
    for case, a, b in pool.map(one, CASES):
        # The program's own name is in the start's messages.
        a, b = ([re.sub(r"\[\S*haproxy\.main", "[x.main", l) for l in x] for x in (a, b))
        if a != b:
            differ += 1
            print("== DIFF", repr(case))
            print("\n".join(difflib.unified_diff(a, b, lineterm="", n=1)))
print(len(CASES), "cases", differ, "differ")
