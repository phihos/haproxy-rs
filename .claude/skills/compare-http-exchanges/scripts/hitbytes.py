#!/usr/bin/env python3
"""What `%B` and the bytes of `show stat` say of cache hits (HTTP/1 and HTTP/2, whole and chunked) and of statistics pages:

    hitbytes.py BINARY [-- GLOBALLINE]      run it for the reference and ours and diff; SIZES=, BACKENDS= change the pages

Rows of stats pages give `%B` less the body's length. A chunked hit's size varies with the compressing origin, not this."""
import os, shutil, socket, subprocess, sys, tempfile, time
REF = "/home/user/upstream/ref/haproxy"
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
binary = os.path.abspath(sys.argv[1])
extra = " ".join(sys.argv[3:]) if "--" in sys.argv else ""
sizes = [int(x) for x in os.environ.get("SIZES", "100 15000 16000 16100 16384 17000 20000 32768 50000 100000 300000").split()]
d = tempfile.mkdtemp(prefix="hitbytes-")
for n in sizes:
    open(f"{d}/b{n}", "wb").write(b"x" * n)
o, p, p2, ps = port(), port(), port(), port()
rules = "".join(f" http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/b{n} if {{ path /{n} /c{n} }}\n" for n in sizes)
open(f"{d}/origin.cfg", "w").write(f"global\n tune.bufsize 700000\ndefaults\n mode http\n timeout client 10s\nfrontend o\n bind 127.0.0.1:{o}\n{rules}")
# chunked origin: compression in front of the plain one
oc = port()
with open(f"{d}/origin.cfg", "a") as f:
    f.write(f"listen oc\n bind 127.0.0.1:{oc}\n filter compression\n compression algo gzip\n compression type text/plain\n server s 127.0.0.1:{o}\n")
backends = "".join(f"backend some_backend_number_{i}\n server s1 127.0.0.1:1\n server s2 127.0.0.1:1\n" for i in range(int(os.environ.get("BACKENDS", "60"))))
common = f"""global
 log stdout format raw local0
 stats socket {d}/sock
 {extra}
defaults
 log global
 mode http
 timeout client 10s
 timeout server 10s
 timeout connect 2s
"""
def front(name, prt, opt, target):
    return f"""frontend {name}
 bind 127.0.0.1:{prt}{opt}
 log-format "%ft %B %ts %[capture.req.uri]"
 declare capture request len 64
 http-request capture url id 0
 use_backend be_chunked if {{ path_beg /c }}
 default_backend be
"""
open(f"{d}/cfg", "w").write(common + front("f1", p, "", o) + front("f2", p2, " proto h2", o) + f"""backend be
 http-request cache-use c
 http-response cache-store c
 server s 127.0.0.1:{o}
backend be_chunked
 http-request cache-use c
 http-response cache-store c
 server s 127.0.0.1:{oc} 
 http-request set-header accept-encoding gzip
frontend st
 bind 127.0.0.1:{ps}
 bind 127.0.0.1:{port() if False else ps+0}
 log-format "%ft %B %ts %[capture.req.uri]"
 declare capture request len 64
 http-request capture url id 0
 stats enable
 stats uri /
cache c
 total-max-size 64
 max-object-size 600000
 max-age 600
""".replace(f" bind 127.0.0.1:{ps+0}\n bind 127.0.0.1:{ps+0}\n", f" bind 127.0.0.1:{ps}\n") + backends)
origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=open(f"{d}/log", "w"), stderr=subprocess.STDOUT)
try:
    for t in (o, p, p2, ps):
        for _ in range(300):
            try:
                socket.create_connection(("127.0.0.1", t)).close(); break
            except OSError: time.sleep(0.02)
    def bout(px):
        s = socket.socket(socket.AF_UNIX); s.connect(f"{d}/sock"); s.sendall(b"show stat\n"); out = b""
        while (c := s.recv(65536)): out += c
        for line in out.decode().splitlines():
            f = line.split(",")
            if f[:2] == [px, "FRONTEND"] or f[:2] == [px, "BACKEND"]: 
                yield int(f[9])
    last = {}
    def curl(args):
        return subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{size_download}"] + args, check=False, timeout=10, capture_output=True).stdout
    results = []
    for n in sizes:
        for kind, prt, opt in (("h1", p, []), ("h2", p2, ["--http2-prior-knowledge"])):
            for path in (f"/{n}", f"/c{n}"):
                curl(opt + [f"http://127.0.0.1:{prt}{path}"]); time.sleep(0.03)
                curl(opt + [f"http://127.0.0.1:{prt}{path}"]); time.sleep(0.05)
                name = "f1" if kind == "h1" else "f2"
                now = sum(bout(name)); 
                line = [l for l in open(f"{d}/log").read().splitlines() if l.startswith(name + " ")][-1]
                results.append(f"{kind} {path} B={line.split()[1]} {line.split()[2]} bout+={now - last.get(name, 0)}")
                last[name] = now
    for q in ("/", "/;csv"):
        size = int(curl([f"http://127.0.0.1:{ps}{q}"])); time.sleep(0.1)
        line = [l for l in open(f"{d}/log").read().splitlines() if l.startswith("st ")][-1]
        now = sum(bout("st"))
        results.append(f"stats {q} B-size={int(line.split()[1]) - size} size={size} bout-size={now - last.get('st', 0) - size}")
        last["st"] = now
    print("\n".join(results))
    e = [l for l in open(f"{d}/log").read().splitlines() if "ALERT" in l or "WARN" in l]
    if e: print("\n".join(e[:5]))
finally:
    proxy.kill(); origin.kill(); proxy.wait(); origin.wait()
    shutil.rmtree(d)
