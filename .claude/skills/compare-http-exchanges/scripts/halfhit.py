#!/usr/bin/env python3
"""A client which shuts its side right behind the request of a hit or a stats page, on a new connection:

    halfhit.py BINARY [OPTION..]            run it for the reference and ours and diff; an OPTION is a `defaults` line

KEPT=1 makes it the connection's second request, PIPE=n sends n more behind it. Which of the two the proxy learns of first
can differ from run to run: run the reference twice."""
import os, shutil, socket, subprocess, sys, tempfile, time
REF = "/home/user/upstream/ref/haproxy"
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
binary = os.path.abspath(sys.argv[1]); extra = "".join(f" {o}\n" for o in sys.argv[2:])
sizes = [100, 15000, 16150, 16200, 16384, 20000, 100000, 1000000]
d = tempfile.mkdtemp(prefix="halfhit-")
for n in sizes: open(f"{d}/b{n}", "wb").write(b"x" * n)
o, p, ps = port(), port(), port()
rules = "".join(f" http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/b{n} if {{ path /{n} }}\n" for n in sizes)
open(f"{d}/origin.cfg", "w").write(f"global\n tune.bufsize 1100000\ndefaults\n mode http\n timeout client 10s\nfrontend o\n bind 127.0.0.1:{o}\n{rules}")
backends = "".join(f"backend some_backend_number_{i}\n server s1 127.0.0.1:1\n server s2 127.0.0.1:1\n" for i in range(20))
open(f"{d}/cfg", "w").write(f"global\n log stdout format raw local0\n nbthread 1\ndefaults\n log global\n mode http\n timeout client 10s\n timeout server 10s\n timeout connect 2s\n{extra}frontend f\n bind 127.0.0.1:{p}\n log-format \"%B %ts %ST\"\n default_backend be\nfrontend st\n bind 127.0.0.1:{ps}\n log-format \"%B %ts %ST\"\n stats enable\n stats uri /\nbackend be\n http-request cache-use c\n http-response cache-store c\n server s 127.0.0.1:{o}\ncache c\n total-max-size 64\n max-object-size 1100000\n max-age 600\n{backends}")
origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=open(f"{d}/log", "w"), stderr=subprocess.DEVNULL)
def get(prt, path, shut, delay=0.0):
    s = socket.create_connection(("127.0.0.1", prt)); s.settimeout(3)
    if os.environ.get("KEPT") and shut:
        s.sendall(b"GET /100 HTTP/1.1\r\nhost: a\r\n\r\n"); first = b""
        while not (first.endswith(b"x" * 100) or first.endswith(b"0\r\n\r\n")):
            first += s.recv(65536)
        time.sleep(0.1)
    s.sendall(f"GET {path} HTTP/1.1\r\nhost: a\r\n\r\n".encode() if not shut == "close" else f"GET {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n".encode())
    if os.environ.get("PIPE") and shut: s.sendall(b"GET /100 HTTP/1.1\r\nhost: a\r\n\r\n" * int(os.environ["PIPE"]))
    if delay: time.sleep(delay)
    if shut: s.shutdown(socket.SHUT_WR)
    got = 0; end = "eof"
    while True:
        try: c = s.recv(65536)
        except socket.timeout: end = "open"; break
        except ConnectionResetError: end = "rst"; break
        if not c: break
        got += len(c)
        if not shut and got >= 100 and prt == p and got >= int(path[1:]): break
    s.close(); return got, end
try:
    for t in (o, p, ps):
        for _ in range(300):
            try: socket.create_connection(("127.0.0.1", t)).close(); break
            except OSError: time.sleep(0.02)
    for n in sizes: get(p, f"/{n}", False)
    seen = len(open(f"{d}/log").read().splitlines())
    for prt, path in [(p, f"/{n}") for n in sizes] + [(ps, "/"), (ps, "/;csv")]:
        for delay in (0, 0.1):
            if delay and path not in ("/1000000", "/"): continue
            r = get(prt, path, True, delay); time.sleep(0.15)
            lines = [l for l in open(f"{d}/log").read().splitlines()[seen:] if not l.startswith("[")]
            seen = len(open(f"{d}/log").read().splitlines())
            # (the size of a stats page varies)
            print(path, "delay" if delay else "", "got" if prt == p else "got~", r[0] if prt == p else r[0] // 1000, r[1], "log", lines[-1] if lines else None)
finally:
    proxy.kill(); origin.kill(); proxy.wait(); origin.wait(); shutil.rmtree(d)
