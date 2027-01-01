#!/usr/bin/env python3
"""Latency of small HTTP/1 requests while other connections download or upload bodies of 1 MB.

    .claude/skills/catch-up/quiet.sh python3 -B h1mixed.py ROUNDS LABEL=BINARY...

20 connections of 25 requests a second each for 5 s (THREADS= of the proxy, 1), beside `HC` (8) connections of h2load which
move all they can, KINDS=down,up. The origin is the reference (`mode haterm`) on core 1, the proxy is on core 0 (with
THREADS above 1 on all; SMALL=return has the proxy
answer the small ones itself, SMALL=tcp sends them through a `mode tcp` proxy, where no request is ever seen), the heavy client on 2, the light one on 3. A line a run: p50, p99 and p999 of the small requests
in microseconds, how many there were, MB a second of the bulk and the proxy's CPU a GB of it (the small requests included); then
the medians. Builds take turns. A round whose bulk figure is far below the others' says nothing.

BULK= says what the heavy connections speak, the small requests stay clear HTTP/1: `h1` (default), `h2` (HTTP/2 client),
`h2be` (HTTP/2 server), `tls` (HTTP/1 over TLS from the client), `tcp` (a `mode tcp` proxy). FILTERS= gives the heavy
ones' frontend filter lines, separated by `;;` (with `-H accept-encoding: gzip` from HZ=gzip)."""
import os, socket, subprocess, sys, tempfile, time, statistics, shutil, resource
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
d = tempfile.mkdtemp(prefix="h1mixed-")
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
O, F, O2, B, S = port(), port(), port(), port(), port()
BULK = os.environ.get("BULK", "h1")
crt = d + "/crt.pem"
if BULK == "tls":
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/key", "-out", d + "/cert",
                    "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    open(crt, "w").write(open(d + "/cert").read() + open(d + "/key").read())
H = "global\n nbthread %s\n maxconn 500\ndefaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 5s\n"
open(d + "/o.cfg", "w").write(H % 1 + f"frontend o\n mode haterm\n bind 127.0.0.1:{O}\n bind 127.0.0.1:{O2} proto h2\n")
T = int(os.environ.get("THREADS", "1"))
# SMALL=return: the small requests are answered by the proxy itself, the bulk still goes to the server.
own = " http-request return status 200 content-type text/plain string " + "x" * 100 + " if { url_param(s) 100 }\n" if os.environ.get("SMALL") == "return" else ""
open(d + "/p.cfg", "w").write(H % T + f"frontend f\n bind 127.0.0.1:{F}\n{own} default_backend b\nbackend b\n server s 127.0.0.1:{O}\n")
# The heavy connections' own proxy, on the port B.
bind = {"h2": f"127.0.0.1:{B} proto h2", "tls": f"127.0.0.1:{B} ssl crt {crt} alpn http/1.1"}.get(BULK, f"127.0.0.1:{B}")
server = f"127.0.0.1:{O2} proto h2" if BULK == "h2be" else f"127.0.0.1:{O}"
mode = " mode tcp\n" if BULK == "tcp" else ""
# FILTERS="filter x ...;;http-response ...": lines of the heavy connections' frontend.
filters = "".join(f" {line}\n" for line in os.environ.get("FILTERS", "").split(";;") if line)
open(d + "/p.cfg", "a").write(f"frontend fbulk\n{mode} bind {bind}\n{filters} default_backend bbulk\nbackend bbulk\n{mode} server s {server}\n")
if os.environ.get("SMALL") == "tcp":
    open(d + "/p.cfg", "a").write(f"frontend fsmall\n mode tcp\n bind 127.0.0.1:{S}\n default_backend bsmall\nbackend bsmall\n mode tcp\n server s 127.0.0.1:{O}\n")
open(d + "/body", "wb").write(os.urandom(1 << 20))
def pin(cpus, cmd): return ["taskset", "-c", cpus] + cmd
null = subprocess.DEVNULL
def listens(p):
    for _ in range(200):
        try: socket.create_connection(("127.0.0.1", p), 1).close(); return
        except OSError: time.sleep(0.05)
    sys.exit("nothing listens")
def ticks(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
o = subprocess.Popen(pin("1", [REF, "-db", "-f", d + "/o.cfg"]), stdout=null, stderr=null)
url = f"http://127.0.0.1:{S if os.environ.get('SMALL') == 'tcp' else F}/?s="
KINDS = os.environ.get("KINDS", "down,up").split(",")
res = {}
try:
    listens(O)
    for r in range(int(sys.argv[1])):
        for kind in KINDS:
            for nb in sys.argv[2:]:
                n, b = nb.split("=", 1)
                p = subprocess.Popen(pin("0" if T == 1 else "0-3", [b, "-db", "-f", d + "/p.cfg"]), stdout=null, stderr=null)
                heavy = None
                try:
                    listens(F)
                    listens(B)
                    bulk = ["h2load", "-c", os.environ.get("HC", "8"), "-D", "7"] + ([] if BULK == "h2" else ["--h1"])
                    bulk += ["-H", "accept-encoding: " + os.environ["HZ"]] if os.environ.get("HZ") else []
                    big = f"{'https' if BULK == 'tls' else 'http'}://127.0.0.1:{B}/?s="
                    bulk += ["-d", d + "/body", big + "100"] if kind == "up" else [big + "1m"]
                    heavy = subprocess.Popen(pin("2", bulk), stdout=subprocess.PIPE, stderr=null, text=True)
                    time.sleep(1)
                    log = d + "/log"
                    if os.path.exists(log): os.unlink(log)
                    c0 = ticks(p.pid)
                    subprocess.run(pin("3", ["h2load", "--h1", "-c", "20", "--rps", "25", "-D", "5", "--log-file", log, url + "100"]), capture_output=True, timeout=40)
                    out = heavy.communicate(timeout=30)[0]
                    cpu = ticks(p.pid) - c0
                finally:
                    for q in (p, heavy):
                        if q and q.poll() is None: q.kill(); q.wait()
                count = int(out.split(" succeeded")[0].split()[-1])
                mb = count / 7
                lat = sorted(int(l.split("\t")[2]) for l in open(log) if l.split("\t")[1] == "200")
                row = (lat[len(lat) // 2], lat[len(lat) * 99 // 100], lat[len(lat) * 999 // 1000], len(lat), mb, 1e3 * cpu / (count / 1024))
                res.setdefault((kind, n), []).append(row)
                print(f"{r} {kind:4} {n:8} p50 {row[0]:6} p99 {row[1]:6} p999 {row[2]:6} n {row[3]:5} {mb:7.0f} MB/s cpu {row[5]:.0f} ms/GB", flush=True)
    print("medians")
    for (kind, n), rows in res.items():
        m = [statistics.median(c) for c in zip(*rows)]
        print(f"{kind:4} {n:8} p50 {m[0]:6.0f} p99 {m[1]:6.0f} p999 {m[2]:6.0f} n {m[3]:5.0f} {m[4]:7.0f} MB/s cpu {m[5]:.0f} ms/GB")
finally:
    o.kill(); o.wait(); shutil.rmtree(d)
