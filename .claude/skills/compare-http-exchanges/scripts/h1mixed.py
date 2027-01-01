#!/usr/bin/env python3
"""Latency of small HTTP/1 requests while other connections download or upload bodies of 1 MB.

    .claude/skills/catch-up/quiet.sh python3 -B h1mixed.py ROUNDS LABEL=BINARY...

20 connections of 25 requests a second each for 5 s (THREADS= of the proxy, 1), beside `HC` (8) connections of h2load which
move all they can, KINDS=down,up. The origin is the reference (`mode haterm`) on core 1, the proxy is on core 0 (with
THREADS above 1 on all; SMALL=return has the proxy
answer the small ones itself), the heavy client on 2, the light one on 3. A line a run: p50, p99 and p999 of the small requests
in microseconds, how many there were, MB a second of the bulk and the proxy's CPU a GB of it (the small requests included); then
the medians. Builds take turns. A round whose bulk figure is far below the others' says nothing."""
import os, socket, subprocess, sys, tempfile, time, statistics, shutil, resource
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
d = tempfile.mkdtemp(prefix="h1mixed-")
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
O, F = port(), port()
H = "global\n nbthread %s\n maxconn 500\ndefaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 5s\n"
open(d + "/o.cfg", "w").write(H % 1 + f"frontend o\n mode haterm\n bind 127.0.0.1:{O}\n")
T = int(os.environ.get("THREADS", "1"))
# SMALL=return: the small requests are answered by the proxy itself, the bulk still goes to the server.
own = " http-request return status 200 content-type text/plain string " + "x" * 100 + " if { url_param(s) 100 }\n" if os.environ.get("SMALL") == "return" else ""
open(d + "/p.cfg", "w").write(H % T + f"frontend f\n bind 127.0.0.1:{F}\n{own} default_backend b\nbackend b\n server s 127.0.0.1:{O}\n")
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
url = f"http://127.0.0.1:{F}/?s="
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
                    bulk = ["h2load", "--h1", "-c", os.environ.get("HC", "8"), "-D", "7"]
                    bulk += ["-d", d + "/body", url + "100"] if kind == "up" else [url + "1m"]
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
