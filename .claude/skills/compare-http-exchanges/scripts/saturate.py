#!/usr/bin/env python3
"""Keep-alive HTTP/1 at saturation with 1, 8, 40 and 400 client connections: CPU per request of the proxy, requests
a second, median and 99th percentile of the latency, and how often the origin slept per request.
  quiet.sh python3 -B saturate.py ROUNDS NAME=BINARY...
THREADS=4 gives the proxy four threads on all cores (else one, on core 0), H2=1 speaks HTTP/2 to the origin,
CONNS=1,40 picks the loads, LOG=1 gives the proxy `option httplog` with a UDP target (nothing listens), HEADERS=browser the
headers of a browser. FILTERS="filter x ...;;http-response ..." adds lines to the proxy's frontend, SIZE=1048576 has the
origin answer with that many bytes (then give fewer requests with N=2000). STREAMS=10 speaks HTTP/2 to the proxy (`proto h2`), with so many streams at a time on each
connection (h2load -m). The origin (the reference, `return`) is on core 1, h2load on 2 and 3; the builds take
turns within each round."""
import os, statistics, subprocess, sys, time, socket, resource, tempfile, shutil
from pathlib import Path
sys.dont_write_bytecode = True
rounds = int(sys.argv[1]); bins = dict(a.split("=", 1) for a in sys.argv[2:])
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
work = Path(tempfile.mkdtemp(prefix="saturate-")); SERVER = 24000 + os.getpid() % 300 * 4; KEEP = SERVER + 1
THREADS = int(os.environ.get("THREADS", "1")); H2 = " proto h2" if os.environ.get("H2") else ""
STREAMS = int(os.environ.get("STREAMS", "0")); FRONT = " proto h2" if STREAMS else ""
CONNS = [int(c) for c in os.environ.get("CONNS", "1,8,40,400").split(",")]
HEAD = "global\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
SIZE = int(os.environ.get("SIZE", "100")); FILTERS = "".join(f"  {l}\n" for l in os.environ.get("FILTERS", "").split(";;") if l)
(work / "body").write_bytes(b"x" * SIZE)
# `return` takes a file which one buffer holds.
(work / "server.cfg").write_text((HEAD % 1).replace("defaults\n", f"  tune.bufsize {max(16384, SIZE + 4096)}\ndefaults\n") + f"frontend s\n  bind 127.0.0.1:{SERVER}{H2}\n  http-request return status 200 content-type text/plain file {work}/body\n")
LOGGED = HEAD.replace("defaults\n", "  log 127.0.0.1:9 local0\ndefaults\n  log global\n  option httplog\n") if os.environ.get("LOG") else HEAD
(work / "proxy.cfg").write_text(LOGGED % THREADS + f"frontend keep\n  bind 127.0.0.1:{KEEP}{FRONT}\n{FILTERS}  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}{H2}\n")
def start(binary, cfg, port, cpu):
    p = subprocess.Popen(["taskset", "-c", cpu, binary, "-db", "-f", str(work / cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close(); return p
        except OSError:
            time.sleep(0.05)
    sys.exit(f"{binary} does not start")
def on_cpu(p):
    return sum(int((t / "schedstat").read_text().split()[0]) for t in Path(f"/proc/{p.pid}/task").iterdir()) / 1000
def sleeps(p):
    return sum(int((t / "status").read_text().split("\nvoluntary_ctxt_switches:")[1].split()[0]) for t in Path(f"/proc/{p.pid}/task").iterdir())
def ticks(p):
    f = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(f[11]) * 1e6 / os.sysconf("SC_CLK_TCK"), int(f[12]) * 1e6 / os.sysconf("SC_CLK_TCK")
def load(conns, n, log=None):
    extra = ["--log-file", str(log)] if log else []
    # HEADERS=browser gives each request those of a browser, as icount.py does.
    if os.environ.get("HEADERS") == "browser":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from icount import BROWSER
        extra += [x for line in BROWSER.decode().split("\r\n") if line for x in ("-H", line)]
    out = subprocess.run(["taskset", "-c", "2,3", "h2load", *([f"-m{STREAMS}"] if STREAMS else ["--h1"]), f"-c{conns}", f"-t{min(conns, 2)}", f"-n{n}", *extra,
                          f"http://127.0.0.1:{KEEP}/"], capture_output=True, text=True, timeout=300).stdout
    assert " 0 failed" in out, out
    return float(out.split("finished in")[1].split(",")[1].split()[0])
server = start(os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy", "server.cfg", SERVER, "1")
res = {(n, c): [] for n in bins for c in CONNS}
try:
    for i in range(rounds):
        for name in (list(bins) if i % 2 == 0 else list(bins)[::-1]):
            p = start(bins[name], "proxy.cfg", KEEP, "0-3" if THREADS > 1 else "0")
            try:
                load(40, int(os.environ.get("N", 0)) or 4000)
                for c in CONNS:
                    n = int(os.environ.get("N", 0)) or (20000 if c == 1 else 100000)
                    log = work / "log"
                    b = on_cpu(p); z = sleeps(server); own = sleeps(p); u, s = ticks(p); r = load(c, n, log)
                    cpu, woke = (on_cpu(p) - b) / n, (sleeps(server) - z) / n
                    u2, s2 = ticks(p); own = (sleeps(p) - own) / n
                    t = sorted(int(l.split("\t")[2]) for l in log.read_text().splitlines()); log.unlink()
                    res[name, c].append((cpu, r, t[len(t) // 2], t[len(t) * 99 // 100], woke, (u2 - u) / n, (s2 - s) / n, own))
            finally:
                p.kill(); p.wait()
finally:
    server.kill(); server.wait(); shutil.rmtree(work)
print(f"load {os.getloadavg()[0]:.1f}, {rounds} rounds, {THREADS} thread(s){', h2 origin' if H2 else ''}; medians")
print(f"{'conns':>5} {'':6}{'cpu us':>8}{'req/s':>9}{'p50 us':>8}{'p99 us':>8}{'origin woken':>14}{'user':>7}{'sys':>7}{'proxy slept':>13}")
for c in CONNS:
    for name in bins:
        m = [statistics.median(x) for x in zip(*res[name, c])]
        print(f"{c:5} {name:6}{m[0]:8.1f}{m[1]:9.0f}{m[2]:8.0f}{m[3]:8.0f}{m[4]:14.3f}{m[5]:7.1f}{m[6]:7.1f}{m[7]:13.3f}")
