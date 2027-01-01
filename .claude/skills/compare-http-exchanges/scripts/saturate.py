#!/usr/bin/env python3
"""Keep-alive HTTP/1 at saturation with 1, 8, 40 and 400 client connections: CPU per request of the proxy, requests
a second, median and 99th percentile of the latency, and how often the origin slept per request.
  quiet.sh python3 -B saturate.py ROUNDS NAME=BINARY...
THREADS=4 gives the proxy four threads on all cores (else one, on core 0), H2=1 speaks HTTP/2 to the origin,
CONNS=1,40 picks the loads, RPS=10000 offers that many requests a second over all connections instead of as many as
can be done (`h2load --rps`), where a long tail tells of waits and not of a full machine (p999 is printed beside p99), CPUS=0,1 keeps
the proxy off the cores of h2load, which tells whether a tail comes from sharing them, LOG=1 gives the proxy `option httplog` with a UDP target (nothing listens), HEADERS=browser the
headers of a browser. GLOBAL="cpu-map 1/1 0;;cpu-map 1/2 1" adds lines to the proxy's `global` section, FILTERS="filter x ...;;http-response ..." adds lines to the proxy's frontend, SIZE=1048576 has the
origin answer with that many bytes (then give fewer requests with N=2000). STREAMS=10 speaks HTTP/2 to the proxy (`proto h2`), with so many streams at a time on each
connection (h2load -m).
SCENARIO=track (an entry of a stick table tracked by the source, with a rate), leastconn (20 servers),
queue (a server with `maxconn 8`), cache (every request a hit), return (`http-request return`) and stats (the statistics
page) adds what many threads share; `track-only`, `track-three`, `track-many`, `track-full` and `stickon` are more forms
of tracking (WARM sets the requests which fill the table first); N sets the requests of
a load (else 100000). PERF=1 also prints, per request, the system calls, context switches and CPU which
`perf stat` counts for the proxy (the system calls which failed among them), RECORD=DIR writes a `perf record -e cpu-clock` of each build's last load to
DIR/NAME-CONNS.data (RECORD_ARGS adds options of `perf record`, as `-g`) (`perf report -i FILE --no-children`, `--sort dso` for the share of the kernel). The origin (the reference, `return`) is on core 1, h2load on 2 and 3; the builds take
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
RPS = int(os.environ.get("RPS", "0")); SIZE = int(os.environ.get("SIZE", "100")); FILTERS = "".join(f"  {l}\n" for l in os.environ.get("FILTERS", "").split(";;") if l)
(work / "body").write_bytes(b"x" * SIZE)
# `return` takes a file which one buffer holds.
(work / "server.cfg").write_text((HEAD % 1).replace("defaults\n", f"  tune.bufsize {max(16384, SIZE + 4096)}\ndefaults\n") + f"frontend s\n  bind 127.0.0.1:{SERVER}{H2}\n  http-request return status 200 content-type text/plain hdr cache-control max-age=600 file {work}/body\n")
LOGGED = HEAD.replace("defaults\n", "  log 127.0.0.1:9 local0\ndefaults\n  log global\n  option httplog\n") if os.environ.get("LOG") else HEAD
SCENARIO = os.environ.get("SCENARIO", "")
FRONTEND, BACKEND, SERVERS, MORE = "", "", f"  server s 127.0.0.1:{SERVER}{H2}\n", ""
if SCENARIO == "track":
    FRONTEND = ("  stick-table type ip size 100k expire 30s store http_req_cnt,http_req_rate(10s),conn_cur\n"
                "  http-request track-sc0 src\n  http-request deny if { sc_http_req_rate(0) gt 100000000 }\n")
elif SCENARIO.startswith("track-") or SCENARIO == "stickon":
    # What a tracked request costs, in the forms which differ: no rule on the rate, three counters of three key types,
    # many entries (keys of `rand`, so one more fetch a request in both), a full table which drops the oldest, `stick on`.
    T = "size 100k expire 30s store http_req_cnt,http_req_rate(10s),conn_cur"
    if SCENARIO == "track-only":
        FRONTEND = f"  stick-table type ip {T}\n  http-request track-sc0 src\n"
    elif SCENARIO == "track-three":
        FRONTEND = (f"  stick-table type ip {T}\n  http-request track-sc0 src\n"
                    "  http-request track-sc1 req.hdr(host) table th\n  http-request track-sc2 path table tp\n")
        MORE = "".join(f"backend {n}\n  stick-table type string len 64 {T}\n" for n in ("th", "tp"))
    elif SCENARIO in ("track-many", "track-full"):
        FRONTEND = (f"  stick-table type integer size {'1k' if SCENARIO == 'track-full' else '300k'} expire 60s store http_req_cnt,http_req_rate(10s),conn_cur\n"
                    "  http-request track-sc0 rand(100000)\n")
    elif SCENARIO == "stickon":
        BACKEND = "  stick-table type ip size 100k expire 30s\n  stick on src\n"
    else:
        sys.exit(f"no SCENARIO {SCENARIO}")
elif SCENARIO == "leastconn":
    BACKEND = "  balance leastconn\n"
    SERVERS = "".join(f"  server s{i} 127.0.0.1:{SERVER}{H2}\n" for i in range(20))
elif SCENARIO == "queue":
    SERVERS = f"  server s 127.0.0.1:{SERVER}{H2} maxconn 8\n"
elif SCENARIO == "cache":
    BACKEND = "  http-request cache-use c\n  http-response cache-store c\n"
    MORE = "cache c\n  total-max-size 64\n  max-object-size 8000000\n  max-age 600\n"
    # What was timed were hits: they are read back from the proxy and printed.
    os.environ["GLOBAL"] = os.environ.get("GLOBAL", "") + f";;stats socket {work}/stats"
elif SCENARIO == "return":
    # The proxy answers by itself; the origin is not asked.
    FRONTEND = f"  http-request return status 200 content-type text/plain file {work}/body\n"
elif SCENARIO == "stats":
    FRONTEND = "  stats enable\n  stats uri /\n"
(work / "proxy.cfg").write_text((LOGGED % THREADS).replace("defaults\n", "".join(f"  {l}\n" for l in os.environ.get("GLOBAL", "").split(";;") if l) + "defaults\n", 1) + f"{MORE}frontend keep\n  bind 127.0.0.1:{KEEP}{FRONT}\n{FILTERS}{FRONTEND}  default_backend b\nbackend b\n{BACKEND}{SERVERS}")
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
    out = subprocess.run(["taskset", "-c", "2,3", "h2load", *([f"-m{STREAMS}"] if STREAMS else ["--h1"]), f"-c{conns}", f"-t{min(conns, 2)}", f"-n{n}", *([f"--rps={RPS / conns}"] if RPS else []), *extra,
                          f"http://127.0.0.1:{KEEP}/"], capture_output=True, text=True, timeout=300).stdout
    assert " 0 failed" in out, out
    return float(out.split("finished in")[1].split(",")[1].split()[0])
server = start(os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy", "server.cfg", SERVER, "1")
PERF = "/usr/lib/linux-tools/6.8.0-163-generic/perf"
EVENTS = ["raw_syscalls:sys_enter", "context-switches", "cpu-migrations", "task-clock"] + [
    "syscalls:sys_enter_" + c for c in "futex sched_yield epoll_wait epoll_ctl write writev read recvfrom sendto".split()]
def perf_start(p):
    if not os.environ.get("PERF"):
        return None
    # The last event counts the system calls which failed, `failed` in the output.
    q = subprocess.Popen([PERF, "stat", "-x,", "-o", str(work / "stat"), "-e", ",".join(EVENTS),
                          "-e", "raw_syscalls:sys_exit", "--filter", "ret<0", "-p", str(p.pid)])
    time.sleep(0.2)
    return q
def perf_stop(q, n):
    if q is None:
        return {}
    q.send_signal(2); q.wait()
    rows = [l.split(",") for l in (work / "stat").read_text().splitlines()]
    return {r[2].replace("syscalls:sys_enter_", "").replace("raw_syscalls:sys_enter", "syscalls").replace("raw_syscalls:sys_exit", "failed"):
            float(r[0]) * (1000 if r[2].startswith("task-clock") else 1) / n for r in rows if len(r) > 3 and r[0][:1].isdigit()}
counted = {}
res = {(n, c): [] for n in bins for c in CONNS}
hits = {}
def count_hits():
    s = socket.socket(socket.AF_UNIX); s.connect(str(work / "stats")); s.sendall(b"show stat\n"); out = b""
    while (part := s.recv(65536)):
        out += part
    s.close()
    rows = [l.split(",") for l in out.decode().splitlines()]
    row = next(r for r in rows if r[:2] == ["b", "BACKEND"])
    return [int(row[rows[0].index(c)]) for c in ("cache_hits", "cache_lookups")]
try:
    for i in range(rounds):
        for name in (list(bins) if i % 2 == 0 else list(bins)[::-1]):
            p = start(bins[name], "proxy.cfg", KEEP, os.environ.get("CPUS", "0-3" if THREADS > 1 else "0"))
            try:
                load(40, int(os.environ.get("WARM", 0)) or int(os.environ.get("N", 0)) or 4000)
                for c in CONNS:
                    n = int(os.environ.get("N", 0)) or (20000 if c == 1 else 100000)
                    log = work / "log"
                    q = perf_start(p)
                    w = None
                    if os.environ.get("RECORD"):
                        w = subprocess.Popen([PERF, "record", "-q", "-e", "cpu-clock", "-F", "20000", *os.environ.get("RECORD_ARGS", "").split(), "-p", str(p.pid), "-o",
                                              f"{os.environ['RECORD']}/{name}-{c}.data"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        time.sleep(0.3)
                    before = count_hits() if SCENARIO == "cache" else None
                    d = resource.getrusage(resource.RUSAGE_CHILDREN)
                    b = on_cpu(p); z = sleeps(server); own = sleeps(p); u, s = ticks(p); r = load(c, n, log)
                    d2 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    driver = (d2.ru_utime + d2.ru_stime - d.ru_utime - d.ru_stime) * 1e6 / n
                    cpu, woke = (on_cpu(p) - b) / n, (sleeps(server) - z) / n
                    u2, s2 = ticks(p)
                    if w:
                        w.send_signal(2); w.wait()
                    counted.setdefault((name, c), []).append(perf_stop(q, n)); own = (sleeps(p) - own) / n
                    t = sorted(int(l.split("\t")[2]) for l in log.read_text().splitlines()); log.unlink()
                    if before:
                        h, l = (a - b for a, b in zip(count_hits(), before))
                        hits[name] = f"{h} of {l} lookups"
                    res[name, c].append((cpu, r, t[len(t) // 2], t[len(t) * 99 // 100], t[len(t) * 999 // 1000], woke, (u2 - u) / n, (s2 - s) / n, own, driver))
            finally:
                p.kill(); p.wait()
finally:
    server.kill(); server.wait(); shutil.rmtree(work)
for name, text in hits.items():
    print(f"cache {name}: {text} were hits in the last run")
print(f"load {os.getloadavg()[0]:.1f}, {rounds} rounds, {THREADS} thread(s){', h2 origin' if H2 else ''}{', ' + SCENARIO if SCENARIO else ''}{f', h2 {STREAMS} streams' if STREAMS else ''}; medians")
print(f"{'conns':>5} {'':6}{'cpu us':>8}{'req/s':>9}{'p50 us':>8}{'p99 us':>8}{'p999 us':>9}{'origin woken':>14}{'user':>7}{'sys':>7}{'proxy slept':>13}{'driver us':>11}")
if os.environ.get("PERF"):
    for c in CONNS:
        for name in bins:
            keys = counted[name, c][0]
            print(f"perf {c:5} {name:6}" + " ".join(f"{k}={statistics.median(x.get(k, 0) for x in counted[name, c]):.3f}" for k in keys))
for c in CONNS:
    for name in bins:
        m = [statistics.median(x) for x in zip(*res[name, c])]
        print(f"{c:5} {name:6}{m[0]:8.1f}{m[1]:9.0f}{m[2]:8.0f}{m[3]:8.0f}{m[4]:9.0f}{m[5]:14.3f}{m[6]:7.1f}{m[7]:7.1f}{m[8]:13.3f}{m[9]:11.1f}")
