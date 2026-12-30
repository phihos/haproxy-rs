#!/usr/bin/env python3
"""CPU of a proxy per MB of bodies: HTTP/2 and HTTP/3 clients of an HTTP/1 server, and HTTP/1 clients of an HTTP/2 server.

    quiet.sh python3 -B bulk_streams.py ROUNDS NAME=BINARY...

CASES=kind-streams-threads,... picks: kinds h2up h2down h3up h3down h1up h1down (h1: HTTP/1 client, HTTP/2 server;
there `streams` doubles the connections), MB the megabytes a case (1000; 300 for HTTP/3). The default is HTTP/2 and
HTTP/3 clients with 1 and 10 streams a connection, on 1 and 4 threads. The server is the reference (`mode haterm`); of
an HTTP/3 client the reference in front is the client (`server quic4@`) and h2load speaks HTTP/1 to it. A run which
loses requests is repeated (twice at most). Figures: ms of CPU of the proxy a MB (schedstat), its user and system time."""
import os, resource, socket, statistics, subprocess, sys, tempfile, time
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
rounds = int(sys.argv[1]); bins = dict(a.split("=", 1) for a in sys.argv[2:])
d = tempfile.mkdtemp(prefix="bulk-streams-")
base = 22000 + os.getpid() % 900 * 8
ORIGIN, H2, QUIC, GW, ORIGIN2, H1 = base, base + 1, base + 2, base + 3, base + 4, base + 5
certs = ROOT + "/crates/hap-tls/src/client/testdata"
open(d + "/s.pem", "w").write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
open(d + "/body", "wb").write(os.urandom(1 << 20))
DFLT = "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n"
open(d + "/origin.cfg", "w").write(f"global\n  nbthread 2\n  maxconn 4000\ndefaults\n  mode haterm\n  timeout client 30s\nfrontend f\n  bind 127.0.0.1:{ORIGIN}\nfrontend f2\n  bind 127.0.0.1:{ORIGIN2} proto h2\n")
for n in (1, 4):
    open(d + f"/proxy{n}.cfg", "w").write(f"global\n  nbthread {n}\n  limited-quic\n  maxconn 4000\n{DFLT}listen l\n  bind 127.0.0.1:{H2} proto h2\n"
        f"  bind quic4@127.0.0.1:{QUIC} ssl crt {d}/s.pem alpn h3\n  server s 127.0.0.1:{ORIGIN}\nlisten l1\n  bind 127.0.0.1:{H1}\n  server s 127.0.0.1:{ORIGIN2} proto h2\n")
open(d + "/gw.cfg", "w").write(f"global\n  nbthread 2\n  limited-quic\n  expose-experimental-directives\n  maxconn 4000\n{DFLT}listen g\n  bind 127.0.0.1:{GW}\n"
    f"  http-reuse never\n  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 sni str(a.example)\n")
def start(binary, cfg, cpus):
    return subprocess.Popen(["taskset", "-c", cpus, binary, "-db", "-f", f"{d}/{cfg}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def cpu(p):
    total = sum(int(open(f"/proc/{p.pid}/task/{t}/schedstat").read().split()[0]) for t in os.listdir(f"/proc/{p.pid}/task")) / 1e6
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    tick = 1000 / os.sysconf("SC_CLK_TCK")
    return total, int(f[11]) * tick, int(f[12]) * tick
def load(kind, m, n):
    h3 = kind.startswith("h3")
    cmd = ["taskset", "-c", "2,3", "h2load", "-t2", f"-c{2 * m if h3 else 2}", f"-n{n}"]
    h1s = kind.startswith("h1")
    if h1s: cmd = cmd[:4] + ["-t2", f"-c{2 * m}", f"-n{n}", "--h1"]
    elif h3: cmd += ["--h1"]
    else: cmd += [f"-m{m}"]
    if kind.endswith("up"): cmd += ["-d", d + "/body", f"http://127.0.0.1:{GW if h3 else H1 if h1s else H2}/"]
    else: cmd += [f"http://127.0.0.1:{GW if h3 else H1 if h1s else H2}/?s=1m"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=25).stdout
    assert f"{n} succeeded" in out, (kind, current[0], out[-700:])
current = [""]
cases = os.environ.get("CASES")
cases = cases.split(",") if cases else [f"{k}-{m}-{t}" for t in (1, 4) for k in ("h2up", "h2down", "h3up", "h3down") for m in (1, 10)]
origin = start(REF, "origin.cfg", "1")
res = {}
try:
    for r in range(rounds):
        for case in cases:
            kind, m, t = case.split("-"); m, t = int(m), int(t)
            total = int(os.environ.get("MB", "300" if kind.startswith("h3") else "1000"))
            for name, binary in bins.items():
                current[0] = name
                for attempt in range(3):
                    p = start(binary, f"proxy{t}.cfg", "0" if t == 1 else "0-3")
                    time.sleep(0.4)
                    gw = start(REF, "gw.cfg", "1") if kind.startswith("h3") else None
                    try:
                        time.sleep(0.6 if gw else 0.1)
                        load(kind, m, 100)
                        a = cpu(p); w = time.time()
                        load(kind, m, total)
                        b = cpu(p); w = time.time() - w
                        res.setdefault((case, name), []).append(tuple((y - x) / total for x, y in zip(a, b)) + (total / w / 1000,))
                        break
                    except (AssertionError, subprocess.TimeoutExpired) as e:
                        print("retry", case, name, str(e)[:80], flush=True)
                    finally:
                        for q in (p, gw):
                            if q: q.kill(); q.wait()
            print(r, case, " ".join("%s %.3f u%.3f %.2fGB/s" % (n, res[case, n][-1][0], res[case, n][-1][1], res[case, n][-1][3]) for n in bins if (case, n) in res), flush=True)
finally:
    origin.kill(); origin.wait()
print("\nmedian, ms of CPU a MB (user, system)")
for case in cases:
    print(f"{case:14}", "   ".join("%s %.3f (%.3f, %.3f)" % ((n,) + tuple(statistics.median(x[i] for x in res[case, n]) for i in range(3))) if (case, n) in res else n + " failed" for n in bins))
