#!/usr/bin/env python3
"""CPU per request of any number of proxies in turn (keep-alive HTTP/1), the proxy on core 0, the origin (the reference,
`return`) on core 1, h2load on 2 and 3:
  quiet.sh python3 -B cpusplit.py ROUNDS NAME=BINARY...
`full` has 400 connections, so that the proxy gets full batches from the poller; `user` of it follows the instructions
of icount.py and is what a change of our code moves (`sys` is the kernel's part, about the same for all). `lone` is one
connection, two wake-ups a request: it varies by a factor of two here and tells nothing small."""
import os, statistics, subprocess, sys, time, socket, signal, resource, tempfile, shutil
from pathlib import Path
sys.dont_write_bytecode = True
rounds = int(sys.argv[1]); bins = dict(a.split("=", 1) for a in sys.argv[2:])
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
work = Path(tempfile.mkdtemp(prefix="rtcost-")); BASE = 29000 + os.getpid() % 200 * 8
SERVER, KEEP = BASE, BASE + 1
HEAD = "global\n  maxconn 9000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(HEAD + f"frontend s\n  bind 127.0.0.1:{SERVER}\n  http-request return status 200 content-type text/plain string {'x'*100}\n")
(work / "proxy.cfg").write_text(HEAD + f"frontend keep\n  bind 127.0.0.1:{KEEP}\n  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}\n")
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
def ticks(p):
    f = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(f[11]), int(f[12])
def sleeps(p):
    """How often a process has gone to sleep: a send to one which sleeps costs far more here than to one which runs."""
    return sum(int((t / "status").read_text().split("\nvoluntary_ctxt_switches:")[1].split()[0]) for t in Path(f"/proc/{p.pid}/task").iterdir())
def load(*args):
    out = subprocess.run(["taskset", "-c", "2,3", "h2load", "--h1", *args, f"http://127.0.0.1:{KEEP}/"], capture_output=True, text=True, timeout=300).stdout
    assert " 0 failed" in out, out
    return float(out.split("finished in")[1].split(",")[1].split()[0])
server = start(os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy", "server.cfg", SERVER, "1")
res = {n: {"lone": [], "full": [], "lrate": [], "frate": [], "user": [], "sys": [], "woke": []} for n in bins}
loads = []
try:
    for i in range(rounds):
        for name in (list(bins) if i % 2 == 0 else list(bins)[::-1]):
            loads.append(os.getloadavg()[0])
            p = start(bins[name], "proxy.cfg", KEEP, "0")
            try:
                load("-c40", "-n4000")
                b = on_cpu(p); r = load("-c1", "-n30000"); res[name]["lone"].append((on_cpu(p) - b) / 30000); res[name]["lrate"].append(r)
                b = on_cpu(p); u, s = ticks(p); z = sleeps(server); r = load("-c400", "-t2", "-n200000"); res[name]["full"].append((on_cpu(p) - b) / 200000); res[name]["frate"].append(r)
                u2, s2 = ticks(p); res[name]["woke"].append((sleeps(server) - z) / 200000); res[name]["user"].append((u2 - u) * 1e4 / 200000); res[name]["sys"].append((s2 - s) * 1e4 / 200000)
            finally:
                p.kill(); p.wait()
finally:
    server.kill(); server.wait(); shutil.rmtree(work)
print(f"load {min(loads):.1f}..{max(loads):.1f}, {rounds} rounds; us/request, median [min-max]")
print(f"{'':6}{'lone cpu':>18}{'lone req/s':>14}{'full cpu':>18}{'full user':>11}{'full sys':>10}{'full req/s':>12}{'origin woken':>14}")
for n, r in res.items():
    m = lambda k: statistics.median(r[k]); rg = lambda k: f"{m(k):6.1f} [{min(r[k]):.1f}-{max(r[k]):.1f}]"
    print(f"{n:6}{rg('lone'):>18}{m('lrate'):14.0f}{rg('full'):>18}{m('user'):11.1f}{m('sys'):10.1f}{m('frate'):12.0f}{m('woke'):14.3f}")
