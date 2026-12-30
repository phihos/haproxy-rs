#!/usr/bin/env python3
"""CPU and latency of a FastCGI request, the reference and others in turns.

    .claude/skills/catch-up/quiet.sh python3 -B performance.py WORK NAME=BINARY... [--rounds 3] [--only TEXT,TEXT]

Release builds, h2load, fcgi_app.rs (built into WORK with rustc). One proxy thread. Kinds: `kept` (client and application connections kept),
`no keep-conn` (an application connection a request) and `client closes` (`Connection: close`, which takes a new application connection too under
`http-reuse safe`), each with answers of 1 kB and 1 MB to 40 and 400 clients. CPU is the proxy's user and system time over a run which saturates it,
latency that of a second run at a fixed rate. Each figure is the median of the rounds."""
import argparse
import os
import resource
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("work")
parser.add_argument("binaries", nargs="+")
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--only", default="")
args = parser.parse_args()
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
TICK = os.sysconf("SC_CLK_TCK")
work = Path(args.work)
work.mkdir(parents=True, exist_ok=True)
app_binary = work / "fcgi_app"
if not app_binary.exists():
    subprocess.run(["rustc", "-O", str(Path(__file__).with_name("fcgi_app.rs")), "-o", str(app_binary)], check=True)
BASE = 21000 + os.getpid() % 500 * 16
SMALL, LARGE, APP1, APP2, N1, N2 = (BASE + i for i in range(6))
SIZES = {"1kB": (SMALL, 1024), "1MB": (LARGE, 1 << 20)}
cfg = f"""global
  maxconn 9000
  nbthread 1
defaults
  mode http
  timeout client 60s
  timeout server 60s
  timeout connect 5s
fcgi-app keep
  docroot /srv/www
fcgi-app nokeep
  docroot /srv/www
  no option keep-conn
"""
for front, app, port, name in ((SMALL, "keep", APP1, "s"), (LARGE, "keep", APP2, "l"), (N1, "nokeep", APP1, "ns"), (N2, "nokeep", APP2, "nl")):
    cfg += f"frontend f{name}\n  bind 127.0.0.1:{front}\n  default_backend {name}\nbackend {name}\n  use-fcgi-app {app}\n  server s 127.0.0.1:{port} proto fcgi\n"
(work / "perf.cfg").write_text(cfg)
KINDS = {"kept": ({"1kB": SMALL, "1MB": LARGE}, []),
         "no keep-conn": ({"1kB": N1, "1MB": N2}, []),
         "client closes": ({"1kB": SMALL, "1MB": LARGE}, ["-H", "connection: close"])}
# requests of the saturating run, rate and requests of the one for latency
COUNTS = {"1kB": (60000, 2000, 8000), "1MB": (3000, 80, 400)}


def cpu(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def load(port, clients, extra):
    log = work / "h2load.log"
    log.unlink(missing_ok=True)
    out = subprocess.run(["timeout", "90", "h2load", "--h1", f"-c{clients}", f"--log-file={log}", *extra, f"http://127.0.0.1:{port}/a.php"],
                         capture_output=True, text=True).stdout
    lines = [line.split("\t") for line in log.read_text().splitlines()]
    times = sorted(int(line[2]) for line in lines if line[1] == "200")
    if not times:
        sys.exit(out)
    return times, len(lines) - len(times)


def measure(binary, port, extra, clients, size):
    total, rate, few = COUNTS[size]
    process = subprocess.Popen([binary, "-db", "-f", str(work / "perf.cfg")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        load(port, clients, extra + [f"-n{max(total // 10, clients)}"])
        before = cpu(process)
        done, failed = load(port, clients, extra + [f"-n{total}"])
        each = (cpu(process) - before) / len(done) * 1e6
        times, late = load(port, clients, extra + [f"--rps={max(rate / clients, 1):g}", f"-n{max(few, clients * 2)}"])
        at = lambda share: times[min(len(times) - 1, int(len(times) * share))]
        return {"cpu": each, "p50": at(0.5), "p99": at(0.99), "failed": failed + late}
    finally:
        process.kill()
        process.wait()


apps = subprocess.Popen([str(app_binary), f"{APP1}={SIZES['1kB'][1]}", f"{APP2}={SIZES['1MB'][1]}"])
try:
    time.sleep(0.2)
    binaries = [b.split("=", 1) for b in args.binaries]
    print(f"load {os.getloadavg()[0]:.1f}; us: CPU per request, latency median and 99th; failed requests")
    for kind, (ports, extra) in KINDS.items():
        for size in SIZES:
            for clients in (40, 400):
                label = f"{kind:14} {size} {clients:3} clients"
                if not any(part in label for part in args.only.split(",")):
                    continue
                found = {name: [] for name, _ in binaries}
                for _ in range(args.rounds):
                    for name, binary in binaries:
                        found[name].append(measure(binary, ports[size], extra, clients, size))
                row = []
                for name, rounds in found.items():
                    m = {key: statistics.median(r[key] for r in rounds) for key in rounds[0]}
                    row.append(f"{name} cpu {m['cpu']:.0f} p50 {m['p50']:.0f} p99 {m['p99']:.0f}" + (f" FAILED {m['failed']:.0f}" if m["failed"] else ""))
                print(label, " | ".join(row), flush=True)
finally:
    apps.kill()
    apps.wait()
