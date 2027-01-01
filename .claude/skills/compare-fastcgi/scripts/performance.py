#!/usr/bin/env python3
"""CPU and latency of a FastCGI request beside the same over HTTP/1, the reference and others in turns.

    .claude/skills/catch-up/quiet.sh python3 -B performance.py WORK NAME=BINARY... [--rounds 3] [--threads 1,4] [--clients 1,40,400]
        [--proto fcgi,h1] [--kinds kept,upload] [--sizes 1kB,100kB,1MB] [--only TEXT,TEXT]

Shipped or release builds, h2load, fcgi_app.rs (built into WORK with rustc, as FastCGI application and as HTTP/1 server). Kinds: `kept`
(client and server connections kept), `upload` (a POST of the size, a kept answer of 1 kB), `nokeep` (`no option keep-conn`, fcgi only)
and `closes` (`Connection: close`, which takes a new server connection too under `http-reuse safe`). CPU is the proxy's user and system
time over a run which saturates it, latency that of a second run at a fixed rate. Each figure is the median of the rounds. A FastCGI
row without its h1 row says nothing: what both cost more than C is not FastCGI's."""
import argparse
import json
import os
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("work")
parser.add_argument("binaries", nargs="+")
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--threads", default="1")
parser.add_argument("--clients", default="1,40,400")
parser.add_argument("--proto", default="fcgi,h1")
parser.add_argument("--kinds", default="kept,upload")
parser.add_argument("--sizes", default="1kB,100kB,1MB")
parser.add_argument("--only", default="")
parser.add_argument("--record", type=int, default=32768, help="content of the application's STDOUT records")
parser.add_argument("--out", help="appends a line of JSON for every measurement")
args = parser.parse_args()
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
TICK = os.sysconf("SC_CLK_TCK")
work = Path(args.work)
work.mkdir(parents=True, exist_ok=True)
source = Path(__file__).with_name("fcgi_app.rs")
app_binary = work / "fcgi_app"
if not app_binary.exists() or app_binary.stat().st_mtime < source.stat().st_mtime:
    subprocess.run(["rustc", "-O", str(source), "-o", str(app_binary)], check=True)
BASE = 21000 + os.getpid() % 500 * 16
SIZES = {"1kB": 1024, "100kB": 100 << 10, "1MB": 1 << 20}
# The ports of the servers, then of the frontends: one of each size, then the `nokeep` ones.
apps, cfg = [], {}
head = """global
  maxconn 9000
  nbthread %d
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
FRONTS, body, port = {}, "", BASE
for proto in ("fcgi", "h1"):
    for size, length in SIZES.items():
        server = port
        port += 1
        apps.append(f"h1:{server}={length}" if proto == "h1" else f"{server}={length}/{args.record}")
        for keep in ("keep", "nokeep"):
            name = f"{proto}_{size}_{keep}"
            FRONTS[(proto, size, keep)] = port
            body += f"frontend f{name}\n  bind 127.0.0.1:{port}\n  default_backend {name}\nbackend {name}\n"
            body += f"  use-fcgi-app {keep}\n  server s 127.0.0.1:{server} proto fcgi\n" if proto == "fcgi" else f"  server s 127.0.0.1:{server}\n"
            port += 1
THREADS = [int(t) for t in args.threads.split(",")]
for threads in THREADS:
    (work / f"perf{threads}.cfg").write_text(head % threads + body)
for size, length in SIZES.items():
    (work / f"post{size}").write_bytes(b"u" * length)
# requests of the saturating run with one client and with more, then rate and seconds of the one for latency
COUNTS = {"1kB": (20000, 40000, 2000), "100kB": (5000, 10000, 500), "1MB": (800, 2000, 80)}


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


def measure(binary, proto, kind, size, clients, threads):
    one, many, rate = COUNTS[size]
    total = one if clients == 1 else many
    if clients == 1:
        rate //= 4
    port = FRONTS[(proto, "1kB" if kind == "upload" else size, "nokeep" if kind == "nokeep" else "keep")]
    extra = {"upload": ["-d", str(work / f"post{size}")], "closes": ["-H", "connection: close"]}.get(kind, [])
    process = subprocess.Popen([binary, "-db", "-f", str(work / f"perf{threads}.cfg")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        load(port, clients, extra + [f"-n{max(total // 10, clients)}"])
        before = cpu(process)
        done, failed = load(port, clients, extra + [f"-n{total}"])
        each = (cpu(process) - before) / len(done) * 1e6
        times, late = load(port, clients, extra + [f"--rps={max(rate / clients, 1):g}", f"-n{max(rate * 3 // 2, clients * 2)}"])
        at = lambda share: times[min(len(times) - 1, int(len(times) * share))]
        return {"cpu": each, "p50": at(0.5), "p99": at(0.99), "failed": failed + late}
    finally:
        process.kill()
        process.wait()


servers = subprocess.Popen([str(app_binary), *apps])
try:
    time.sleep(0.2)
    binaries = [b.split("=", 1) for b in args.binaries]
    print(f"load {os.getloadavg()[0]:.1f}; us: CPU per request, latency median and 99th; failed requests")
    for threads in THREADS:
        for kind in args.kinds.split(","):
            for size in args.sizes.split(","):
                if kind == "upload" and size != "100kB":
                    continue
                for clients in (int(c) for c in args.clients.split(",")):
                    for proto in args.proto.split(","):
                        if kind == "nokeep" and proto == "h1":
                            continue
                        label = f"{proto:4} {kind:6} {size:5} c{clients:<3} t{threads}"
                        if not any(part in label for part in args.only.split(",")):
                            continue
                        found = {name: [] for name, _ in binaries}
                        for round_ in range(args.rounds):
                            for name, binary in binaries if round_ % 2 == 0 else binaries[::-1]:
                                found[name].append(measure(binary, proto, kind, size, clients, threads))
                                if args.out:
                                    with open(args.out, "a") as out:
                                        out.write(json.dumps({"row": label, "name": name, **found[name][-1]}) + "\n")
                        row = []
                        for name, rounds in found.items():
                            m = {key: statistics.median(r[key] for r in rounds) for key in rounds[0]}
                            row.append(f"{name} {m['cpu']:.0f} {m['p50']:.0f} {m['p99']:.0f}" + (f" FAILED {m['failed']:.0f}" if m["failed"] else ""))
                        print(label, " | ".join(row), flush=True)
finally:
    servers.kill()
    servers.wait()
