#!/usr/bin/env python3
"""Latency, CPU, throughput and memory of the reference and ours, side by side.

    .claude/skills/catch-up/quiet.sh python3 -B performance.py REF OURS [--out FILE.jsonl] [--rounds 3] [--rate 4000] [--threads 1,4]

OURS is a release build, `cargo build --release` or one of scripts/release/build.sh; the result says which (`build`). Needs h2load (package nghttp2-client). For each kind of request the two binaries take turns, `rounds` times, and the
median of the rounds counts. Every kind is measured with each number of `--threads`; the rows of more than the first are
named with it (`keep-alive, 4 threads`). The load and the server share the machine's cores with the proxy: `driver` is the
CPU h2load took per request of the full load. Latency is taken at a fixed rate over 40 connections, well below what either can do, so that it shows the time a
request spends inside the proxy and not a queue; the line `server` is the same load without a proxy, to be subtracted in thought. Memory is
VmRSS per connection with 2000 connections which have made one request and wait. New connections are not in it (icount.py has
them, compare-tls-handshakes the handshakes). `split POST` is one client which writes head and body apart with Nagle's algorithm on, as
many do: 40 ms there are an acknowledgement held back. A figure of a loaded machine (the load is printed) is not one.
"""
import argparse
import hashlib
import json
import os
import re
import resource
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("ref")
parser.add_argument("ours")
parser.add_argument("--out")
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--rate", type=int, default=4000)
parser.add_argument("--threads", default="1,4")
args = parser.parse_args()
THREADS = [int(t) for t in args.threads.split(",")]
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
TICK = os.sysconf("SC_CLK_TCK")
CERT = Path("/home/user/upstream/ref/reg-tests/ssl/certs/common.pem")
work = Path(tempfile.mkdtemp(prefix="performance"))
BASE = 21000 + os.getpid() % 500 * 16
SERVER, KEEP, RETURN, LOG, TLS = (BASE + i for i in range(5))
COMMON = "global\n  maxconn 9000\n  nbthread %d\n%sdefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"


def write(name, text):
    (work / name).write_text(text)
    return str(work / name)


server_cfg = write("server.cfg", COMMON % (1, "") + f"""frontend s
  bind 127.0.0.1:{SERVER}
  http-request return status 200 content-type text/plain string {"x" * 100}
""")
PROXY = f"""frontend keep
  bind 127.0.0.1:{KEEP}
  default_backend b
frontend ret
  bind 127.0.0.1:{RETURN}
  http-request return status 200 content-type text/plain string {"x" * 100}
frontend log
  bind 127.0.0.1:{LOG}
  log 127.0.0.1:9 local0
  option httplog
  default_backend b
frontend tls
  bind 127.0.0.1:{TLS} ssl crt {CERT} alpn h2,http/1.1
  default_backend b
backend b
  server s 127.0.0.1:{SERVER}
"""
proxy_cfgs = {n: write(f"proxy{n}.cfg", COMMON % (n, "") + PROXY) for n in THREADS}


def build_of(binary):
    """What kind of build: what build.sh wrote beside it, if that is still about this file, else by the directory."""
    note = Path(binary + ".build")
    if note.exists():
        kind, _, digest = note.read_text().strip().rpartition(" sha256=")
        if hashlib.sha256(Path(binary).read_bytes()).hexdigest() == digest:
            return kind
    parts = Path(binary).resolve().parts[:-1]
    return next((p for p in reversed(parts) if p in ("release", "quick", "debug")), "unknown")


def start(binary, cfg, port):
    process = subprocess.Popen([binary, "-db", "-f", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
    sys.exit(f"{binary} does not start")


def stop(process):
    process.send_signal(signal.SIGKILL)
    process.wait()


def cpu(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def rss(process):
    return int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{process.pid}/status").read_text())[1])


def load(url, *extra):
    log = work / "log"
    log.unlink(missing_ok=True)
    out = subprocess.run(["h2load", "-c40", f"--log-file={log}", *extra, url], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
    times = sorted(int(line.split("\t")[2]) for line in log.read_text().splitlines() if line.split("\t")[1] == "200")
    if not times:
        sys.exit(out)
    rate = float(re.search(r"finished in .*?, ([\d.]+) req/s", out)[1])
    return times, rate


def at(times, share):
    return times[min(len(times) - 1, int(len(times) * share))]


KINDS = {
    "keep-alive": (f"http://127.0.0.1:{KEEP}/", ["--h1"]),
    "with log": (f"http://127.0.0.1:{LOG}/", ["--h1"]),
    "return": (f"http://127.0.0.1:{RETURN}/", ["--h1"]),
    "HTTP/2 over TLS": (f"https://127.0.0.1:{TLS}/", ["-m4"]),
}


def driven():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


def measure(process):
    figures = {}
    for kind, (url, extra) in KINDS.items():
        load(url, *extra, "-n4000")
        per_second = args.rate // 40
        times, _ = load(url, *extra, f"--rps={per_second}", f"-n{args.rate * 4}")
        before, own = cpu(process), driven()
        full, rate = load(url, *extra, "-n40000")
        figures[kind] = {"p50": at(times, 0.5), "p99": at(times, 0.99), "p999": at(times, 0.999),
                         "cpu": (cpu(process) - before) / len(full) * 1e6, "rate": rate,
                         "driver": (driven() - own) / len(full) * 1e6}
    times = split_post()
    figures["split POST"] = {"p50": at(times, 0.5), "p99": at(times, 0.99), "p999": at(times, 0.999)}
    return figures


def split_post():
    """One request after the other whose head and body are written apart; times in us."""
    client = socket.create_connection(("127.0.0.1", KEEP))
    client.settimeout(5)
    times = []
    for _ in range(500):
        began = time.perf_counter()
        client.sendall(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 100\r\n\r\n")
        client.sendall(b"a" * 100)
        got = b""
        while not got.endswith(b"x" * 100):
            piece = client.recv(4096)
            if not piece:
                sys.exit("split POST: closed after %r" % got)
            got += piece
        times.append((time.perf_counter() - began) * 1e6)
    client.close()
    return sorted(times)


def memory(binary):
    process = start(binary, proxy_cfgs[THREADS[0]], KEEP)
    # The first requests page in the program's code, which is no connection's (it was a kilobyte of each in ours).
    first, kept = 0, []
    for n in range(2200):
        if n == 200:
            first = rss(process)
        client = socket.create_connection(("127.0.0.1", KEEP))
        client.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        client.recv(4096)
        kept.append(client)
    time.sleep(1)
    each = (rss(process) - first) / (len(kept) - 200)
    for client in kept:
        client.close()
    stop(process)
    return each


server = start(args.ref, server_cfg, SERVER)
try:
    began = os.getloadavg()[0]
    rounds = {(n, name): [] for n in THREADS for name in ("ref", "ours")}
    base, _ = load(f"http://127.0.0.1:{SERVER}/", "--h1", f"--rps={args.rate // 40}", f"-n{args.rate * 2}")
    for _ in range(args.rounds):
        for n in THREADS:
            for name, binary in (("ref", args.ref), ("ours", args.ours)):
                process = start(binary, proxy_cfgs[n], KEEP)
                rounds[n, name].append(measure(process))
                stop(process)
    kept = {name: memory(binary) for name, binary in (("ref", args.ref), ("ours", args.ours))}
finally:
    stop(server)
print(f"load {began:.1f} at the start, {os.getloadavg()[0]:.1f} at the end; {args.threads} thread(s), {args.rate} requests/s for the latency")
print(f"{'server':17} p50 {at(base, 0.5)} us  p99 {at(base, 0.99)} us")
kind_of_build = build_of(args.ours)
print(f"ours is a build of kind: {kind_of_build}")
if kind_of_build in ("debug", "quick", "unknown"):
    print("  figures against the reference are those of a release build")
result = {"time": time.strftime("%Y-%m-%dT%H:%M", time.gmtime()), "build": kind_of_build, "load": began, "threads": THREADS[0], "idle_kb": kept}
for n in THREADS:
    for kind in [*KINDS, "split POST"]:
        row = {name: {key: round(statistics.median(r[kind][key] for r in rounds[n, name]), 1) for key in rounds[n, name][0][kind]}
               for name in ("ref", "ours")}
        label = kind if n == THREADS[0] else f"{kind}, {n} threads"
        result[label] = row
        c, o = row["ref"], row["ours"]
        print(f"{label:28}" + "  ".join(f"{key} {c[key]:.0f}/{o[key]:.0f} ({o[key] / c[key]:.2f})" for key in c))
print(f"{'idle connection':17}{kept['ref']:.1f}/{kept['ours']:.1f} kB ({kept['ours'] / kept['ref']:.1f})")
print("C/ours (factor): latency and CPU in us, rate in requests/s")
if args.out:
    with open(args.out, "a") as out:
        out.write(json.dumps(result) + "\n")
