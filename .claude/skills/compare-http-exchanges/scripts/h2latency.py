#!/usr/bin/env python3
"""Latency of HTTP/2 requests at a fixed rate, the reference and others in turns, with the connections' first second apart.

    .claude/skills/catch-up/quiet.sh python3 -B h2latency.py LABEL=BINARY [LABEL=BINARY...] [options]
    --rates 8000,14000   requests per second in all     --streams 1,10,100   per connection
    --proto tls,clear,h1,h1tls (HTTP/1: give --streams 1)   --cert FILE   --runs 5   --seconds 5   --conns 40   --threads 1
    --max                only measure what each can do (no rate), to choose the rates from

The server behind is the reference, over HTTP/2 with `--server-h2`. The handshakes of the default certificate (RSA) spread the connections out; with an
ECDSA one (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost`, certificate
and key in one file) all send at the same moment, which is a burst at every period of `--rps`. Times are those of h2load's log, from the request's submission. `all` counts every request;
`later` leaves out what was sent in the first second, where 40 handshakes are made while the first requests of the connections
wait: with a few thousand requests that alone decides the p999. Per run and, at the end, the median of the runs; `max` of
`later` shows a stall. A line: p50/p99/p999/max in microseconds, the rate reached, the proxy's CPU per request.
"""
import argparse
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("binaries", nargs="+")
p.add_argument("--rates", default="8000")
p.add_argument("--streams", default="1,10,100")
p.add_argument("--proto", default="tls", help="tls, clear (HTTP/2), h1, h1tls")
p.add_argument("--cert", help="certificate and key in one file; ECDSA ones make all connections send at once")
p.add_argument("--runs", type=int, default=5)
p.add_argument("--seconds", type=float, default=5)
p.add_argument("--conns", type=int, default=40)
p.add_argument("--threads", type=int, default=1)
p.add_argument("--server-h2", action="store_true", help="HTTP/2 to the server")
p.add_argument("--max", action="store_true")
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
CERT = os.path.abspath(a.cert) if a.cert else REF + "/reg-tests/ssl/certs/common.pem"
work = Path(tempfile.mkdtemp(prefix="h2latency-"))
BASE = 24000 + os.getpid() % 900 * 4
SERVER, TLS, CLEAR, H1 = BASE, BASE + 1, BASE + 2, BASE + 3
H1TLS = BASE - 1
TICK = os.sysconf("SC_CLK_TCK")
H2 = " proto h2" if a.server_h2 else ""
COMMON = "global\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(COMMON % 1 + f"frontend s\n  bind 127.0.0.1:{SERVER}{H2}\n  http-request return status 200 content-type text/plain string {'x' * 100}\n")
(work / "proxy.cfg").write_text(COMMON % a.threads + f"""frontend tls
  bind 127.0.0.1:{TLS} ssl crt {CERT} alpn h2
  default_backend b
frontend clear
  bind 127.0.0.1:{CLEAR} proto h2
  default_backend b
frontend h1
  bind 127.0.0.1:{H1}
  default_backend b
frontend h1tls
  bind 127.0.0.1:{H1TLS} ssl crt {CERT} alpn http/1.1
  default_backend b
backend b
  server s 127.0.0.1:{SERVER}{H2}
""")


def start(binary, cfg, port):
    process = subprocess.Popen([binary, "-db", "-f", str(work / cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
    process.kill()
    sys.exit(f"{binary} does not start")


def stop(process):
    process.send_signal(signal.SIGKILL)
    process.wait()


def cpu(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def load(proto, streams, rate, n):
    url = {"tls": f"https://127.0.0.1:{TLS}/", "clear": f"http://127.0.0.1:{CLEAR}/",
           "h1": f"http://127.0.0.1:{H1}/", "h1tls": f"https://127.0.0.1:{H1TLS}/"}[proto]
    log = work / "log"
    log.unlink(missing_ok=True)
    extra = [f"--rps={rate / a.conns:g}"] if rate else []
    if proto.startswith("h1"):
        extra.append("--h1")
    out = subprocess.run(["timeout", "60", "h2load", f"-c{a.conns}", f"-m{streams}", f"-n{n}", f"--log-file={log}", *extra, url],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
    rows = [line.split("\t") for line in log.read_text().splitlines()]
    good = [(int(r[0]), int(r[2])) for r in rows if r[1] == "200"]
    log.unlink()
    if len(good) != n:
        sys.exit(f"{len(good)} of {n} answered\n{out}")
    first = min(t for t, _ in good)
    done = max(t + d for t, d in good)
    return good, first, n / (done - first) * 1e6


def figures(times):
    times = sorted(times)
    at = lambda q: times[min(len(times) - 1, int(len(times) * q))]
    return (at(0.5), at(0.99), at(0.999), times[-1])


def main():
    binaries = [b.split("=", 1) for b in a.binaries]
    server = start(REF + "/haproxy", "server.cfg", SERVER)
    try:
        for proto in a.proto.split(","):
            for streams in (int(s) for s in a.streams.split(",")):
                for rate in [0] if a.max else [int(r) for r in a.rates.split(",")]:
                    kept = {label: [] for label, _ in binaries}
                    for run in range(a.runs):
                        for label, binary in binaries:
                            proxy = start(binary, "proxy.cfg", CLEAR)
                            try:
                                load(proto, streams, 0, 4000)
                                before = cpu(proxy)
                                good, first, reached = load(proto, streams, rate, int(rate * a.seconds) if rate else 100000)
                                used = (cpu(proxy) - before) / len(good) * 1e6
                            finally:
                                stop(proxy)
                            later = [d for t, d in good if t - first > 1e6] or [d for _, d in good]
                            kept[label].append((figures([d for _, d in good]), figures(later), reached, used))
                    print(f"== {proto} -m{streams} " + ("as fast as it goes" if not rate else f"at {rate}/s"))
                    for label, rows in kept.items():
                        middle = lambda i: "/".join(str(int(statistics.median(r[i][k] for r in rows))) for k in range(4))
                        print(f"{label:8} all {middle(0):28} later {middle(1):28} {statistics.median(r[2] for r in rows):8.0f}/s "
                              f"{statistics.median(r[3] for r in rows):5.1f}us")
                        print(f"{'':8} p999 of the runs: all {[r[0][2] for r in rows]} later {[r[1][2] for r in rows]}")
                    sys.stdout.flush()
    finally:
        stop(server)


main()
