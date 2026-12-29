#!/usr/bin/env python3
"""Requests of established connections while new TLS connections arrive at a rate: whether a handshake holds them up.

    .claude/skills/catch-up/quiet.sh python3 -B beside.py LABEL=BINARY [LABEL=BINARY...] [options]
    --hs 0,200,500,1000     new connections per second, one request each, full handshake
    --est h1-clear,h1-tls,h2-clear,h2-tls      what the established connections speak
    --rps 4000  --conns 40  --streams 10 (HTTP/2)   of the established connections
    --key ec|rsa            --runs 3  --seconds 4  --threads 1
    --quic                  the new connections are QUIC ones, which the reference makes for requests sent to it at that rate
                            (`http-reuse never`); a "connect" is then the time of such a request
    --to-server             the handshakes are the proxy's own, to the origin: the new load is clear requests to a
                            backend which makes a connection with a full handshake for each; a "connect" is such a request

The origin is the reference. A line: p50/p99/p999/max of the requests of the established connections in microseconds, only
those sent while connections arrive; the rate of handshakes reached; mean and max time of a connect (h2load's, TCP and TLS);
the proxy's CPU. Binaries take turns, and the figures are the medians of the runs, with the p999 of each run below."""
import argparse
import atexit
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("binaries", nargs="+")
p.add_argument("--hs", default="0,200,500,1000")
p.add_argument("--est", default="h1-clear,h1-tls,h2-clear,h2-tls")
p.add_argument("--rps", type=int, default=4000)
p.add_argument("--conns", type=int, default=40)
p.add_argument("--streams", type=int, default=10)
p.add_argument("--key", default="ec", choices=["ec", "rsa"])
p.add_argument("--runs", type=int, default=3)
p.add_argument("--seconds", type=float, default=4)
p.add_argument("--threads", type=int, default=1)
p.add_argument("--quic", action="store_true")
p.add_argument("--to-server", action="store_true")
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
work = Path(tempfile.mkdtemp(prefix="beside-"))
started = []


@atexit.register
def end():
    for process in started:
        process.kill()
        process.wait()
    shutil.rmtree(work, True)


key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" if a.key == "ec" else "-newkey rsa:2048"
subprocess.run(f"openssl req -x509 {key} -nodes -days 30 -subj /CN=localhost -keyout {work}/k -out {work}/c 2>/dev/null && "
               f"cat {work}/c {work}/k >{work}/pem", shell=True, check=True)
BASE = 24000 + os.getpid() % 1000 * 6
SERVER, TLS, H1, H2, QUIC, RELAY = range(BASE, BASE + 6)
SERVER_TLS, NEW = SERVER + 9000, SERVER + 9001
TICK = os.sysconf("SC_CLK_TCK")
COMMON = "global\n  expose-experimental-directives\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(COMMON % 1 + f"frontend s\n  bind 127.0.0.1:{SERVER}\n  bind 127.0.0.1:{SERVER_TLS} ssl crt {work}/pem\n  http-request return status 200 content-type text/plain string {'x' * 100}\n")
(work / "proxy.cfg").write_text(COMMON % a.threads + f"""frontend tls
  bind 127.0.0.1:{TLS} ssl crt {work}/pem alpn h2,http/1.1
  default_backend b
frontend h1
  bind 127.0.0.1:{H1}
  default_backend b
frontend h2
  bind 127.0.0.1:{H2} proto h2
  default_backend b
frontend quic
  bind quic4@127.0.0.1:{QUIC} ssl crt {work}/pem alpn h3
  default_backend b
backend b
  server s 127.0.0.1:{SERVER}
frontend new
  bind 127.0.0.1:{NEW}
  default_backend n
backend n
  http-reuse never
  server s 127.0.0.1:{SERVER_TLS} ssl verify none no-ssl-reuse max-reuse 0
""")
(work / "relay.cfg").write_text(COMMON % 1 + f"""frontend r
  bind 127.0.0.1:{RELAY}
  default_backend q
backend q
  http-reuse never
  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 no-ssl-reuse max-reuse 0
""")


def start(binary, cfg, port):
    process = subprocess.Popen([binary, "-db", "-f", str(work / cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    started.append(process)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
    sys.exit(f"{binary} does not start")


def stop(process):
    process.kill()
    process.wait()
    started.remove(process)


def cpu(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def established(kind, n):
    proto, secured = kind.split("-")
    port = TLS if secured == "tls" else H1 if proto == "h1" else H2
    url = f"{'https' if secured == 'tls' else 'http'}://127.0.0.1:{port}/"
    shape = ["--h1"] if proto == "h1" else [f"-m{a.streams}"]
    log = work / "log"
    log.unlink(missing_ok=True)
    return log, ["timeout", "60", "h2load", *shape, f"-c{a.conns}", f"-n{n}", f"--rps={a.rps / a.conns}", f"--log-file={log}", url]


def seconds(text):
    number, unit = re.match(r"([\d.]+)(us|ms|s)", text).groups()
    return float(number) * {"us": 1e-6, "ms": 1e-3, "s": 1}[unit]


def one(binary, kind, rate):
    proxy = start(binary, "proxy.cfg", H1)
    try:
        log, command = established(kind, int(a.rps * (a.seconds + 2)))
        out = open(work / "est.out", "w")
        load = subprocess.Popen(command, stdout=out, stderr=out)
        started.append(load)
        time.sleep(1.5)
        before, at = cpu(proxy), time.time()
        connect = None
        if rate and (a.quic or a.to_server):
            n = int(rate * a.seconds)
            new = subprocess.run(["timeout", "60", "h2load", "--h1", "-c40", f"-n{n}", f"--rps={rate / 40}",
                                  f"http://127.0.0.1:{NEW if a.to_server else RELAY}/"], capture_output=True, text=True).stdout
            found = re.search(r"time for request:\s+(\S+)\s+(\S+)\s+(\S+)", new)
            done = re.search(r"(\d+) succeeded", new)
            elapsed = re.search(r"finished in (\S+),", new)
            if not found or int(done[1]) != n:
                sys.exit(f"{binary}: handshakes failed\n{new}")
            connect = (seconds(found[3]) * 1000, seconds(found[2]) * 1000, n / seconds(elapsed[1]))
        elif rate:
            n = int(rate * a.seconds)
            new = subprocess.run(["timeout", "60", "h2load", "--h1", f"-c{n}", f"-n{n}", f"-r{rate // 50}", "--rate-period=20ms", f"https://127.0.0.1:{TLS}/"],
                                 capture_output=True, text=True).stdout
            found = re.search(r"time for connect:\s+(\S+)\s+(\S+)\s+(\S+)", new)
            done = re.search(r"(\d+) succeeded", new)
            elapsed = re.search(r"finished in (\S+),", new)
            if not found or int(done[1]) != n:
                sys.exit(f"{binary}: handshakes failed\n{new}")
            connect = (seconds(found[3]) * 1000, seconds(found[2]) * 1000, n / seconds(elapsed[1]))
        else:
            time.sleep(a.seconds)
        used, until = cpu(proxy) - before, time.time()
        load.wait()
        started.remove(load)
        rows = [line.split("\t") for line in log.read_text().splitlines()]
        good = [(int(r[0]) / 1e6, int(r[2])) for r in rows if r[1] == "200"]
        if len(good) != len(rows) or not good:
            sys.exit(f"{binary}: {len(good)} of {len(rows)} answered\n{(work / 'est.out').read_text()}")
        times = sorted(d for t, d in good if at + 0.2 <= t <= until)
        if not times:
            sys.exit(f"no request in the window: {good[0][0]} {at} {until}")
        q = lambda f: times[min(len(times) - 1, int(len(times) * f))]
        return (q(0.5), q(0.99), q(0.999), times[-1]), connect, used / (until - at) * 100
    finally:
        stop(proxy)


def main():
    binaries = [b.split("=", 1) for b in a.binaries]
    start(REF + "/haproxy", "server.cfg", SERVER)
    if a.quic:
        start(REF + "/haproxy", "relay.cfg", RELAY)
    for kind in a.est.split(","):
        for rate in (int(r) for r in a.hs.split(",")):
            kept = {label: [] for label, _ in binaries}
            for _ in range(a.runs):
                for label, binary in binaries:
                    kept[label].append(one(os.path.abspath(binary), kind, rate))
            print(f"== {kind} {a.rps}/s, {a.key}, {rate} new/s")
            for label, rows in kept.items():
                middle = lambda f: statistics.median(f(r) for r in rows)
                line = f"{label:8} " + "/".join(str(int(middle(lambda r: r[0][i]))) for i in range(4))
                if rate:
                    line += (f"  handshakes {middle(lambda r: r[1][2]):.0f}/s connect mean {middle(lambda r: r[1][0]):.2f} "
                             f"max {middle(lambda r: r[1][1]):.1f} ms")
                print(f"{line}  cpu {middle(lambda r: r[2]):.0f}%   p999 {[r[0][2] for r in rows]}")
            sys.stdout.flush()


main()
