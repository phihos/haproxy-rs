#!/usr/bin/env python3
"""The requests of the first second of a load over HTTP/2 and TLS, during which every connection makes its handshake.

    .claude/skills/catch-up/quiet.sh python3 -I firstsecond.py LABEL=BINARY [LABEL=BINARY...] [options]
    --control       adds `slow-C`: the reference with OpenSSL's AVX-512 IFMA hidden, so it signs RSA as fast as ours does
    --cert FILE     certificate and key in one file (default: the RSA one of the reference's tests)
    --rate 4000 --streams 4 --conns 40 --seconds 2 --runs 6 --bins

Per label the medians of the runs: h2load's connect times (ms), the latency (us) of all requests (p99.9), of those sent in
the first second (`f`) and after it (`l`), and the proxy's CPU (ms). `--bins`: the requests of the first second by the
10 ms in which they were sent, as count/median/max. Binaries take turns. The server behind is the reference."""
import argparse
import atexit
import glob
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
p.add_argument("--control", action="store_true")
p.add_argument("--cert")
p.add_argument("--rate", type=int, default=4000)
p.add_argument("--streams", type=int, default=4)
p.add_argument("--conns", type=int, default=40)
p.add_argument("--seconds", type=float, default=2)
p.add_argument("--runs", type=int, default=6)
p.add_argument("--bins", action="store_true")
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
CERT = os.path.abspath(a.cert) if a.cert else REF + "/reg-tests/ssl/certs/common.pem"
work = Path(tempfile.mkdtemp(prefix="firstsecond-"))
started = []


@atexit.register
def end():
    for process in started:
        process.kill()
        process.wait()
    shutil.rmtree(work, True)


BASE = 24000 + os.getpid() % 900 * 4
SERVER, TLS = BASE, BASE + 1
COMMON = "global\n  maxconn 9000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(COMMON + f"frontend s\n  bind 127.0.0.1:{SERVER}\n  http-request return status 200 content-type text/plain string {'x' * 100}\n")
(work / "proxy.cfg").write_text(COMMON + f"frontend tls\n  bind 127.0.0.1:{TLS} ssl crt {CERT} alpn h2\n  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}\n")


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
    return sum(int(Path(f).read_text().split()[0]) for f in glob.glob(f"/proc/{process.pid}/task/*/schedstat")) / 1e6


def load(n, rate):
    log = work / "log"
    log.unlink(missing_ok=True)
    extra = [f"--rps={rate / a.conns:g}"] if rate else []
    out = subprocess.run(["timeout", "60", "h2load", f"-c{a.conns}", f"-m{a.streams}", f"-n{n}", f"--log-file={log}", *extra,
                          f"https://127.0.0.1:{TLS}/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
    rows = [line.split("\t") for line in log.read_text().splitlines()]
    good = [(int(r[0]), int(r[2])) for r in rows if r[1] == "200"]
    if len(good) != n:
        sys.exit(f"{len(good)} of {n} answered\n{out}")
    return good, out


def at(times, q):
    times = sorted(times)
    return times[min(len(times) - 1, int(len(times) * q))]


def ms(text):
    value, unit = re.match(r"([\d.]+)(us|ms|s)", text).groups()
    return float(value) * {"us": 1e-3, "ms": 1, "s": 1000}[unit]


binaries = [b.split("=", 1) for b in a.binaries]
if a.control:
    slow = work / "slow" / "haproxy"
    slow.parent.mkdir()
    slow.write_text(f'#!/bin/sh\nexec env OPENSSL_ia32cap=:~0x200000 {REF}/haproxy "$@"\n')
    slow.chmod(0o755)
    binaries.append(["slow-C", str(slow)])
start(REF + "/haproxy", "server.cfg", SERVER)
kept = {label: [] for label, _ in binaries}
bins = {label: {} for label, _ in binaries}
for run in range(a.runs):
    for label, binary in binaries:
        proxy = start(binary, "proxy.cfg", TLS)
        load(4000, 0)
        before = cpu(proxy)
        good, out = load(int(a.rate * a.seconds), a.rate)
        used = cpu(proxy) - before
        stop(proxy)
        first = min(t for t, _ in good)
        f = [d for t, d in good if t - first <= 1e6]
        later = [d for t, d in good if t - first > 1e6] or f
        c = re.search(r"time for connect:\s+(\S+)\s+(\S+)\s+(\S+)", out)
        kept[label].append(dict(conn_mean=ms(c[3]), conn_max=ms(c[2]), all999=at([d for _, d in good], .999), f50=at(f, .5),
                                f99=at(f, .99), f999=at(f, .999), fmax=max(f), l999=at(later, .999), cpu=used))
        for t, d in good:
            if t - first <= 1e6:
                bins[label].setdefault(int((t - first) / 10000), []).append(d)
for label, rows in kept.items():
    print(f"{label:8}", " ".join(f"{k}={statistics.median(r[k] for r in rows):.0f}" for k in rows[0]))
    for k in ("conn_max", "all999", "fmax"):
        print(f"{'':8} {k} of the runs: {[int(r[k]) for r in rows]}")
if a.bins:
    for label, b in bins.items():
        print(label, "ms:count/median/max", " ".join(
            f"{i * 10}:{len(b[i]) // a.runs}/{statistics.median(b[i]) / 1000:.1f}/{max(b[i]) / 1000:.1f}" for i in sorted(b)[:25]))
