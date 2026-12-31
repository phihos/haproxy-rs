#!/usr/bin/env python3
"""Many clients which connect at once: when the last handshake is done, and the requests of connections made before meanwhile.

    .claude/skills/catch-up/quiet.sh python3 -I together.py LABEL=BINARY [LABEL=BINARY...] [--clients 400] [--resumed]
    --cert FILE (default: the RSA one of the reference's tests)   --runs 5

The clients are one thread of Python (h2load resumes no session), so it is they who limit what is cheap on the proxy's
side. `--resumed`: all of them offer the session of one connection made before under `localhost`; `--name` is the
server name the storm sends (default `localhost`). Per label the medians: the time until the last and the mean
handshake (ms), how many resumed, and p50/p99/max (ms) of the requests of 10 established HTTP/2 connections at
1000/s sent meanwhile, their number, and the proxy's CPU (ms). Binaries take turns."""
import argparse
import atexit
import glob
import os
import selectors
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("binaries", nargs="+")
p.add_argument("--clients", type=int, default=400)
p.add_argument("--resumed", action="store_true")
p.add_argument("--cert")
p.add_argument("--name", default="localhost", help="the server name of the clients of the storm")
p.add_argument("--runs", type=int, default=5)
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
CERT = os.path.abspath(a.cert) if a.cert else REF + "/reg-tests/ssl/certs/common.pem"
work = Path(tempfile.mkdtemp(prefix="together-"))
started = []


@atexit.register
def end():
    for process in started:
        process.kill()
        process.wait()
    shutil.rmtree(work, True)


BASE = 24002 + os.getpid() % 900 * 4
SERVER, TLS = BASE, BASE + 1
COMMON = "global\n  maxconn 9000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(COMMON + f"frontend s\n  bind 127.0.0.1:{SERVER}\n  http-request return status 200 content-type text/plain string {'x' * 100}\n")
(work / "proxy.cfg").write_text(COMMON + f"frontend tls\n  bind 127.0.0.1:{TLS} ssl crt {CERT} alpn h2,http/1.1\n  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}\n")
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
context.set_alpn_protocols(["http/1.1"])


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


def session():
    with context.wrap_socket(socket.create_connection(("127.0.0.1", TLS)), server_hostname="localhost") as tls:
        tls.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        while tls.recv(4096):
            pass
        return tls.session


def burst(kept):
    selector = selectors.DefaultSelector()
    done, resumed, made = [], 0, []
    began = time.monotonic()
    for _ in range(a.clients):
        raw = socket.socket()
        raw.setblocking(False)
        raw.connect_ex(("127.0.0.1", TLS))
        tls = context.wrap_socket(raw, server_hostname=a.name, session=kept, do_handshake_on_connect=False)
        selector.register(tls, selectors.EVENT_WRITE)
    while len(done) < a.clients:
        ready = selector.select(10)
        if not ready:
            sys.exit(f"{len(done)} of {a.clients} handshakes done")
        for key, _ in ready:
            tls = key.fileobj
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                selector.modify(tls, selectors.EVENT_READ)
                continue
            except ssl.SSLWantWriteError:
                selector.modify(tls, selectors.EVENT_WRITE)
                continue
            selector.unregister(tls)
            done.append((time.monotonic() - began) * 1000)
            resumed += tls.session_reused
            made.append(tls)
    for tls in made:
        tls.close()
    return done[-1], sum(done) / len(done), resumed


def at(times, q):
    times = sorted(times)
    return times[min(len(times) - 1, int(len(times) * q))] / 1000


binaries = [b.split("=", 1) for b in a.binaries]
start(REF + "/haproxy", "server.cfg", SERVER)
kept = {label: [] for label, _ in binaries}
for run in range(a.runs):
    for label, binary in binaries:
        proxy = start(binary, "proxy.cfg", TLS)
        url = f"https://127.0.0.1:{TLS}/"
        subprocess.run(["timeout", "30", "h2load", "-c10", "-n2000", url], stdout=subprocess.DEVNULL)
        offered = session() if a.resumed else None
        log = work / "log"
        log.unlink(missing_ok=True)
        beside = subprocess.Popen(["timeout", "60", "h2load", "-c10", "-m4", "--rps=100", "-D", "4", f"--log-file={log}", url],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(beside)
        time.sleep(1.0)
        before, begun = cpu(proxy), time.time() * 1e6
        last, mean, resumed = burst(offered)
        ended, used = time.time() * 1e6, cpu(proxy) - before
        beside.wait()
        started.remove(beside)
        stop(proxy)
        rows = [line.split("\t") for line in log.read_text().splitlines()]
        during = [int(r[2]) for r in rows if r[1] == "200" and begun <= int(r[0]) <= ended]
        kept[label].append(dict(last=last, mean=mean, resumed=resumed, n=len(during), d50=at(during, .5), d99=at(during, .99),
                                dmax=max(during) / 1000, cpu=used))
for label, rows in kept.items():
    print(f"{label:8}", " ".join(f"{k}={statistics.median(r[k] for r in rows):.1f}" for k in rows[0]))
    for k in ("last", "dmax"):
        print(f"{'':8} {k} of the runs: {[round(r[k]) for r in rows]}")
