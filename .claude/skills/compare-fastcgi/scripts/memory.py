#!/usr/bin/env python3
"""What a pair of connections holds: kB of VmRSS a connection pair, idle after a request and with a client which does
not read a large answer, over FastCGI and over HTTP/1.

    memory.py WORK NAME=BINARY... [--idle 2000] [--stalled 400] [--rounds 2]

`http-reuse never` keeps each client's server connection with its session, so that every pair is there. The stalled
clients ask for 4 MB and read nothing, with small socket buffers."""
import argparse
import os
import resource
import socket
import subprocess
import time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("work")
parser.add_argument("binaries", nargs="+")
parser.add_argument("--idle", type=int, default=2000)
parser.add_argument("--stalled", type=int, default=400)
parser.add_argument("--rounds", type=int, default=2)
args = parser.parse_args()
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
work = Path(args.work)
work.mkdir(parents=True, exist_ok=True)
source = Path(__file__).with_name("fcgi_app.rs")
app = work / "fcgi_app"
if not app.exists() or app.stat().st_mtime < source.stat().st_mtime:
    subprocess.run(["rustc", "-O", str(source), "-o", str(app)], check=True)
BASE = 22000 + os.getpid() % 500 * 12
SMALL, LARGE, H1S, H1L, A, B, C, D = (BASE + i for i in range(8))
cfg = """global
  maxconn 9000
  nbthread 1
defaults
  mode http
  timeout client 60s
  timeout server 60s
  timeout connect 5s
  http-reuse never
fcgi-app app
  docroot /srv/www
"""
for front, back, name, proto in ((SMALL, A, "fs", True), (LARGE, B, "fl", True), (H1S, C, "hs", False), (H1L, D, "hl", False)):
    cfg += f"frontend f{name}\n  bind 127.0.0.1:{front}\n  default_backend {name}\nbackend {name}\n"
    cfg += f"  use-fcgi-app app\n  server s 127.0.0.1:{back} proto fcgi\n" if proto else f"  server s 127.0.0.1:{back}\n"
(work / "memory.cfg").write_text(cfg)


def rss(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError("no VmRSS")


def measure(binary, port, count, stalled):
    process = subprocess.Popen([binary, "-db", "-f", str(work / "memory.cfg")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    clients = []

    def open_one():
        s = socket.socket()
        if stalled:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.settimeout(10)
        s.connect(("127.0.0.1", port))
        s.sendall(b"GET /a.php HTTP/1.1\r\nHost: h\r\n\r\n")
        if not stalled:
            got = b""
            while len(got.partition(b"\r\n\r\n")[2]) < 1024:
                part = s.recv(4096)
                assert part, got[:100]
                got += part
        return s

    try:
        time.sleep(0.4)
        clients.append(open_one())
        time.sleep(0.3)
        before = rss(process.pid)
        for _ in range(count):
            clients.append(open_one())
        time.sleep(1.5)
        return (rss(process.pid) - before) / count
    finally:
        for s in clients:
            s.close()
        process.kill()
        process.wait()


servers = subprocess.Popen([str(app), f"{A}=1024", f"{B}={4 << 20}", f"h1:{C}=1024", f"h1:{D}={4 << 20}"])
try:
    time.sleep(0.2)
    binaries = [b.split("=", 1) for b in args.binaries]
    for label, port, count, stalled in (("fcgi idle", SMALL, args.idle, False), ("h1 idle", H1S, args.idle, False),
                                        ("fcgi stalled", LARGE, args.stalled, True), ("h1 stalled", H1L, args.stalled, True)):
        found = {name: [] for name, _ in binaries}
        for _ in range(args.rounds):
            for name, binary in binaries:
                found[name].append(measure(binary, port, count, stalled))
        print(label, " | ".join(f"{name} {min(v):.1f}-{max(v):.1f}" for name, v in found.items()), "kB a pair", flush=True)
finally:
    servers.kill()
    servers.wait()
