#!/usr/bin/env python3
"""Throughput and what a listener sends under loss, with bodies of 1 MB over HTTP/3.

    loss_bulk.py BINARY SEED [LOSS%=2] [N=60] [down|up]
The client is the reference, behind a relay which drops datagrams both ways. Prints the requests done, the time, the
CPU of BINARY and the datagrams and bytes it sent. Run the same seed for both binaries; a run in which the reference
also loses requests says nothing."""
import os, sys, random, socket, select, subprocess, threading, time, tempfile, re
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("W", tempfile.mkdtemp(prefix="quic-loss-bulk-"))
from common import W, REF, start, wait_port
binary, seed = os.path.abspath(sys.argv[1]), int(sys.argv[2])
loss = float(sys.argv[3]) / 100 if len(sys.argv) > 3 else 0.02
N = int(sys.argv[4]) if len(sys.argv) > 4 else 60
way = sys.argv[5] if len(sys.argv) > 5 else "down"
B = int(os.environ.get("BASE", "23100")) + seed % 50 * 8
QUIC, RELAY, GW, ORIGIN = B, B + 1, B + 2, B + 3
CNT = [0, 0]
def relay():
    rng = [random.Random(seed), random.Random(seed + 1000)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", RELAY))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    up, rev = {}, {}
    while True:
        r, _, _ = select.select([s] + list(rev), [], [])
        for x in r:
            for _ in range(64):
                try: d, a = x.recvfrom(65536, socket.MSG_DONTWAIT)
                except OSError: break
                if x is s:
                    if a not in up:
                        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("127.0.0.1", QUIC))
                        u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20); up[a] = u; rev[u] = a
                    if rng[0].random() >= loss:
                        try: up[a].send(d)
                        except OSError: pass
                else:
                    CNT[0] += 1; CNT[1] += len(d)
                    if rng[1].random() >= loss:
                        s.sendto(d, rev[x])
threading.Thread(target=relay, daemon=True).start()
DFLT = "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n"
open(W + "/body", "wb").write(os.urandom(1 << 20))
procs = []
try:
    procs.append(start(REF, f"global\n  nbthread 2\ndefaults\n  mode haterm\n  timeout client 30s\nfrontend f\n  bind 127.0.0.1:{ORIGIN}\n", "o"))
    p = start(binary, f"global\n  nbthread 1\n  stats socket {W}/sock level admin\n  limited-quic\n{DFLT}listen l\n  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3\n  server s 127.0.0.1:{ORIGIN}\n", "p")
    procs.append(p); time.sleep(0.3)
    procs.append(start(REF, f"global\n  nbthread 1\n  limited-quic\n  expose-experimental-directives\n{DFLT}listen g\n  bind 127.0.0.1:{GW}\n  server s quic4@127.0.0.1:{RELAY} ssl verify none alpn h3 sni str(a.example)\n", "g"))
    wait_port(GW); time.sleep(0.3)
    url = ["-d", W + "/body", f"http://127.0.0.1:{GW}/"] if way == "up" else [f"http://127.0.0.1:{GW}/?s=1m"]
    def cpu():
        f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split(); return (int(f[11]) + int(f[12])) * 10
    a, t = cpu(), time.time()
    out = subprocess.run(["h2load", "--h1", "-c4", f"-n{N}"] + url, capture_output=True, text=True, timeout=100).stdout
    t = time.time() - t; b = cpu()
    k = socket.socket(socket.AF_UNIX); k.connect(W + "/sock"); k.sendall(b"show stat\n"); r = b""
    while True:
        d = k.recv(65536)
        if not d: break
        r += d
    lines = r.decode().splitlines(); head = lines[0][2:].split(",")
    row = next(l.split(",") for l in lines[1:] if l.startswith("l,FRONTEND"))
    st = dict(zip(head, row))
    ok = re.search(r"(\d+) succeeded", out)[1]
    print(f"ok {ok}/{N} time {t:.2f}s cpu {b-a}ms server sent {CNT[0]} datagrams {CNT[1] / 1e6:.2f} MB")
finally:
    for q in procs: q.kill(); q.wait()
