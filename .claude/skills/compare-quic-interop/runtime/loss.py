#!/usr/bin/env python3
"""Requests of all sizes to BIN's QUIC listener through a relay which drops datagrams both ways.

    loss.py BINARY SEED [retry]     LOSS=percent (5), N=requests (30), BASE moves the ports
The client is the reference. Run it with the reference as BINARY side by side (side.py) and diff the lines. An upload which
the server answers early (502 or 200) and a long body under load differ from run to run in the reference too."""
import os, sys, random, hashlib, socket, select, subprocess, threading, time, tempfile
sys.dont_write_bytecode = True
HERE_ = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("W", tempfile.mkdtemp(prefix="quic-loss-"))
sys.path.insert(0, HERE_)
import common
from common import W, REF, req, chunked, server_cfg, client_cfg, start, wait_port, exchange, norm, HERE
binary, seed = os.path.abspath(sys.argv[1]), int(sys.argv[2])
bind = "quic-force-retry" if len(sys.argv) > 3 else ""
loss = float(os.environ.get("LOSS", "5")) / 100
B = int(os.environ.get("BASE", "29200"))
BACK, QUIC, RELAY, HTTP = B, B + 1, B + 2, B + 3
def relay():
    rng = random.Random(seed)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", RELAY))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    up, rev = {}, {}
    while True:
        r, _, _ = select.select([s] + list(rev), [], [])
        for x in r:
            try: d, a = x.recvfrom(65536)
            except OSError: continue
            if x is s:
                if a not in up:
                    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(("127.0.0.1", QUIC))
                    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20); up[a] = u; rev[u] = a
                if rng.random() >= loss:
                    try: up[a].send(d)
                    except OSError: pass
            elif rng.random() >= loss:
                s.sendto(d, rev[x])
threading.Thread(target=relay, daemon=True).start()
back = subprocess.Popen([sys.executable, "-I", f"{HERE}/backend.py", str(BACK)])
procs = [back]
try:
    cfg = server_cfg(QUIC, BACK, "", "", bind).replace("timeout client 5s", "timeout client 30s").replace("timeout server 5s", "timeout server 30s")
    procs.append(start(binary, cfg, "srv")); time.sleep(0.3)
    procs.append(start(REF, client_cfg(HTTP, RELAY).replace("timeout server 20s", "timeout server 30s"), "cli")); wait_port(HTTP)
    rng = random.Random(seed + 1)
    bad, t0 = 0, time.time()
    for n in range(int(os.environ.get("N", "30"))):
        size = rng.choice([1, 100, 16384, 70000, 300000, 2000000])
        if rng.random() < 0.4:
            data = req("/p", "POST", body=b"u" * size)
        else:
            data = req("/big%d" % size)
        out = exchange(HTTP, data, timeout=30)
        head, _, body = out.partition(b"\r\n\r\n")
        print(n, len(data), head[:15].decode("latin1"), len(body), hashlib.md5(body).hexdigest()[:8])
    print("took %.0f s" % (time.time() - t0), file=sys.stderr)
    print("alive", procs[1].poll() is None)
finally:
    for p in procs:
        p.kill(); p.wait()
