#!/usr/bin/env python3
"""h2churn.py mem BINARY... : VmRSS a connection (kB) of N connections with 0 answered, and with 1, 8 and 100 waiting streams.
h2churn.py reset SECONDS SEED BINARY... : one client opens streams in bunches and resets them at random moments, in any
order, over connections of which it keeps four (STREAMS=1000 for ten times as many streams on each); VmRSS and descriptors before, at the end and after all has gone."""
import os, random, resource, socket, struct, subprocess, sys, tempfile, threading, time, shutil
from pathlib import Path
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
# How many streams a connection has open at most, which the proxy is told to allow.
MOST = int(os.environ.get("STREAMS", "100"))
# A thread of the origin for each server connection, thousands of them.
threading.stack_size(256 << 10)
work = Path(tempfile.mkdtemp(prefix="h2churn-"))
def frame(ft, fl, sid, p=b""): return struct.pack(">I", len(p))[1:] + bytes([ft, fl]) + struct.pack(">I", sid) + p
PRE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
def req(sid, path=b"/w"):
    block = b"\x82\x86\x04" + bytes([len(path)]) + path + b"\x01\x01h"
    return frame(1, 5, sid, block)
def origin():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 0)); s.listen(4096)
    def serve(c):
        buf = b""
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                buf += d
                while b"\r\n\r\n" in buf:
                    head, buf = buf.split(b"\r\n\r\n", 1)
                    line = head.split(b"\r\n")[0]
                    if b"/ok" in line: c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        except OSError: pass
        c.close()
    def run():
        while True:
            c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
SRV = origin()
def start(binary):
    port = free(); cfg = work / "c.cfg"
    cfg.write_text(f"global\n  maxconn 4000\n  nbthread 1\n  tune.h2.fe.max-concurrent-streams {MOST}\ndefaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port} proto h2\n  default_backend b\nbackend b\n  server s 127.0.0.1:{SRV}\n")
    p = subprocess.Popen([binary, "-db", "-f", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); break
        except OSError: time.sleep(0.05)
    return p, port
def rss(p): return int(Path(f"/proc/{p.pid}/status").read_text().split("VmRSS:")[1].split()[0])
def fds(p): return len(os.listdir(f"/proc/{p.pid}/fd"))
def drain(c):
    c.setblocking(False)
    try:
        while c.recv(65536): pass
    except OSError: pass
    c.setblocking(True)
def mem(binary):
    out = []
    for streams, conns in ((0, 500), (1, 500), (8, 150), (100, 15)):
        p, port = start(binary)
        try:
            time.sleep(0.5); before = rss(p); cs = []
            for i in range(conns):
                c = socket.create_connection(("127.0.0.1", port)); c.settimeout(5)
                c.sendall(PRE + (req(1, b"/ok") if not streams else b"".join(req(1 + 2 * n) for n in range(streams))))
                cs.append(c)
                if i % 20 == 19: time.sleep(0.05)
            time.sleep(2)
            for c in cs: drain(c)
            time.sleep(0.5)
            out.append(f"{'idle' if not streams else str(streams) + ' waiting'} {(rss(p) - before) / conns:.1f}")
            for c in cs: c.close()
        finally: p.kill(); p.wait()
    print(f"{binary}: kB a connection: " + ", ".join(out))
def reset(binary, seconds, seed):
    r = random.Random(seed); p, port = start(binary)
    try:
        time.sleep(0.5); first = (rss(p), fds(p)); conns = []; end = time.time() + seconds; opened = cut = made = 0; peak = 0; marks = []
        while time.time() < end:
            while len(conns) < 4:
                c = socket.create_connection(("127.0.0.1", port)); c.settimeout(5); c.sendall(PRE); conns.append([c, 1, []]); made += 1
            e = r.choice(conns); c, sid, live = e
            try:
                drain(c); out = b""
                for _ in range(r.choice((1, 1, 5, 30, MOST * 9 // 10))):
                    if len(live) < MOST:
                        out += req(e[1], r.choice((b"/w", b"/w", b"/ok"))); live.append(e[1]); e[1] += 2; opened += 1
                c.sendall(out)
                if r.random() < 0.5: time.sleep(r.random() * 0.01)
                r.shuffle(live)
                n = r.randrange(len(live) + 1)
                c.sendall(b"".join(frame(3, 0, s, struct.pack(">I", 8)) for s in live[:n])); del live[:n]; cut += n
                if r.random() < 0.02 or e[1] > 4000:
                    c.close(); conns.remove(e)
            except OSError:
                c.close(); conns.remove(e)
            if len(marks) < 3 and time.time() > end - seconds * (2 - len(marks)) / 3: marks.append(rss(p))
        last = (rss(p), fds(p))
        for c, *_ in conns: c.close()
        time.sleep(1.5)
        try:
            c = socket.create_connection(("127.0.0.1", port)); c.settimeout(5); c.sendall(PRE + req(1, b"/ok")); time.sleep(0.3)
            alive = b"ok" in c.recv(65536) or b"ok" in c.recv(65536); c.close()
        except OSError as x: alive = False
        time.sleep(0.5)
        print(f"{binary}: {opened} streams opened, {cut} reset, {made} connections; kB/fds before {first}, thirds {marks}, end {last}, after {(rss(p), fds(p))}; still answers {alive}; runs {p.poll() is None}")
    finally: p.kill(); p.wait()
try:
    if sys.argv[1] == "mem":
        for b in sys.argv[2:]: mem(b)
    else:
        for b in sys.argv[4:]: reset(b, float(sys.argv[2]), int(sys.argv[3]))
finally: shutil.rmtree(work)
