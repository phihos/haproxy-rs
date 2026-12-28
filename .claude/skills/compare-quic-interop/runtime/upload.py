#!/usr/bin/env python3
# CPU of a proxy sending request bodies to a `server quic4@`: the reference serves, a sink behind it reads and
# drops the body. upload.py BIN [MB REQUESTS CONNS]   (release builds; BASE moves the ports, PROF=1 samples BIN,
# STRACE=1 counts its system calls, ROLE=listener measures BIN as the one which receives them)
import os, socket, subprocess, sys, threading, time, signal
sys.dont_write_bytecode = True
from common import *

BIN = sys.argv[1]
MB, COUNT, CONNS = [int(x) for x in (sys.argv[2:] + ["100", "3", "1"][len(sys.argv[2:]):])]
B = int(os.environ.get("BASE", "31300"))
FRONT, QUIC, SINK = B, B + 1, B + 2

def sink():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", SINK)); s.listen(64)
    buf = bytearray(1 << 18)
    def serve(c):
        with c:
            head = b""
            while b"\r\n\r\n" not in head:
                more = c.recv(65536)
                if not more: return
                head += more
            head, _, rest = head.partition(b"\r\n\r\n")
            left = int(re.search(rb"(?i)content-length: (\d+)", head)[1]) - len(rest)
            while left > 0:
                n = c.recv_into(buf)
                if not n: return
                left -= n
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()

def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

threading.Thread(target=sink, daemon=True).start()
glob = "global\n  nbthread 1\n  limited-quic\n  expose-experimental-directives\n  maxconn 500\n"
dflt = "defaults\n  mode http\n  log stdout format raw local0\n  option httplog\n  timeout client 30s\n  timeout server 30s\n  timeout connect 3s\n"
lis = glob + dflt + f"frontend f\n  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3\n  default_backend o\nbackend o\n  server o 127.0.0.1:{SINK}\n"
cli = glob + dflt + f"frontend g\n  bind 127.0.0.1:{FRONT}\n  default_backend b\nbackend b\n  http-reuse never\n  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 sni str(a.example)\n"
procs = []
try:
    if os.environ.get("ROLE") == "listener":
        test = start(BIN, lis, "utest"); procs.append(test); time.sleep(0.3)
        other = start(REF, cli, "uother"); procs.append(other)
    else:
        other = start(REF, lis, "uother"); procs.append(other); time.sleep(0.3)
        test = start(BIN, cli, "utest"); procs.append(test)
    wait_port(FRONT)
    piece = b"x" * 65536
    size = MB * 1000000 if MB > 0 else -MB
    got = []
    def one():
        for _ in range(COUNT):
            s = socket.create_connection(("127.0.0.1", FRONT), timeout=60)
            s.sendall(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\nconnection: close\r\n\r\n" % size)
            left = size
            while left:
                n = min(left, len(piece)); s.sendall(piece[:n]); left -= n
            d = b""
            while True:
                m = s.recv(999)
                if not m: break
                d += m
            got.append(d[9:12])
            s.close()
    before, ob, t = cpu(test.pid), cpu(other.pid), time.time()
    prof = None
    if os.environ.get("PROF"):
        prof = subprocess.Popen([sys.executable, HERE + "/sample.py", str(test.pid), os.environ.get("PSEC", "4"), "35"])
    if os.environ.get("STRACE"):
        prof = subprocess.Popen(["strace", "-c", "-f", "-p", str(test.pid), "-o", W + "/strace.txt"]); time.sleep(0.5)
    threads = [threading.Thread(target=one) for _ in range(CONNS)]
    [x.start() for x in threads]; [x.join() for x in threads]
    t = time.time() - t
    used = cpu(test.pid) - before
    if prof:
        if os.environ.get("STRACE"): prof.send_signal(signal.SIGINT)
        prof.wait()
    if os.environ.get("STRACE"): print(open(W + "/strace.txt").read())
    total = len(got) * size
    print("st", got, open(W+"/utest.log").read()[-600:], open(W+"/uother.log").read()[-600:]) if got.count(b"200") != len(got) else None
    print("ok=%d of %d cpu=%.2fs cpu_s_per_GB=%.2f other=%.2f wall=%.1f" % (got.count(b"200"), len(got), used, used / (total / 1e9), cpu(other.pid) - ob, t))
finally:
    for p in procs:
        p.kill(); p.wait()
