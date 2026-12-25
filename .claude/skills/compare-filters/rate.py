#!/usr/bin/env python3
"""Bytes over time through a proxy which limits them.

rate.py <haproxy> <rule> down|up|tcpdown|tcpup [size [conns [chunked]]]

<rule> is what follows `filter` on a bwlim line, e.g.
"bwlim-out l default-limit 100k default-period 1s min-size 0", optionally
followed by " ;; " and lines for the frontend (else the filter is turned on by
a plain set-bandwidth-limit rule).  Prints the cumulated bytes at the receiving
side every 250 ms (50 ms samples with SAMPLE=1), the time of the last byte and
the CPU seconds the proxy used.  Gives up after LIMIT seconds (60).
"""
import os, signal, socket, subprocess, sys, tempfile, threading, time

binary, rule, mode = sys.argv[1:4]
size = int(sys.argv[4]) if len(sys.argv) > 4 else 500000
conns = int(sys.argv[5]) if len(sys.argv) > 5 else 1
chunked = len(sys.argv) > 6
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    return s.getsockname()[1]

fe, srv = free_port(), free_port()
up, tcp = mode.endswith("up"), mode.startswith("tcp")
rule, _, extra = rule.partition(" ;; ")
words = rule.split()
if not extra:
    how = "tcp-request content" if tcp else "http-request"
    extra = "%s set-bandwidth-limit %s" % (how, words[1])
cfg = """global
    nbthread 2
    maxconn 3000
defaults
    mode %s
    timeout connect 2s
    timeout client 30s
    timeout server 30s
frontend f
    bind 127.0.0.1:%d
    filter %s
    %s
    default_backend b
backend b
    server s 127.0.0.1:%d
""" % ("tcp" if tcp else "http", fe, rule, extra, srv)
path = tempfile.mktemp()
open(path, "w").write(cfg)

t0 = [None]
events = []  # (time, bytes)
lock = threading.Lock()

def got(n):
    with lock:
        events.append((time.monotonic() - t0[0], n))

def body():
    if not chunked:
        return b"x" * size
    piece = 5000
    out = b""
    for at in range(0, size, piece):
        n = min(piece, size - at)
        out += b"%x\r\n%s\r\n" % (n, b"x" * n)
    return out + b"0\r\nx-t: end\r\n\r\n"

def head():
    how = b"transfer-encoding: chunked" if chunked else b"content-length: %d" % size
    return b"HTTP/1.1 200 OK\r\nconnection: close\r\n" + how + b"\r\n\r\n"

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", srv))
listener.listen(4096)

def serve(c):
    try:
        if up:
            have = b""
            if not tcp:
                while b"\r\n\r\n" not in have:
                    have += c.recv(65536) or sys.exit()
                have = have.split(b"\r\n\r\n", 1)[1]
                got(len(have))
            n = len(have)
            while n < size:
                d = c.recv(65536)
                if not d:
                    break
                n += len(d)
                got(len(d))
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        else:
            if not tcp:
                have = b""
                while b"\r\n\r\n" not in have:
                    have += c.recv(65536) or sys.exit()
                c.sendall(head())
                c.sendall(body())
            else:
                c.sendall(b"x" * size)
        time.sleep(0.2)
    except OSError:
        pass
    finally:
        c.close()

def accept():
    while True:
        c, _ = listener.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()

threading.Thread(target=accept, daemon=True).start()
log = open(path + ".log", "w")
proxy = subprocess.Popen([binary, "-db", "-f", path], stderr=log, stdout=log)
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", fe), 0.2).close()
        break
    except OSError:
        time.sleep(0.05)
time.sleep(0.2)
ends = []

def client():
    c = socket.create_connection(("127.0.0.1", fe))
    try:
        if up:
            if not tcp:
                c.sendall(b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: %d\r\n\r\n" % size)
            c.sendall(b"x" * size)
            while c.recv(65536):
                if not tcp:
                    break
        else:
            if not tcp:
                c.sendall(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
            first = True
            while True:
                d = c.recv(65536)
                if not d:
                    break
                if first and not tcp and b"\r\n\r\n" in d:
                    d = d.split(b"\r\n\r\n", 1)[1]
                    first = False
                got(len(d))
    except OSError:
        pass
    ends.append(time.monotonic() - t0[0])
    c.close()

t0[0] = time.monotonic()
threads = [threading.Thread(target=client, daemon=True) for _ in range(conns)]
for t in threads:
    t.start()
deadline = time.monotonic() + float(os.environ.get("LIMIT", "60"))
for t in threads:
    t.join(max(0, deadline - time.monotonic()))
stat = open("/proc/%d/stat" % proxy.pid).read().rsplit(") ", 1)[1].split()
cpu = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
proxy.send_signal(signal.SIGTERM)
proxy.wait()
step = 0.05 if os.environ.get("SAMPLE") else 0.25
total, out, edge = 0, [], step
for at, n in sorted(events):
    while at >= edge:
        out.append(total)
        edge += step
    total += n
out.append(total)
print(" ".join(str(v // 1000) for v in out))
last = max((a for a, _ in events), default=0)
print("bytes %d last %.2f done %d/%d cpu %.2f" % (total, last, len(ends), conns, cpu))
