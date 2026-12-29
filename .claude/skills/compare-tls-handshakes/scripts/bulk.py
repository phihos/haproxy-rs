#!/usr/bin/env python3
"""Proxy CPU for bulk data through TLS: downloads over HTTP/1.1, HTTP/2 and TCP mode, and uploads.

    bulk.py BINARY... [-g GB] [-t THREADS] [--tls 'bind words'] [case-part ...]

One binary after another, one case at a time (run it under quiet.sh, release builds against the reference).
The origin sends with sendfile and discards what it reads, curl is the client, so that most of the time is the
proxy's. It prints user and system CPU seconds per GB of the proxy, and the rate of the single connection."""
import argparse, os, socket, subprocess, tempfile, threading, time, atexit, shutil

a = argparse.ArgumentParser()
a.add_argument("binary", nargs="+")
a.add_argument("-g", type=float, default=2)
a.add_argument("-t", type=int, default=1)
a.add_argument("--tls", default="")
a.add_argument("--case", action="append", default=[])
a.add_argument("--clear", action="store_true", help="HTTP/2 in the clear (`proto h2`), the h2 cases only")
args = a.parse_args()
work = tempfile.mkdtemp(prefix="bulk-", dir="/dev/shm")
atexit.register(shutil.rmtree, work, True)
size = int(args.g * (1 << 30))
subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=localhost "
               "-keyout %s/key.pem -out %s/cert.pem 2>/dev/null && cat %s/cert.pem %s/key.pem >%s/both.pem" % ((work,) * 5),
               shell=True, check=True)
piece = os.open(work + "/piece", os.O_RDWR | os.O_CREAT)
os.write(piece, os.urandom(1 << 24))


def origin(listener):
    def serve(c):
        kept = b""
        sink = bytearray(1 << 20)
        try:
            while True:
                while b"\r\n\r\n" not in kept:
                    if not (more := c.recv(65536)):
                        return
                    kept += more
                head, kept = kept.split(b"\r\n\r\n", 1)
                if head.startswith(b"GET"):
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
                    at = 0
                    while at < size:
                        at += os.sendfile(c.fileno(), piece, at % (1 << 24), min(size - at, (1 << 24) - at % (1 << 24)))
                else:
                    left = int([l for l in head.lower().split(b"\r\n") if l.startswith(b"content-length")][0].split()[1])
                    if b"100-continue" in head.lower():
                        c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    left -= len(kept)
                    kept = b""
                    while left > 0:
                        got = c.recv_into(sink, min(left, len(sink)))
                        if not got:
                            return
                        left -= got
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass

    while True:
        threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


listener = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=origin, args=(listener,), daemon=True).start()
with open(work + "/up", "wb") as f:
    f.truncate(size)

cases = [("h1-down", "http", "--http1.1", False), ("h2-down", "http", "--http2", False),
         ("tcp-down", "tcp", "--http1.1", False), ("h1-up", "http", "--http1.1", True),
         ("h2-up", "http", "--http2", True)]
for name, mode, version, up in cases:
    if args.clear:
        if not name.startswith("h2"):
            continue
        version = "--http2-prior-knowledge"
    if args.case and not any(p in name for p in args.case):
        continue
    for binary in args.binary:
        port = free()
        config = """global
    nbthread %d
    expose-experimental-directives
defaults
    mode %s
    timeout connect 5s
    timeout client 60s
    timeout server 60s
listen l
    bind 127.0.0.1:%d ssl crt %s/both.pem alpn h2,http/1.1 %s
    server s 127.0.0.1:%d
""" % (args.t, mode, port, work, args.tls, listener.getsockname()[1])
        if args.clear:
            config = config.replace("ssl crt %s/both.pem alpn h2,http/1.1" % work, "proto h2")
        open(work + "/h.cfg", "w").write(config)
        proxy = subprocess.Popen([binary, "-db", "-f", work + "/h.cfg"], stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
            used = lambda: [int(x) / os.sysconf("SC_CLK_TCK") for x in
                            open("/proc/%d/stat" % proxy.pid).read().rsplit(") ")[1].split()[11:13]]
            before = used()
            command = ["curl", "-sk", version, "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{size_upload} %{time_total}",
                       "%s://127.0.0.1:%d/" % ("http" if args.clear else "https", port)]
            if up:
                command[1:1] = ["-T", work + "/up", "-H", "Expect:"]
            out = subprocess.run(command, capture_output=True, timeout=900).stdout.split()
            after = used()
            moved = int(out[2] if up else out[1])
            gb = size / (1 << 30)
            print("%-9s %-40s %s user %.2f sys %.2f s/GB, %.2f GB/s%s" % (
                name, binary[-40:], out[0].decode(), (after[0] - before[0]) / gb, (after[1] - before[1]) / gb,
                gb / float(out[3]), "" if moved == size else " SHORT %d" % moved), flush=True)
        finally:
            proxy.kill()
            proxy.wait()
