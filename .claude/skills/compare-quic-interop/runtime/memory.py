#!/usr/bin/env python3
"""Memory of idle QUIC connections and of idle request streams, and of stalled downloads, per connection, of one listener (nbthread 1).

    memory.py BINARY... [N=1000]   KIND=idle (each connection has had one request) or stream (each has one which the
                                   server never answers; or stalled (each asks for 1 MB, which an origin has to give, and reads none of it).
EXTRA=lines of `global` and WARM=seconds after the start, for massif (runtime/heap.py).
The reference is the client, `http-reuse never`, so each TCP connection to it is one QUIC connection. W, BASE as in
common.py."""
import os, socket, subprocess, sys, tempfile, time, resource
sys.dont_write_bytecode = True
os.environ.setdefault("W", tempfile.mkdtemp(prefix="qmem-"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import W, REF, client_cfg, start, wait_port

resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
B = int(os.environ.get("BASE", "26700"))
QUIC, FRONT, SILENT = B, B + 1, B + 2
KIND = os.environ.get("KIND", "idle")


def rss(pid):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS:"):
            return int(line.split()[1])


def measure(binary, n):
    silent = socket.socket()
    silent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    silent.bind(("127.0.0.1", SILENT))
    silent.listen(n + 10)
    answer = "  http-request return status 200 string x content-type text/plain\n"
    if KIND == "stalled":
        answer = f"  default_backend o\nbackend o\n  server o 127.0.0.1:{SILENT}\n"
        silent.close()
        load = W + "/load"
        subprocess.run(["rustc", "-O", "--edition", "2021", "-o", load, os.path.dirname(os.path.abspath(__file__)) + "/load.rs"], check=True)
        origin = subprocess.Popen([load, "serve", str(SILENT)])
    if KIND == "stream":
        answer = f"  default_backend o\nbackend o\n  server o 127.0.0.1:{SILENT}\n"
    cfg = f"""global
  limited-quic
  nbthread 1
  maxconn 9000
{os.environ.get("EXTRA", "")}
defaults
  mode http
  timeout client 300s
  timeout server 300s
  timeout connect 10s
frontend f
  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3
{answer}"""
    procs = [start(binary, cfg, "mem")]
    if KIND == "stalled":
        procs.append(origin)
    held = []
    try:
        client = client_cfg(FRONT, QUIC, reuse="  http-reuse never\n").replace("timeout client 20s", "timeout client 300s") \
            .replace("timeout server 20s", "timeout server 300s").replace("  log stdout format raw local0\n  option httplog\n", "") \
            .replace("  nbthread 1\n", "  nbthread 1\n  maxconn 9000\n")
        procs.append(start(REF, client, "memcli"))
        wait_port(FRONT)
        time.sleep(float(os.environ.get("WARM", "0.5")))

        def one():
            s = socket.create_connection(("127.0.0.1", FRONT), timeout=10)
            s.sendall(b"GET /%s HTTP/1.1\r\nhost: a\r\n\r\n" % (b"1000000" if KIND == "stalled" else b"a"))
            if KIND == "idle":
                assert b" 200 " in s.recv(4096)
            return s
        held += [one() for _ in range(20)]
        time.sleep(2)
        before = rss(procs[0].pid)
        for _ in range(n):
            held.append(one())
        time.sleep(3)
        return (rss(procs[0].pid) - before) / n
    finally:
        for s in held:
            s.close()
        for p in reversed(procs):
            # Not killed at once: massif writes its file as the process ends.
            p.terminate()
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        silent.close()


args = sys.argv[1:]
n = int(args.pop()) if args[-1].isdigit() else 1000
for binary in args:
    print(f"{KIND} {binary}: {measure(os.path.abspath(binary), n):.1f} kB each", flush=True)
