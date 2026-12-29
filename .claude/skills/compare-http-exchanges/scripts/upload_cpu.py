#!/usr/bin/env python3
"""CPU seconds of a proxy per GB which HTTP/2 clients upload to an HTTP/1 server, total and user: three figures.

    upload_cpu.py HAPROXY

Run the builds in turn, twice each: the first figures of a run vary by half."""
import os, socket, subprocess, sys, time, threading, socketserver, resource, tempfile
resource.setrlimit(resource.RLIMIT_AS, (2<<30, 2<<30))
work = tempfile.mkdtemp(prefix="upload-cpu-")
class H(socketserver.BaseRequestHandler):
    def handle(self):
        buf = b""
        view = bytearray(1 << 18)
        while True:
            while b"\r\n\r\n" not in buf:
                d = self.request.recv(65536)
                if not d: return
                buf += d
            head, buf = buf.split(b"\r\n\r\n", 1)
            n = 0
            for l in head.lower().split(b"\r\n"):
                if l.startswith(b"content-length:"): n = int(l.split(b":")[1])
            n -= len(buf); buf = buf[:0] if n >= 0 else buf[n:]
            while n > 0:
                k = self.request.recv_into(view, min(n, len(view)))
                if not k: return
                n -= k
            self.request.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
class T(socketserver.ThreadingTCPServer):
    daemon_threads = True; request_queue_size = 128
srv = T(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
cfg = f"{work}/c.cfg"; body = f"{work}/body"
open(cfg, "w").write(f"global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\nlisten l\n  bind 127.0.0.1:{port} proto h2\n  server s 127.0.0.1:{srv.server_address[1]}\n")
open(body, "wb").write(os.urandom(4 << 20))
p = subprocess.Popen([sys.argv[1], "-db", "-q", "-f", cfg])
def user():
    return int(open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()[11]) / os.sysconf("SC_CLK_TCK")
def cpu():
    return sum(int(open(f"/proc/{p.pid}/task/{t}/schedstat").read().split()[0]) for t in os.listdir(f"/proc/{p.pid}/task")) / 1e9
try:
    time.sleep(0.3)
    def load(n):
        out = subprocess.run(["timeout", "90", "h2load", "-n", str(n), "-c", "2", "-m", "1", "-d", body, f"http://127.0.0.1:{port}/"], capture_output=True, text=True).stdout
        assert f"{n} succeeded" in out, out
    load(8)
    res = []
    for i in range(3):
        a = cpu(); u = user(); load(256); res.append((cpu() - a) / 1.0); res.append(user() - u)
    print("per GB uploaded: cpu/user s", " ".join("%.2f/%.2f" % (res[i], res[i + 1]) for i in range(0, len(res), 2)))
finally:
    p.kill(); p.wait(); os.unlink(cfg); os.unlink(body); os.rmdir(work)
