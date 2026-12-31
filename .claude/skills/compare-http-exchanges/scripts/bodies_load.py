#!/usr/bin/env python3
"""Large bodies both ways through the message, with every byte checked.

    bodies_load.py BINARY SECONDS

`tune.disable-fast-forward`, so that bodies between HTTP/1 connections go through the message and its writer too;
with `FORWARD=1` in the environment they are read straight from one connection into what the other sends.
curl over HTTP/1 and HTTP/2 uploads to and downloads from an HTTP/1 server, with `content-length` and chunked."""
import hashlib, os, random, socket, subprocess, sys, tempfile, threading, time, resource
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
binary, seconds = os.path.abspath(sys.argv[1]), float(sys.argv[2])
BODY = os.urandom(3 << 20)
FORWARD = "" if os.environ.get("FORWARD") else "tune.disable-fast-forward"
SIZES = [0, 1, 4095, 4096, 4097, 15000, 16336, 16384, 65536, 1 << 20, 3 << 20]


class Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        sha = hashlib.sha1()
        if self.headers.get("transfer-encoding") == "chunked":
            while True:
                n = int(self.rfile.readline(), 16)
                if not n:
                    self.rfile.readline()
                    break
                sha.update(self.rfile.read(n))
                self.rfile.read(2)
        else:
            sha.update(self.rfile.read(int(self.headers["content-length"])))
        self.send_response(200)
        self.send_header("content-length", "40")
        self.end_headers()
        self.wfile.write(sha.hexdigest().encode())

    def do_GET(self):
        _, how, n = self.path.split("/")
        body = BODY[:int(n)]
        self.send_response(200)
        if how == "cl":
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            at = 0
            while at < len(body):
                k = random.choice((1, 100, 9000, 16384, 70000))
                part = body[at:at + k]
                at += len(part)
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


ThreadingHTTPServer.request_queue_size = 128
server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
server.daemon_threads = True
threading.Thread(target=server.serve_forever, daemon=True).start()
h1, h2 = free(), free()
work = tempfile.mkdtemp(prefix="bodies-")
open(work + "/c.cfg", "w").write(
    f"global\n  nbthread 2\n  {FORWARD}\ndefaults\n  mode http\n  timeout client 30s\n"
    "  timeout server 30s\n  timeout connect 5s\nlisten li\n  bind 127.0.0.1:%d\n  bind 127.0.0.1:%d proto h2\n"
    "  server s 127.0.0.1:%d\n" % (h1, h2, server.server_address[1]))
for size in SIZES:
    open(work + "/%d" % size, "wb").write(BODY[:size])
proxy = subprocess.Popen([binary, "-db", "-q", "-f", work + "/c.cfg"])
time.sleep(0.5)
stop = time.time() + seconds
done, bad = [0, 0], []


def client(seed):
    r = random.Random(seed)
    while time.time() < stop:
        version = r.randrange(2)
        cmd = ["curl", "-s", "--max-time", "60", "-H", "expect:"]
        cmd += ["--http2-prior-knowledge"] if version else []
        url = "http://127.0.0.1:%d" % (h2 if version else h1)
        size = r.choice(SIZES)
        if r.random() < 0.5:
            cmd += ["--data-binary", "@%s/%d" % (work, size)]
            # curl would put the chunk framing into the DATA frames of HTTP/2
            if not version and r.random() < 0.3:
                cmd += ["-H", "transfer-encoding: chunked"]
            url += "/up"
            want = hashlib.sha1(BODY[:size]).hexdigest().encode()
        else:
            how = r.choice(("cl", "chunked"))
            url += "/%s/%d" % (how, size)
            want = BODY[:size]
        got = subprocess.run(cmd + [url], capture_output=True)
        done[version] += 1
        if got.returncode or got.stdout != want:
            bad.append((version, url, got.returncode, len(got.stdout), got.stdout[:80]))


try:
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(client, range(8)))
finally:
    alive = proxy.poll() is None
    proxy.kill()
    proxy.wait()
    server.shutdown()
    for name in os.listdir(work):
        os.unlink(work + "/" + name)
    os.rmdir(work)
print("h1 %d, h2 %d requests, %d wrong, proxy alive: %s" % (done[0], done[1], len(bad), alive))
for b in bad[:10]:
    print("  ", b)
sys.exit(1 if bad or not alive else 0)
