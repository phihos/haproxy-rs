#!/usr/bin/env python3
"""Bodies with checksums through a proxy whose connections take short turns: small exchanges go on all the time beside
large ones, over HTTP/1, HTTP/2, TLS and `mode tcp`, to an HTTP/1 and to an HTTP/2 server, while other clients leave
and stall.

    turnsums.py BINARY [THREADS] [SECONDS] [SEED]

The HTTP/2 server is the reference in front of the scripted origin, which echoes what is posted and answers
`/get/N` with N bytes of a known stream. Every whole answer is checked; a line at the end says how many, and how many
clients were cut on purpose."""
import hashlib, os, random, resource, shutil, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
resource.setrlimit(resource.RLIMIT_NOFILE, (10000, 10000))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
binary = os.path.abspath(sys.argv[1])
THREADS = int(sys.argv[2]) if len(sys.argv) > 2 else 1
SECONDS = float(sys.argv[3]) if len(sys.argv) > 3 else 30
SEED = int(sys.argv[4]) if len(sys.argv) > 4 else 1
d = tempfile.mkdtemp(prefix="turnsums-")
DATA = random.Random(SEED).randbytes(3 << 20)
SIZES = [1, 100, 4000, 16000, 16384, 40000, 300000, 1 << 20, 3 << 20]


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        self.answer(body)

    def do_GET(self):
        self.answer(DATA[: int(self.path.split("/")[-1])])

    def answer(self, body):
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512

    def handle_error(self, *a):
        pass


origin = Server(("127.0.0.1", 0), Origin)
threading.Thread(target=origin.serve_forever, daemon=True).start()
O = origin.server_address[1]
O2, H1, H2, TLS, TCP, H1B, H2B, TLSB, TCPB = (free() for _ in range(9))
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k", "-out", d + "/c",
                "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
open(d + "/pem", "w").write(open(d + "/c").read() + open(d + "/k").read())
BASE = "global\n nbthread %d\n maxconn 2000\ndefaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 5s\n"
open(d + "/o.cfg", "w").write(BASE % 2 + f"frontend o\n bind 127.0.0.1:{O2} proto h2\n default_backend b\nbackend b\n server s 127.0.0.1:{O}\n")
cfg = BASE % THREADS
for name, to, mode in (("", f"127.0.0.1:{O}", ""), ("b", f"127.0.0.1:{O2} proto h2", "")):
    ports = (H1, H2, TLS) if not name else (H1B, H2B, TLSB)
    cfg += (f"frontend f{name}\n bind 127.0.0.1:{ports[0]}\n bind 127.0.0.1:{ports[1]} proto h2\n"
            f" bind 127.0.0.1:{ports[2]} ssl crt {d}/pem alpn h2,http/1.1\n default_backend bk{name}\n"
            f"backend bk{name}\n server s {to}\n")
for name, port, to in (("t", TCP, O), ("tb", TCPB, O)):
    cfg += f"frontend {name}\n mode tcp\n bind 127.0.0.1:{port}\n default_backend x{name}\nbackend x{name}\n mode tcp\n server s 127.0.0.1:{to}\n"
open(d + "/p.cfg", "w").write(cfg)
procs = [subprocess.Popen([REF, "-db", "-f", d + "/o.cfg"], stdout=-3, stderr=-3),
         subprocess.Popen([binary, "-db", "-f", d + "/p.cfg"], stdout=-3, stderr=open(d + "/err", "w"))]
time.sleep(1)
counts = {}
lock = threading.Lock()
bad = []


def count(what):
    with lock:
        counts[what] = counts.get(what, 0) + 1


def curl(r, size):
    """One transfer, whole: over HTTP/1, HTTP/2 or TLS, to either kind of server."""
    kind = r.choice(["h1", "h2", "tls"])
    port = {"h1": r.choice([H1, H1B]), "h2": r.choice([H2, H2B]), "tls": r.choice([TLS, TLSB])}[kind]
    url = f"{'https' if kind == 'tls' else 'http'}://127.0.0.1:{port}"
    cmd = ["curl", "-sS", "-m", "60", "-k"] + (["--http2-prior-knowledge"] if kind == "h2" else []) + (["--http1.1"] if kind == "h1" else [])
    if r.random() < .5:
        cmd += ["--data-binary", "@-", "-H", "expect:", url + "/post"]
        got = subprocess.run(cmd, input=DATA[:size], capture_output=True)
    else:
        got = subprocess.run(cmd + [url + f"/get/{size}"], capture_output=True)
    if got.returncode or hashlib.sha1(got.stdout).digest() != hashlib.sha1(DATA[:size]).digest():
        bad.append(f"{kind} {port} size {size}: curl {got.returncode}, {len(got.stdout)} bytes {got.stderr[-200:]!r}")
    count("whole " + kind)


def raw(r, size, port, leave):
    """A client of HTTP/1 on a plain or `mode tcp` port which may stall, half-close or leave."""
    s = socket.create_connection(("127.0.0.1", port), 10)
    s.settimeout(60)
    try:
        post = r.random() < .5
        head = (f"POST /post HTTP/1.1\r\nhost: x\r\ncontent-length: {size}\r\n\r\n" if post else f"GET /get/{size} HTTP/1.1\r\nhost: x\r\n\r\n").encode()
        out = head + (DATA[:size] if post else b"")
        cut = r.randrange(1, len(out) + 1) if leave == "send" else len(out)
        got = bytearray()

        def send():
            try:
                at = 0
                while at < cut:
                    n = s.send(out[at:min(cut, at + r.choice([7, 1000, 65536]))])
                    at += n
                    if r.random() < .002:
                        time.sleep(r.random() * .3)
            except OSError:
                pass

        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        if leave == "send":
            sender.join(20)
            count("left sending")
            return
        stop = r.randrange(0, size + 1) if leave == "read" else None
        while True:
            x = s.recv(r.choice([100, 4096, 65536]))
            if not x:
                break
            got += x
            if r.random() < .01:
                time.sleep(r.random() * .3)
            if stop is not None and len(got) >= stop:
                count("left reading")
                return
            if b"\r\n\r\n" in got and len(got) - got.index(b"\r\n\r\n") - 4 >= size:
                break
        body = got[got.find(b"\r\n\r\n") + 4:]
        if bytes(body) != DATA[:size]:
            bad.append(f"raw {port} size {size} post {post}: {len(body)} bytes, head {bytes(got[:80])!r}")
        count("whole raw")
    finally:
        s.close()


def worker(n, until):
    r = random.Random(SEED * 1000 + n)
    while time.time() < until:
        try:
            if n < 4:
                curl(r, r.choice(SIZES[:4]))
            elif n < 10:
                curl(r, r.choice(SIZES))
            else:
                raw(r, r.choice(SIZES), r.choice([H1, H1B, TCP, TCPB]), r.choice([None, None, "send", "read"]))
        except OSError as e:
            bad.append(f"worker {n}: {e!r}")


def talker(until):
    """Small exchanges on one kept `mode tcp` connection, which keep the turns short."""
    s = socket.create_connection(("127.0.0.1", TCP), 10)
    s.settimeout(30)
    while time.time() < until:
        s.sendall(b"GET /get/100 HTTP/1.1\r\nhost: x\r\n\r\n")
        got = b""
        while b"\r\n\r\n" not in got or len(got) - got.index(b"\r\n\r\n") - 4 < 100:
            x = s.recv(4096)
            if not x:
                bad.append("the kept tcp connection closed")
                return
            got += x
        if not got.endswith(DATA[:100]):
            bad.append("the kept tcp connection got other bytes")
        count("small tcp")
        time.sleep(.02)


try:
    until = time.time() + SECONDS
    threads = [threading.Thread(target=worker, args=(n, until), daemon=True) for n in range(18)]
    threads += [threading.Thread(target=talker, args=(until,), daemon=True) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(SECONDS + 90)
    stuck = sum(t.is_alive() for t in threads)
    alive = procs[1].poll() is None
    print(f"threads {THREADS} seed {SEED}: {counts}; bad {len(bad)}, stuck {stuck}, proxy alive {alive}")
    for line in bad[:10]:
        print(" ", line)
    print(open(d + "/err").read()[-600:] if not alive else "", end="")
finally:
    for p in procs:
        p.kill()
        p.wait()
    shutil.rmtree(d)
