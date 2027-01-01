#!/usr/bin/env python3
"""Cache hits of every size, byte for byte, of the reference and ours: whole and chunked bodies, HEAD, conditional and
range requests, HTTP/1.0, trailers, bodies which are replaced or expire while a slow client reads them, and HTTP/2 and
HTTP/3 clients (HTTP/3 through the reference as a gateway).

    cache_hits.py SEED [ROUNDS]        OURS and REF name the binaries; -v prints what differs

GLOBAL="tune.disable-zero-copy-forwarding" and the like adds a line to the proxies' `global` section.

Chunk borders are compared too (the raw bytes of an HTTP/1 answer); `age` and `date` are blanked."""
import atexit, signal
import hashlib, os, random, re, socket, subprocess, sys, tempfile, threading, time, shutil, resource

resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
REF = os.environ.get("REF", "/home/user/upstream/ref/haproxy")
SIZES = [0, 1, 1000, 8000, 15000, 16000, 16383, 16384, 16385, 32768, 40000, 100000, 1000000, 5000000, 10000000]


def body_of(name, version, size):
    piece = b"%s#%d;" % (name, version)
    return (piece * (size // len(piece) + 1))[:size]


class Origin:
    """GET /SIZE/SHAPE/NAME: SHAPE is clen, chunked, trailers or short (max-age=1). Each answer for a name has the
    next version, so a body tells which was served."""

    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(100)
        self.port = self.s.getsockname()[1]
        self.versions = {}
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    more = c.recv(65536)
                    if not more:
                        return c.close()
                    data += more
                head, data = data.split(b"\r\n\r\n", 1)
                method, path = head.split(b" ")[:2]
                if method == b"POST":
                    c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                    continue
                size, shape = int(path.split(b"/")[1]), path.split(b"/")[2]
                version = self.versions[path] = self.versions.get(path, 0) + 1
                body = body_of(path, version, size)
                out = b"HTTP/1.1 200 OK\r\ncache-control: max-age=%d\r\netag: \"v%d\"\r\n" % (
                    1 if shape == b"short" else 60, version)
                out += b"last-modified: Thu, 01 Jan 2026 00:00:00 GMT\r\ncontent-type: text/plain\r\n"
                if shape in (b"chunked", b"trailers"):
                    out += b"transfer-encoding: chunked\r\n\r\n"
                    if body:
                        out += b"%x\r\n%s\r\n" % (len(body), body)
                    out += b"0\r\n" + (b"x-sum: %d\r\nx-two: b\r\n" % size if shape == b"trailers" else b"") + b"\r\n"
                else:
                    out += b"content-length: %d\r\n\r\n%s" % (size, body)
                c.sendall(out)
        except OSError:
            pass


def free_port(udp=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Side:
    def __init__(self, binary, d, origin, pem):
        self.h1, self.h2, self.quic, self.gate = free_port(), free_port(), free_port(True), free_port()
        cfg = f"""global
 nbthread 1
 expose-experimental-directives
 {os.environ.get("GLOBAL", "")}
defaults
 mode http
 timeout connect 5s
 timeout client 30s
 timeout server 30s
listen l
 bind 127.0.0.1:{self.h1}
 bind 127.0.0.1:{self.h2} proto h2
 bind quic4@127.0.0.1:{self.quic} ssl crt {pem} alpn h3
 http-request cache-use c
 http-response cache-store c
 server s 127.0.0.1:{origin.port}
cache c
 total-max-size 64
 max-object-size 11000000
 max-age 60
"""
        gate = f"""global
 nbthread 1
 expose-experimental-directives
defaults
 mode http
 timeout connect 5s
 timeout client 30s
 timeout server 30s
listen g
 bind 127.0.0.1:{self.gate}
 server s quic4@127.0.0.1:{self.quic} ssl verify none alpn h3
"""
        os.makedirs(d, exist_ok=True)
        open(f"{d}/cfg", "w").write(cfg)
        open(f"{d}/gate", "w").write(gate)
        self.procs = [subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=subprocess.DEVNULL, stderr=open(f"{d}/err", "w")),
                      subprocess.Popen([REF, "-db", "-f", f"{d}/gate"], stdout=subprocess.DEVNULL, stderr=open(f"{d}/gerr", "w"))]
        for proc in self.procs:  # also when the other side does not start, or a time limit ends the script
            atexit.register(proc.kill)
        for port in (self.h1, self.h2, self.gate):
            for _ in range(500):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    assert self.procs[0].poll() is None, open(f"{d}/err").read()
                    time.sleep(0.02)

    def close(self):
        for p in self.procs:
            p.kill()
            p.wait()


def whole_chunks(data):
    """A miss is relayed as its pieces come, which is a matter of time: its chunks are joined. A hit has an `age`."""
    head, found, rest = data.partition(b"\r\n\r\n")
    if not found or b"\r\nage:" in head.lower() or b"transfer-encoding: chunked" not in head.lower():
        return data
    body = b""
    while True:
        line, found, after = rest.partition(b"\r\n")
        n = int(line or b"0", 16)
        if not found or not n:
            return head + b"\r\n\r\n" + body + b"|" + rest
        body, rest = body + after[:n], after[n + 2:]


def blank(data):
    return re.sub(rb"(?i)\r\n(age|date): [^\r]*", rb"\r\n\1: -", data)


def read_response(s, data, head_only, pause=0):
    """One whole response off `s`, its bytes as they came."""
    while b"\r\n\r\n" not in data:
        more = s.recv(65536)
        if not more:
            return data, b""
        data += more
    head, rest = data.split(b"\r\n\r\n", 1)
    status = int(head.split(b" ")[1])
    length = re.search(rb"(?i)content-length: (\d+)", head)
    chunked = re.search(rb"(?i)transfer-encoding: chunked", head)
    buffer = bytearray(data)
    start = len(head) + 4

    def more():
        if pause:
            time.sleep(pause)
        got = s.recv(65536)
        buffer.extend(got)
        return got

    if head_only or status in (304, 204) or status < 200:
        end = start
    elif chunked:
        at = start
        while True:
            line = buffer.find(b"\r\n", at)
            if line < 0:
                if not more():
                    return bytes(buffer), b""
                continue
            n = int(buffer[at:line], 16)
            if n:
                if len(buffer) < line + 2 + n + 2:
                    if not more():
                        return bytes(buffer), b""
                    continue
                at = line + 2 + n + 2
                continue
            tail = buffer.find(b"\r\n\r\n", line)
            if tail < 0:
                if not more():
                    return bytes(buffer), b""
                continue
            end = tail + 4
            break
    elif length:
        end = start + int(length[1])
        while len(buffer) < end:
            if not more():
                return bytes(buffer), b""
    else:
        while more():
            pass
        end = len(buffer)
    return bytes(buffer[:end]), bytes(buffer[end:])


def h1(side, requests):
    s = socket.create_connection(("127.0.0.1", side.h1), 10)
    out, data = [], b""
    try:
        for method, path, fields, version in requests:
            s.sendall(b"%s %s HTTP/%s\r\nhost: a\r\n%s\r\n" % (method, path, version, fields))
            got, data = read_response(s, data, method == b"HEAD")
            out.append(blank(whole_chunks(got)))
            if not got or version == b"1.0" or b"close" in got.split(b"\r\n\r\n")[0]:
                s.close()
                s = socket.create_connection(("127.0.0.1", side.h1), 10)
                data = b""
    except OSError as error:
        out.append(repr(error).encode())
    s.close()
    return out


def curl(port, path, extra, d):
    out = subprocess.run(["curl", "-s", "--max-time", "20", "-D", "-", "-o", f"{d}/body", *extra, f"http://127.0.0.1:{port}{path}"],
                         capture_output=True).stdout
    body = open(f"{d}/body", "rb").read() if os.path.exists(f"{d}/body") else b""
    if os.path.exists(f"{d}/body"):
        os.unlink(f"{d}/body")
    # With --head the headers are what is written there.
    body = blank(body) if body.startswith(b"HTTP/") else body
    return blank(out) + b"|%d|" % len(body) + hashlib.sha1(body).hexdigest().encode()


def slow(side, path, change, pause_first):
    """A client which stops after the first bytes, while `change` happens, then reads all."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(20)
    s.connect(("127.0.0.1", side.h1))
    s.sendall(b"GET %s HTTP/1.1\r\nhost: a\r\n\r\n" % path)
    first = s.recv(1000)
    change()
    time.sleep(pause_first)
    got, _ = read_response(s, first, False)
    s.close()
    head, _, body = got.partition(b"\r\n\r\n")
    return blank(head) + b"|%d|" % len(body) + hashlib.sha1(body).hexdigest().encode()


def leaving(side, path, how, d):
    """A client which goes away in the middle of a hit (it must not spoil the next one), or reads it slowly."""
    if how == "h1":
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.settimeout(20)
        s.connect(("127.0.0.1", side.h1))
        s.sendall(b"GET %s HTTP/1.1\r\nhost: a\r\n\r\n" % path)
        s.recv(1000)
        s.close()
        return
    port, extra = (side.h2, ["--http2-prior-knowledge"]) if how == "h2" else (side.gate, [])
    subprocess.run(["curl", "-s", "--limit-rate", "200k", "--max-time", "0.2", "-o", "/dev/null", *extra,
                    f"http://127.0.0.1:{port}{path.decode()}"], capture_output=True)


def round_of(rng, number, side, d):
    size = rng.choice(SIZES)
    shape = rng.choice([b"clen", b"clen", b"chunked", b"trailers"])
    path = b"/%d/%s/n%d" % (size, shape, number)
    conditions = [b"", b"if-none-match: \"v1\"\r\n", b"if-none-match: \"v9\"\r\n", b"if-none-match: *\r\n",
                  b"if-modified-since: Thu, 01 Jan 2026 00:00:00 GMT\r\n", b"if-modified-since: Wed, 31 Dec 2025 00:00:00 GMT\r\n",
                  b"range: bytes=0-9\r\n", b"if-range: \"v1\"\r\nrange: bytes=5-\r\n", b"connection: close\r\n",
                  b"accept-encoding: gzip\r\n", b"te: trailers\r\n"]
    requests = [(b"GET", path, b"", b"1.1")]
    for _ in range(rng.randrange(2, 7)):
        requests.append((rng.choice([b"GET", b"GET", b"GET", b"HEAD"]), path, rng.choice(conditions),
                         rng.choice([b"1.1"] * 6 + [b"1.0"])))
    seen = h1(side, requests)
    text = path.decode()
    how = rng.choice(["h2", "h3", "h3", "h2", "replaced", "expired", "left", "slow", "none"])
    if how == "left":
        for protocol in ("h1", "h2", "h3"):
            leaving(side, path, protocol, d)
        seen += h1(side, [(b"GET", path, b"", b"1.1")])
        seen.append(curl(side.h2, text, ["--http2-prior-knowledge"], d))
        seen.append(curl(side.gate, text, [], d))
    elif how == "slow":
        # A rate at which the largest object takes a second.
        seen.append(curl(side.h1, text, ["--limit-rate", "10M"], d))
        seen.append(curl(side.h2, text, ["--http2-prior-knowledge", "--limit-rate", "10M"], d))
        seen.append(curl(side.gate, text, ["--limit-rate", "10M"], d))
    elif how == "h2":
        for extra in ([], ["--head"], ["-H", 'if-none-match: "v1"']):
            seen.append(curl(side.h2, text, ["--http2-prior-knowledge", *extra], d))
    elif how == "h3":
        for extra in ([], ["--head"]):
            seen.append(curl(side.gate, text, extra, d))
    elif how == "replaced" and size > 100000:
        def change():
            h1(side, [(b"POST", path, b"content-length: 0\r\n", b"1.1"), (b"GET", path, b"", b"1.1")])
        seen.append(slow(side, path, change, 0.1))
        seen += h1(side, [(b"GET", path, b"", b"1.1")])
    elif how == "expired":
        path = b"/%d/short/n%d" % (size, number)
        h1(side, [(b"GET", path, b"", b"1.1")])
        seen.append(slow(side, path, lambda: None, 2.1))
        seen += h1(side, [(b"GET", path, b"", b"1.1")])
    return (size, shape, how), seen


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    seed, rounds = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 40
    d = tempfile.mkdtemp(prefix="cache-hits-")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=a", "-keyout", f"{d}/key",
                    "-out", f"{d}/crt", "-days", "2"], check=True, capture_output=True)
    open(f"{d}/pem", "w").write(open(f"{d}/crt").read() + open(f"{d}/key").read())
    origins = [Origin(), Origin()]
    sides = [Side(REF, f"{d}/c", origins[0], f"{d}/pem"), Side(OURS, f"{d}/r", origins[1], f"{d}/pem")]
    different, done, began = [], 0, time.time()
    try:
        for number in range(rounds):
            if time.time() - began > float(os.environ.get("SECONDS_LIMIT", 90)):
                break
            answers = [round_of(random.Random(seed * 1000 + number), number, side, d) for side in sides]
            done += 1
            if answers[0][1] != answers[1][1]:
                different.append(number)
                if "-v" in os.environ.get("SHOW", ""):
                    for i, (a, b) in enumerate(zip(answers[0][1], answers[1][1])):
                        if a != b:
                            at = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
                            print(answers[0][0], "answer", i, "at", at, len(a), len(b), a[max(0, at - 150):at + 80],
                                  b[max(0, at - 150):at + 80])
    finally:
        for side in sides:
            side.close()
        shutil.rmtree(d, ignore_errors=True)
    print(f"seed {seed}: {done - len(different)} of {done} rounds identical; differ: {different}")


main()
