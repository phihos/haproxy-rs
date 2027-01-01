#!/usr/bin/env python3
"""Random bodies of some MB through the filters, each checked against what was sent: both ways, by length and in chunks, over
HTTP/1 and HTTP/2, slow readers and writers, peers which leave in the middle.

    random_sums.py BINARY SEED [CASES]

A body which arrives whole and different, or short with a clean end, is wrong; so is one which does not arrive from a client which
stays. `TIMES=10` multiplies the sizes. Prints each wrong case and `CASES cases, WRONG wrong, alive: True`. Run the reference first: it has to say 0. Needs curl."""
import gzip, hashlib, os, random, resource, shutil, socket, subprocess, sys, tempfile, threading, time, zlib
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
threading.stack_size(1 << 19)
BIN, SEED = sys.argv[1], int(sys.argv[2])
CASES = int(sys.argv[3]) if len(sys.argv) > 3 else 120
d = tempfile.mkdtemp(prefix="rsums-")
def free():
    # Below the ephemeral range and by chance: a proxy binds beside another one's port (`SO_REUSEPORT`) and takes its clients.
    while True:
        port = random.SystemRandom().randrange(10000, 32000)
        try:
            with socket.socket() as s:
                s.bind(("127.0.0.1", port))
            return port
        except OSError:
            pass

def body_of(seed, size, plain):
    r = random.Random(seed)
    # Half noise, half words: compression has both.
    out = bytearray()
    while len(out) < size:
        n = r.choice([10, 1000, 20000, 100000])
        out += r.randbytes(n) if not plain and r.random() < 0.5 else b"abcdefg %d " % r.randrange(99) * (n // 10 + 1)
    return bytes(out[:size])

def pieces(r, data):
    at = 0
    while at < len(data):
        n = r.choice([1, 100, 4095, 4096, 12000, 15000, 15360, 16328, 16384, 40000, 300000])
        yield data[at:at + n]
        at += n

def send_body(c, r, data, chunked, pause):
    for p in pieces(r, data):
        c.sendall(b"%x\r\n%s\r\n" % (len(p), p) if chunked else p)
        if pause and r.random() < 0.05:
            time.sleep(0.01)
    if chunked:
        c.sendall(b"0\r\n\r\n")

def read_body(f, headers, pace=None):
    """The body of an HTTP/1 message: (bytes, whether its end was told)."""
    out = bytearray()
    def nap():
        if pace:
            pace()
    if b"chunked" in headers.get(b"transfer-encoding", b""):
        while True:
            line = f.readline()
            if not line.endswith(b"\r\n"):
                return bytes(out), False
            n = int(line.split(b";")[0], 16)
            if n == 0:
                while f.readline() not in (b"\r\n", b""):
                    pass
                return bytes(out), True
            while n:
                piece = f.read(min(n, 30000))
                if not piece:
                    return bytes(out), False
                out += piece
                n -= len(piece)
                nap()
            f.read(2)
    n = int(headers[b"content-length"]) if b"content-length" in headers else None
    while n is None or n > 0:
        piece = f.read1(30000 if n is None else min(n, 30000))
        if not piece:
            return bytes(out), n is None
        out += piece
        if n is not None:
            n -= len(piece)
        nap()
    return bytes(out), True

def read_head(f):
    line = f.readline()
    headers = {}
    while True:
        h = f.readline()
        if h in (b"\r\n", b""):
            return line, headers
        k, _, v = h.partition(b":")
        headers[k.strip().lower()] = v.strip().lower()

received = {}
def serve_one(c):
    f = c.makefile("rb")
    try:
        while True:
            line, headers = read_head(f)
            if not line:
                return
            method, path = line.split()[:2]
            case = int(path.rsplit(b"/", 1)[1])
            k = cases[case]
            r = random.Random(k["seed"] + 1)
            if method == b"POST":
                got, ended = read_body(f, headers, (lambda: r.random() < 0.05 and time.sleep(0.02)) if k["slow"] else None)
                if headers.get(b"content-encoding") == b"gzip" and ended:
                    got = gzip.decompress(got)
                received[case] = (hashlib.sha256(got).hexdigest(), ended)
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                continue
            data = body_of(k["seed"], k["size"], False)
            head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
            if k["filter"].startswith("decomp"):
                data = gzip.compress(data, 1)
                head += b"content-encoding: gzip\r\n"
            if k["chunked"]:
                c.sendall(head + b"transfer-encoding: chunked\r\n\r\n")
            else:
                c.sendall(head + b"content-length: %d\r\n\r\n" % len(data))
            send_body(c, r, data, k["chunked"], k["pause"])
    except (OSError, ValueError, KeyError, zlib.error, EOFError) as e:
        print("server:", repr(e), file=sys.stderr)

    finally:
        c.close()

S = free()
def serve():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", S))
    listener.listen(200)
    while True:
        threading.Thread(target=serve_one, args=(listener.accept()[0],), daemon=True).start()

RATE = " filter bwlim-{way} l default-limit {limit} default-period 100ms\n http-{rule} set-bandwidth-limit l\n"
FILTERS = {
    "none": "",
    "bwlim": RATE.format(way="out", rule="response", limit="200m"),
    "bwlim-slow": RATE.format(way="out", rule="response", limit="3m"),
    "comp": " filter compression\n compression algo gzip\n compression type text/plain\n",
    "decomp": " filter decomp-res\n decompression algo-res gzip\n decompression mode-res auto\n",
    "decomp-bwlim": " filter decomp-res\n filter bwlim-out l default-limit 200m default-period 100ms\n decompression algo-res gzip\n decompression mode-res auto\n http-response set-bandwidth-limit l\n",
    "comp-bwlim": " filter bwlim-out l default-limit 3m default-period 100ms\n filter compression\n compression algo gzip\n http-response set-bandwidth-limit l\n",
}
UPLOADS = {
    "none": "",
    "bwlim-in": RATE.format(way="in", rule="request", limit="200m"),
    "bwlim-in-slow": RATE.format(way="in", rule="request", limit="3m"),
    "comp-req": " filter compression\n compression direction request\n compression algo-req gzip\n compression type-req text/plain\n",
}

rng = random.Random(SEED)
cases = []
for i in range(CASES):
    up = rng.random() < 0.3
    name = rng.choice(list(UPLOADS if up else FILTERS))
    size = rng.choice([0, 1, 5000, 16000, 100000, 1 << 20, 3 << 20])
    if "slow" in name or name == "comp-bwlim":
        size = min(size, 1 << 20)
    size *= int(os.environ.get("TIMES", "1"))
    cases.append(dict(seed=rng.randrange(1 << 30), up=up, filter=name, size=size + rng.randrange(3),
                      chunked=rng.random() < 0.4, pause=rng.random() < 0.4, slow=rng.random() < 0.2,
                      leaves=rng.random() < 0.15, h2=rng.random() < 0.3))

ports = {}
cfg = "global\n nbthread 2\n maxconn 500\ndefaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 5s\n"
for up, kinds in ((False, FILTERS), (True, UPLOADS)):
    for name, rules in kinds.items():
        for h2 in (False, True):
            ports[up, name, h2] = port = free()
            cfg += f"listen f{len(ports)}\n bind 127.0.0.1:{port}{' proto h2' if h2 else ''}\n{rules} server s 127.0.0.1:{S}\n"
open(d + "/c.cfg", "w").write(cfg)

def run(i):
    """What is wrong with case `i`, or None."""
    k = cases[i]
    r = random.Random(k["seed"] + 2)
    port = ports[k["up"], k["filter"], k["h2"]]
    data = body_of(k["seed"], k["size"], False)
    want = hashlib.sha256(data).hexdigest()
    url = f"http://127.0.0.1:{port}/x/{i}"
    if k["h2"]:
        args = ["curl", "-s", "--http2-prior-knowledge", "--max-time", "0.3" if k["leaves"] else "30", "-o", d + f"/o{i}", "-w", "%{http_code}"]
        args += ["-H", "accept-encoding: " + ("gzip" if "comp" in k["filter"] and "decomp" not in k["filter"] else "identity")]
        if k["slow"]:
            args += ["--limit-rate", "2M"]
        if k["up"]:
            open(d + f"/u{i}", "wb").write(data)
            args += ["-H", "content-type: text/plain", "--data-binary", f"@{d}/u{i}"]
        done = subprocess.run(args + [url], capture_output=True, timeout=60)
        status = done.stdout.decode()
        got = open(d + f"/o{i}", "rb").read() if os.path.exists(d + f"/o{i}") else b""
        ended = done.returncode == 0
        if ended and not k["up"] and "comp" in k["filter"] and "decomp" not in k["filter"] and got[:2] == b"\x1f\x8b":
            got = gzip.decompress(got)
    else:
        c = socket.create_connection(("127.0.0.1", port))
        c.settimeout(30)
        try:
            if k["up"]:
                head = b"POST /x/%d HTTP/1.1\r\nhost: a\r\ncontent-type: text/plain\r\n" % i
                head += b"transfer-encoding: chunked\r\n\r\n" if k["chunked"] else b"content-length: %d\r\n\r\n" % len(data)
                c.sendall(head)
                if k["leaves"]:
                    c.sendall(data[:r.randrange(len(data) + 1)])
                    return None
                send_body(c, r, data, k["chunked"], k["pause"])
            else:
                c.sendall(b"GET /x/%d HTTP/1.1\r\nhost: a\r\naccept-encoding: %s\r\n\r\n" % (i, b"gzip" if "comp" in k["filter"] and "decomp" not in k["filter"] else b"identity"))
            f = c.makefile("rb")
            line, headers = read_head(f)
            status = line.split()[1].decode() if line else ""
            if k["leaves"]:
                f.read(r.randrange(len(data) + 1))
                return None
            got, ended = read_body(f, headers, (lambda: r.random() < 0.1 and time.sleep(0.02)) if k["slow"] else None)
            if headers.get(b"content-encoding") == b"gzip" and ended and not k["filter"].startswith("decomp"):
                got = gzip.decompress(got)
        except (OSError, zlib.error, EOFError) as e:
            return f"{e}"
        finally:
            c.close()
    if k["leaves"]:
        # curl's time may not have run out: then all has to be there.
        if not ended:
            return None
    if status != "200" or not ended:
        return f"status {status}, ended {ended}, {len(got)} bytes"
    if k["up"]:
        got_sum, whole = received.get(i, ("", False))
        return None if whole and got_sum == want else f"server got {'another' if whole else 'no whole'} body"
    if hashlib.sha256(got).hexdigest() != want:
        return f"another body, {len(got)} bytes of {len(data)}"
    return None

threading.Thread(target=serve, daemon=True).start()
check = subprocess.run([BIN, "-c", "-f", d + "/c.cfg"], capture_output=True, text=True)
if check.returncode:
    sys.exit(check.stderr)
proxy = subprocess.Popen([BIN, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=open(d + "/log", "w"))
time.sleep(1)
wrong = []
try:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(6) as pool:
        for i, why in enumerate(pool.map(run, range(CASES))):
            if why:
                wrong.append(i)
                print(i, {k: v for k, v in cases[i].items() if k != "seed"}, why)
    alive = proxy.poll() is None
    print(f"{CASES} cases, {len(wrong)} wrong, alive: {alive}")
    if not alive:
        print(open(d + "/log").read()[-2000:])
finally:
    proxy.kill()
    proxy.wait()
    shutil.rmtree(d)
