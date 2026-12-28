#!/usr/bin/env python3
"""What `ktls on` changes, of one binary. Run it inside vm.sh, once per binary, and diff:

    vm.sh python3 -I ktls.py BINARY [case-part ...]

Every case prints what client, server and log saw, and `tls: N/M` with how many connections of the case
the kernel got the sending and the receiving keys of (/proc/net/tls_stat)."""
import atexit, hashlib, os, random, re, select, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

binary = os.path.abspath(sys.argv[1])
off = "--off" in sys.argv  # the same without ktls, to see which differences are its doing
parts = [p for p in sys.argv[2:] if p != "--off"]
work = tempfile.mkdtemp(prefix="ktls-")
BLOCK = bytes(random.Random(1).getrandbits(8) for _ in range(1 << 16))


def body(n):
    return (BLOCK * (n // len(BLOCK) + 1))[:n]


def digest(data):
    return "%d:%s" % (len(data), hashlib.sha256(data).hexdigest()[:8])


def origin():
    """`SEND n` sends n bytes and closes; `RECV n` reads them and answers their digest; `ECHO` echoes."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 7600))
    listener.listen(128)

    def serve(c):
        try:
            with c, c.makefile("rb") as f:
                while line := f.readline():
                    words = line.split()
                    if words[0] == b"SEND":
                        c.sendall(body(int(words[1])))
                        return
                    if words[0] == b"RECV":
                        c.sendall((digest(f.read(int(words[1]))) + "\n").encode())
                    else:
                        c.sendall(line)
        except OSError as e:
            print("origin:", type(e).__name__)

    def accept():
        while True:
            threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def stat():
    # A kernel without TLS (the fallback, run without vm.sh) has nothing to count.
    if not os.path.exists("/proc/net/tls_stat"):
        return 0, 0, 0
    found = dict(l.split() for l in open("/proc/net/tls_stat"))
    return int(found["TlsTxSw"]), int(found["TlsRxSw"]), int(found["TlsDecryptError"])


subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 "
               "-subj /CN=localhost -keyout %s/key.pem -out %s/cert.pem 2>/dev/null && cat %s/cert.pem "
               "%s/key.pem > %s/both.pem" % ((work,) * 5), shell=True, check=True)

tls = "ssl crt %s/both.pem ktls on" % work
config = """global
    expose-experimental-directives
    log stdout format raw local0
    stats socket %(work)s/cli level admin
    nbthread 2
defaults
    log global
    timeout connect 5s
    timeout client 20s
    timeout server 20s
    option tcplog
    mode tcp
listen copy
    bind 127.0.0.1:7441 %(tls)s
    server s 127.0.0.1:7600
listen splice
    option splice-request
    option splice-response
    bind 127.0.0.1:7442 %(tls)s
    server s 127.0.0.1:7600
listen chacha
    option splice-response
    bind 127.0.0.1:7443 %(tls)s ciphersuites TLS_CHACHA20_POLY1305_SHA256
    server s 127.0.0.1:7600
listen aes128
    option splice-response
    bind 127.0.0.1:7444 %(tls)s ciphersuites TLS_AES_128_GCM_SHA256
    server s 127.0.0.1:7600
listen to_tls
    option splice-request
    option splice-response
    bind 127.0.0.1:7445
    server s 127.0.0.1:7441 ssl verify none ktls on
listen to_tls12
    bind 127.0.0.1:7446
    server s 127.0.0.1:7441 ssl verify none ktls on ssl-max-ver TLSv1.2
frontend web
    mode http
    option httplog
    bind 127.0.0.1:7447 %(tls)s alpn h2,http/1.1
    http-request return status 200 content-type text/plain lf-string "%%[ssl_fc] %%[ssl_fc_protocol] %%[ssl_fc_cipher] %%[ssl_fc_alpn] %%[ssl_fc_is_resumed] %%[ssl_fc_sni] %%[fc_err]\\n"
listen web_to_tls
    mode http
    option httplog
    bind 127.0.0.1:7448
    server s 127.0.0.1:7447 ssl verify none ktls on alpn http/1.1
""" % {"work": work, "tls": tls}
open(work + "/h.cfg", "w").write(config.replace("ktls on", "ktls off") if off else config)
origin()
log = open(work + "/log", "w+b")
proxy = subprocess.Popen([binary, "-db", "-f", work + "/h.cfg"], stdout=log, stderr=subprocess.STDOUT)
atexit.register(lambda: (proxy.kill(), proxy.wait(), shutil.rmtree(work, ignore_errors=True)))
for _ in range(600):
    try:
        socket.create_connection(("127.0.0.1", 7448), 1).close()
        break
    except OSError:
        if proxy.poll() is not None:
            sys.exit("did not start: " + open(work + "/log").read())
        time.sleep(0.1)


def client(port, version=None, ciphers=None, alpn=None):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if version:
        context.minimum_version = context.maximum_version = version
    if ciphers:
        context.set_ciphers(ciphers)
    if alpn:
        context.set_alpn_protocols(alpn)
    s = socket.create_connection(("127.0.0.1", port), 30)
    return context.wrap_socket(s, server_hostname="localhost", suppress_ragged_eofs=False)


def read_all(s):
    got = bytearray()
    try:
        while piece := s.recv(65536):
            got += piece
    except ssl.SSLEOFError:
        return bytes(got), "eof without close_notify"
    except ssl.SSLError as e:
        return bytes(got), "ssl error " + str(e.reason)
    except OSError as e:
        return bytes(got), type(e).__name__
    return bytes(got), "close_notify"


def read_line(s):
    got = b""
    while not got.endswith(b"\n"):
        piece = s.recv(65536)
        if not piece:
            return got + b"<eof>"
        got += piece
    return got


def plain(port):
    return socket.create_connection(("127.0.0.1", port), 30)


def plain_read_all(s):
    got = bytearray()
    try:
        while piece := s.recv(65536):
            got += piece
    except OSError as e:
        return bytes(got), type(e).__name__
    return bytes(got), "fin"


def download(port, n, **how):
    with client(port, **how) as s:
        print(" ", s.version(), s.cipher()[0])
        s.sendall(b"SEND %d\n" % n)
        got, end = read_all(s)
        print("  down", digest(got), digest(body(n)) == digest(got), end)


def upload(port, n, **how):
    with client(port, **how) as s:
        s.sendall(b"RECV %d\n" % n)
        s.sendall(body(n))
        print("  up", read_line(s).decode().strip(), digest(body(n)))
        s.sendall(b"hello\n")
        print("  then", read_line(s))
        try:
            s.unwrap().close()
            print("  unwrapped")
        except (ssl.SSLError, OSError) as e:
            print("  unwrap:", type(e).__name__)


def pieces(port):
    """Lines of one byte at a time, records of every size, and a record split over segments."""
    with client(port) as s:
        for n in (1, 2, 3, 4, 5, 16383, 16384, 16385, 100000):
            line = bytes([97 + n % 26]) * n + b"\n"
            s.sendall(line)
            got = b""
            while len(got) < len(line):
                got += s.recv(65536)
            assert got == line, n
        print("  echoed")


def by_hand(port, script, extra=()):
    """`openssl s_client`, whose `k`, `K` and `Q` lines are a key update, one which asks for one, and the end."""
    command = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "localhost", "-msg", *extra]
    p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = bytearray()

    def take(wait):
        end = time.time() + wait
        while time.time() < end and select.select([p.stdout], [], [], end - time.time())[0]:
            if not (piece := os.read(p.stdout.fileno(), 65536)):
                return
            out.extend(piece)

    take(4)
    for line in script:
        try:
            p.stdin.write(line)
            p.stdin.flush()
        except OSError:
            break
        take(2)
    p.kill()
    p.wait()
    try:
        p.stdin.close()
    except OSError:
        pass
    for line in out.decode(errors="replace").splitlines():
        if re.match(r"(<<<|>>>).*(KeyUpdate|Alert)|echo|    (warning|fatal)|closed|read:|.*error", line.strip()):
            print("  ", re.sub(r"^[0-9A-F]+:", "", line.strip())[:110])


def cli(command):
    s = socket.socket(socket.AF_UNIX)
    s.connect(work + "/cli")
    s.sendall(command.encode() + b"\n")
    return plain_read_all(s)[0].decode()


def half_close(port, who):
    s = plain(port)
    s.sendall(b"RECV 10\n0123456789")
    print(" ", s.recv(100))
    s.shutdown(socket.SHUT_WR)
    print(" ", plain_read_all(s))
    s.close()


def web(port, **how):
    with client(port, **how) as s:
        for _ in range(3):
            s.sendall(b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
            got = b""
            while b"\r\n\r\n" not in got or not got.endswith(b"\n") or got.endswith(b"\r\n\r\n"):
                got += s.recv(65536)
            print(" ", got.split(b"\r\n\r\n", 1)[1])


def shown(port):
    with client(port) as s:
        s.sendall(b"ping\n")
        read_line(s)
        sess = cli("show sess all")
        fd = cli("show fd")
        print("  sess", sorted(set(re.findall(r"xprt=\w+|splic\w*=?\S*", sess)))[:8])
        print("  fd", sorted(set(re.sub(r"0x\w+", "P", m) for m in re.findall(r"xctx\.st=\d+ \.err=\d+|\.xprt=\w+|\.sent_early=\d+", fd))))


def aborts(port):
    for how in ("reset", "close", "half a record"):
        s = client(port)
        s.sendall(b"ping\n")
        read_line(s)
        raw = socket.socket(fileno=os.dup(s.fileno()))
        if how == "reset":
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
        if how == "half a record":
            raw.sendall(b"\x17\x03\x03\x01\x00" + b"x" * 40)
        raw.close()
        s.close()
        time.sleep(0.5)
    s = client(port)
    s.sendall(b"ping\n")
    read_line(s)
    raw = socket.socket(fileno=os.dup(s.fileno()))
    raw.sendall(b"\x17\x03\x03\x00\x30" + b"y" * 48)
    print("  after a forged record", read_all(s)[1])
    s.close()


def held():
    status = dict(l.split(":", 1) for l in open("/proc/%d/status" % proxy.pid))
    return int(status["VmRSS"].split()[0]) // 1024, len(os.listdir("/proc/%d/fd" % proxy.pid))


def one(rng, counts, hows):
    """One connection of the load: a good one, or one which stalls, leaves or half-closes somewhere."""
    port = rng.choice((7441, 7442, 7445))
    how = rng.choice(hows)
    n = rng.choice((0, 1, 100, 17000, 200000))
    try:
        s = plain(port) if port == 7445 else client(port)
        with s:
            s.sendall(b"SEND %d\n" % n)
            if how == "reset":
                s.recv(1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
            elif how == "leave":
                pass
            elif how == "half" and port == 7445:
                s.shutdown(socket.SHUT_WR)
                got = plain_read_all(s)[0]
                if got != body(n):
                    counts.append((port, how, n, len(got) * 100 // max(n, 1) // 25 * 25, "%"))
            else:
                if how == "split":
                    time.sleep(0.01)
                got = plain_read_all(s)[0] if port == 7445 else read_all(s)[0]
                if got != body(n):
                    counts.append((port, how, n, len(got)))
    except OSError as e:
        counts.append((port, how, type(e).__name__))


def load(total=360, hows=("whole", "whole", "reset", "half", "leave", "split")):
    def run(seed, rounds, counts):
        rng = random.Random(seed)
        for _ in range(rounds):
            one(rng, counts, hows)

    def round_of(seed):
        counts = []
        threads = [threading.Thread(target=run, args=(seed * 100 + i, total // 24, counts)) for i in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        time.sleep(2)
        return counts

    round_of(1)
    before = held()
    wrong = round_of(2) + round_of(3)
    after = held()
    print("  wrong", len(wrong), wrong[:5])
    print("  rss MB %d -> %d, fds %d -> %d" % (before[0], after[0], before[1], after[1]))


V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
N = 3 * 1000 * 1000
cases = {
    "copy13": lambda: (download(7441, N), upload(7441, N)),
    "copy12": lambda: (download(7441, N, version=V12), upload(7441, N, version=V12)),
    "copy12-chacha": lambda: download(7441, N, version=V12, ciphers="ECDHE-ECDSA-CHACHA20-POLY1305"),
    "copy12-128": lambda: download(7441, N, version=V12, ciphers="ECDHE-ECDSA-AES128-GCM-SHA256"),
    "splice13": lambda: (download(7442, N), upload(7442, N)),
    "splice12": lambda: (download(7442, N, version=V12), upload(7442, N, version=V12)),
    "chacha": lambda: (download(7443, N), upload(7443, N)),
    "aes128": lambda: (download(7444, N), upload(7444, N)),
    "pieces-copy": lambda: pieces(7441),
    "pieces-splice": lambda: pieces(7442),
    "pieces12": lambda: pieces(7441),
    "servers": lambda: [half_close(7445, "client"), half_close(7446, "client")],
    "servers-bulk": lambda: [(s := plain(p), s.sendall(b"SEND %d\n" % N), print(" ", digest(plain_read_all(s)[0]), digest(body(N)))) for p in (7445, 7446)],
    "web-h1": lambda: web(7447, alpn=["http/1.1"]),
    "web-servers": lambda: [web(7448) if False else print(" ", subprocess.run(["curl", "-s", "--max-time", "20", "http://127.0.0.1:7448/", "http://127.0.0.1:7448/"], capture_output=True).stdout)],
    "web-h2": lambda: print(" ", subprocess.run(["curl", "-sk", "--http2", "--max-time", "20", "-w", "%{http_version}\n", "https://127.0.0.1:7447/", "https://127.0.0.1:7447/"], capture_output=True).stdout),
    "keyupdate": lambda: by_hand(7442, [b"echo one\n", b"k\n", b"echo two\n", b"K\n", b"echo three\n", b"echo four\n", b"Q\n"]),
    "keyupdate-twice": lambda: by_hand(7441, [b"K\n", b"K\n", b"echo five\n", b"k\n", b"echo six\n", b"Q\n"]),
    "client-close": lambda: by_hand(7441, [b"echo one\n", b"Q\n"]),
    "shown": lambda: shown(7442),
    "aborts": lambda: aborts(7442),
    "load": load,
    "load-whole": lambda: load(hows=("whole",)),
}
for name, case in cases.items():
    if parts and not any(p in name for p in parts) or name.startswith("load") and name not in parts:
        continue
    print("==", name, flush=True)
    before = stat()
    mark = log.seek(0, 2)
    try:
        case()
    except Exception as e:
        print("  failed:", type(e).__name__, str(e)[:100])
    time.sleep(0.5)
    after = stat()
    log.seek(mark)
    text = "" if name.startswith("load") else log.read().decode(errors="replace")
    for line in sorted(text.splitlines()):
        line = re.sub(r"127\.0\.0\.1:\d+|\[[^]]*\]", "", line)
        line = re.sub(r"(?<=[ /])(\d+/){2,4}\d+(?= )", "T", line)
        print("   log", line.strip())
    print("  tls: %d/%d" % (after[0] - before[0], after[1] - before[1]), "decrypt errors %d" % (after[2] - before[2]), flush=True)
info = cli("show info")
# A pipe which is kept says that something has been spliced.
print("pipes made", sum(int(n) for n in re.findall(r"Pipes(?:Used|Free): (\d+)", info)) > 0)
print("alive", proxy.poll() is None, info.count("Name: HAProxy"))
