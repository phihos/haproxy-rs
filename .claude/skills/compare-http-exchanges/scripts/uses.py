#!/usr/bin/env python3
"""Figures of uses which performance.py has no row for. One row a run, each within about a minute, and every
binary in turn, so the machine's load falls on all alike. Counts, memory and CPU time first; waiting times last.

    uses.py certs N DIR BINARY...        N certificates (1 in 20 RSA): -c, start, memory, handshakes, CLI, commit
    uses.py ca servers|servers-crt|servers-noverify|list N DIR BINARY...  TLS with the system's authorities
    uses.py reload small|backends|certs N DIR MODE BINARY...   MODE: mw (master-worker) sf
    uses.py logfwd udp|tcp|ring BINARY...  messages a second until loss, CPU a message, memory with a still target
    uses.py tokens BINARY...             CPU a request of jwt_verify and http_auth, and who waits meanwhile
    uses.py templates DIR BINARY...      server-template 1000, 200 addresses: start, memory, idle CPU
    uses.py maps N DIR BINARY...         map (str, beg, ip) of N lines, 1,000 regexes: start, memory, CPU a look-up
    uses.py start DIR BINARY...          the smallest configuration: -c and the start, many times

DIR keeps the generated certificates and files for later runs. Needs Python's `cryptography` and `openssl`.
"""
import atexit, os, random, re, resource, select, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("USES_PORT", "21700"))
resource.setrlimit(resource.RLIMIT_AS, (6 << 30, 6 << 30))

BASE = """global
 maxconn 2000
{g}defaults
 mode http
 timeout connect 5s
 timeout client 30s
 timeout server 30s
"""
READY = f"""frontend ready
 bind 127.0.0.1:{PORT}
 http-request return status 200 hdr x-pid "%pid"
"""


def load():
    return open("/proc/loadavg").read().split()[0]


def write(path, text):
    with open(path, "w") as out:
        out.write(text)
    return path


def cpu(pid):
    """Seconds of CPU of all threads of a process."""
    total = 0
    for task in os.listdir(f"/proc/{pid}/task"):
        try:
            total += int(open(f"/proc/{pid}/task/{task}/schedstat").read().split()[0])
        except OSError:
            pass
    return total / 1e9


def memory(pid, key="VmRSS"):
    """MB."""
    return int(re.search(key + r":\s+(\d+)", open(f"/proc/{pid}/status").read())[1]) / 1024


def get(port, path="/", timeout=1.0, headers=""):
    with socket.create_connection(("127.0.0.1", port), timeout) as s:
        s.sendall(f"GET {path} HTTP/1.0\r\n{headers}\r\n".encode())
        got = b""
        while True:
            more = s.recv(65536)
            if not more:
                return got
            got += more


def listening(port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


class Proxy:
    def __init__(self, binary, cfg, args=("-db",), wait=120, port=PORT):
        if "-sf" not in args and listening(port):
            sys.exit(f"port {port} is taken: a proxy left behind?")
        begin = time.time()
        self.err = tempfile.TemporaryFile()
        self.p = subprocess.Popen([binary, *args, "-f", cfg], stdout=subprocess.DEVNULL, stderr=self.err)
        self.pid = self.p.pid
        atexit.register(self.stop)  # also where the script dies
        while True:
            if self.p.poll() is not None and "-D" not in args:
                self.err.seek(0)
                sys.exit(f"{binary} ended {self.p.returncode}: {self.err.read()[-2000:]!r}")
            try:
                if get(port):
                    break
            except OSError:
                pass
            if time.time() - begin > wait:
                sys.exit(f"{binary} not ready")
            time.sleep(0.002)
        self.ready = time.time() - begin

    def stop(self):
        self.p.kill()
        self.p.wait()


def check_time(binary, cfg):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    begin = time.time()
    done = subprocess.run([binary, "-c", "-f", cfg], capture_output=True, timeout=120)
    wall = time.time() - begin
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return wall, after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, done.returncode


def percentile(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))] if values else float("nan")


class Light(threading.Thread):
    """Requests one after another on one connection, with the times of each."""

    def __init__(self, port=PORT, pause=0.002):
        super().__init__(daemon=True)
        self.port, self.pause, self.times, self.failed, self.on = port, pause, [], 0, True
        self.start()

    def run(self):
        s = None
        while self.on:
            try:
                if s is None:
                    s = socket.create_connection(("127.0.0.1", self.port), 5)
                begin = time.perf_counter()
                s.sendall(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
                got = b""
                while b"\r\n\r\n" not in got:
                    more = s.recv(4096)
                    if not more:
                        raise OSError("closed")
                    got += more
                self.times.append((begin, time.perf_counter() - begin))
            except OSError:
                self.failed += 1
                s = None
            time.sleep(self.pause)

    def done(self, since=0, until=1e18):
        self.on = False
        self.join()
        t = [d * 1000 for b, d in self.times if since <= b <= until]
        return f"p50 {percentile(t, .5):.2f} p99 {percentile(t, .99):.2f} max {max(t, default=0):.1f} ms, {self.failed} failed"


# ---------------------------------------------------------------- certificates

def certificates(folder, count):
    """`count` certificates in folder/crt-N with a crt-list beside them; names are h<i>.test."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    where = f"{folder}/crt-{count}"
    listing = f"{folder}/list-{count}.txt"
    if os.path.exists(listing):
        return where, listing
    os.makedirs(where, exist_ok=True)
    rsas = [rsa.generate_private_key(65537, 2048) for _ in range(5)]
    now = dt.datetime.now(dt.timezone.utc)
    lines = []
    for i in range(count):
        key = rsas[i // 20 % 5] if i % 20 == 19 else ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"h{i}.test")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(i + 1).not_valid_before(now - dt.timedelta(1)).not_valid_after(now + dt.timedelta(30))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"h{i}.test")]), False)
                .sign(key, hashes.SHA256()))
        with open(f"{where}/{i}.pem", "wb") as out:
            out.write(cert.public_bytes(S.Encoding.PEM)
                      + key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()))
        lines.append(f"{where}/{i}.pem [alpn h2,http/1.1 ssl-min-ver TLSv1.2] h{i}.test\n")
    write(listing, "".join(lines))
    return where, listing


def handshakes(proxy, names, count):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    before, begin = cpu(proxy.pid), time.time()
    for i in range(count):
        with socket.create_connection(("127.0.0.1", PORT + 1), 5) as raw:
            with context.wrap_socket(raw, server_hostname=names(i)) as s:
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                if not s.recv(100):
                    sys.exit("no answer over TLS")
    time.sleep(0.05)
    return (cpu(proxy.pid) - before) / count * 1e6, count / (time.time() - begin)


def cli(path, command, timeout=120):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(path)
    s.sendall(command)
    got = b""
    while True:
        more = s.recv(1 << 20)
        if not more:
            return got
        got += more


def certs(count, folder, binaries):
    where, listing = certificates(folder, count)
    sock = f"{folder}/cli.sock"
    for kind, source in (("dir", f"crt {where}/"), ("list", f"crt-list {listing}")):
        cfg = write(f"{folder}/certs.cfg", BASE.format(g=f" stats socket {sock} level admin\n stats timeout 2m\n nbthread 1\n")
                    + READY + f"frontend t\n bind 127.0.0.1:{PORT + 1} ssl {source}\n http-request return status 200\n")
        for binary in binaries:
            wall, used, code = check_time(binary, cfg)
            proxy = Proxy(binary, cfg)
            rss = memory(proxy.pid)
            print(f"{kind} {count} {binary}: -c {wall:.2f} s ({used:.2f} CPU, exit {code}), ready {proxy.ready:.2f} s, "
                  f"memory {rss:.0f} MB (peak {memory(proxy.pid, 'VmHWM'):.0f}), load {load()}", flush=True)
            r = random.Random(1)
            picks = [r.randrange(count) for _ in range(400)]
            one = handshakes(proxy, lambda i: "h0.test", 400)
            many = handshakes(proxy, lambda i: f"h{picks[i] // 20 * 20}.test", 400)
            print(f"    handshakes: one name {one[0]:.0f} us CPU ({one[1]:.0f}/s), any name {many[0]:.0f} us ({many[1]:.0f}/s)")
            light = Light()
            time.sleep(0.3)
            before, begin = cpu(proxy.pid), time.time()
            shown = cli(sock, b"show ssl cert\n")
            took, used = time.time() - begin, cpu(proxy.pid) - before
            print(f"    show ssl cert: {len(shown)} bytes, {took * 1000:.0f} ms, {used * 1000:.0f} ms CPU; beside: {light.done(begin, begin + took + .05)}")
            pem = open(f"{where}/1.pem", "rb").read()
            light = Light()
            time.sleep(0.3)
            before, begin = cpu(proxy.pid), time.time()
            answer = cli(sock, f"set ssl cert {where}/0.pem <<\n".encode() + pem + b"\n")
            answer += cli(sock, f"commit ssl cert {where}/0.pem\n".encode())
            took, used = time.time() - begin, cpu(proxy.pid) - before
            print(f"    set+commit: {took * 1000:.1f} ms, {used * 1000:.1f} ms CPU, {b'Success!' in answer}; beside: {light.done(begin, begin + took + .05)}")
            proxy.stop()


# ---------------------------------------------------------------- the system's authorities

AUTHORITIES = "/etc/ssl/certs/ca-certificates.crt"


def authorities(kind, count, folder, binaries):
    """`count` servers, or certificates of a bind line, which verify with the system's authorities."""
    tls = "ssl verify required ca-file " + AUTHORITIES
    text = BASE.format(g=" nbthread 4\n") + READY
    if kind in ("servers", "servers-crt", "servers-noverify"):
        where = certificates(folder, 1000)[0] if kind == "servers-crt" else ""
        for i in range(count):
            line = {"servers": f"{tls} sni str(h{i}.test)", "servers-crt": f"{tls} crt {where}/{i % 1000}.pem",
                    "servers-noverify": "ssl verify none check"}[kind]
            text += f"backend b{i}\n server s 127.0.0.1:{1000 + i} {line}\n"
    else:
        where = certificates(folder, count)[0]
        listing = write(f"{folder}/ca-list.txt", "".join(
            f"{where}/{i}.pem [ca-file {AUTHORITIES} verify optional] h{i}.test\n" for i in range(count)))
        text += f"frontend t\n bind 127.0.0.1:{PORT + 1} ssl crt-list {listing}\n"
    cfg = write(f"{folder}/ca.cfg", text)
    for binary in binaries:
        wall, used, code = check_time(binary, cfg)
        proxy = Proxy(binary, cfg)
        print(f"ca {kind} {count} {binary}: -c {wall:.2f} s (exit {code}), ready {proxy.ready:.2f} s, memory "
              f"{memory(proxy.pid):.0f} MB (peak {memory(proxy.pid, 'VmHWM'):.0f}), load {load()}", flush=True)
        proxy.stop()


# ---------------------------------------------------------------- reload

def processes(cfg):
    out = []
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                words = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
                if cfg.encode() in words and open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z":
                    out.append(int(pid))
            except OSError:
                pass
    return out


def reload_config(kind, count, folder, master):
    sock = f"{folder}/cli.sock"
    text = BASE.format(g=f" stats socket {folder}/stats.sock level admin expose-fd listeners\n nbthread 2\n"
                       f" hard-stop-after 10s\n") + READY
    if kind == "backends":
        text += "".join(f"backend b{i}\n" + "".join(f" server s{j} 127.0.{j}.1:{1000 + i % 60000}\n" for j in range(4))
                        for i in range(count))
    if kind == "certs":
        where, listing = certificates(folder, count)
        text += f"frontend t\n bind 127.0.0.1:{PORT + 1} ssl crt-list {listing}\n http-request return status 200\n"
    return write(f"{folder}/reload-{kind}.cfg", text), sock


def reload(kind, count, folder, mode, binaries):
    cfg, sock = reload_config(kind, count, folder, mode)
    for binary in binaries:
        if mode == "mw":
            proxy = Proxy(binary, cfg, args=("-W", "-S", sock, "-db"))
        else:
            proxy = Proxy(binary, cfg)
        time.sleep(1.5)
        old = re.search(rb"x-pid: (\d+)", get(PORT))[1]
        peak, watching, seen, lost, times = [0.0], [True], [], [0], []

        def watch():
            while watching[0]:
                total = 0
                for pid in processes(cfg):
                    try:
                        total += memory(pid)
                    except (OSError, TypeError):
                        pass
                peak[0] = max(peak[0], total)
                time.sleep(0.05)

        def client():
            while watching[0]:
                begin = time.perf_counter()
                try:
                    got = get(PORT, timeout=5)
                    if not got.startswith(b"HTTP/1.1 200"):
                        raise OSError(got)
                    times.append((begin, time.perf_counter() - begin))
                    pid = re.search(rb"x-pid: (\d+)", got)[1]
                    if pid != old and not seen:
                        seen.append(time.perf_counter())
                except OSError:
                    lost[0] += 1
                time.sleep(0.003)

        before = sum(memory(p) for p in processes(cfg))
        threads = [threading.Thread(target=watch), threading.Thread(target=client), threading.Thread(target=client)]
        for t in threads:
            t.start()
        time.sleep(1)
        begin = time.perf_counter()
        if mode == "mw":
            answer = cli(sock, b"reload\n")
            extra = None
        else:
            extra = subprocess.Popen([binary, "-db", "-f", cfg, "-sf", str(proxy.pid), "-x", f"{folder}/stats.sock"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not seen and time.perf_counter() - begin < 60:
            time.sleep(0.01)
        took = (seen[0] - begin) if seen else float("nan")
        time.sleep(2)
        watching[0] = False
        for t in threads:
            t.join()
        around = [d * 1000 for b, d in times if begin - .5 <= b <= (seen[0] if seen else begin) + .5]
        after = sum(memory(p) for p in processes(cfg))
        print(f"reload {mode} {kind} {count} {binary}: new process answers after {took:.2f} s, {lost[0]} lost of "
              f"{len(times) + lost[0]}, around it p50 {percentile(around, .5):.1f} p99 {percentile(around, .99):.1f} "
              f"max {max(around, default=0):.0f} ms; memory before {before:.0f} MB, at most {peak[0]:.0f}, "
              f"after {after:.0f}; load {load()}", flush=True)
        for pid in processes(cfg):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        proxy.p.wait()
        if extra:
            extra.kill()
            extra.wait()
        time.sleep(0.3)


# ---------------------------------------------------------------- log forwarding

class Sink:
    """Counts what arrives: datagrams, or lines and octet-counted frames of TCP."""

    def __init__(self, kind, port=0, read=True):
        self.count, self.read = 0, read
        family = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
        self.s = socket.socket(socket.AF_INET, family)
        if kind == "udp":
            self.s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
        self.s.bind(("127.0.0.1", port))
        self.port = self.s.getsockname()[1]
        if kind == "tcp":
            self.s.listen(16)
        self.kind = kind
        self.code = subprocess.Popen([sys.executable, "-c", SINK, kind, str(self.s.fileno()), str(int(read))],
                                     pass_fds=[self.s.fileno()], stdout=subprocess.PIPE, stdin=subprocess.PIPE)

    def total(self):
        self.code.stdin.write(b"?\n")
        self.code.stdin.flush()
        return int(self.code.stdout.readline())

    def stop(self):
        self.code.kill()
        self.code.wait()
        self.s.close()


SINK = """
import select,socket,sys,time
kind,fd,read=sys.argv[1],int(sys.argv[2]),int(sys.argv[3])
s=socket.socket(fileno=fd); s.setblocking(False); n=0; peers=[]
while True:
    wait=[sys.stdin]+([s] if kind=='udp' or True else [])+(peers if read else [])
    ready=select.select(wait,[],[])[0]
    for r in ready:
        if r is sys.stdin:
            sys.stdin.readline(); print(n,flush=True)
        elif r is s and kind=='udp':
            try:
                while True:
                    if read: s.recv(65536); n+=1
                    else: time.sleep(1); break
            except BlockingIOError: pass
        elif r is s:
            c=s.accept()[0]; c.setblocking(False); peers.append(c)
        else:
            try: data=r.recv(1<<20)
            except OSError: data=b''
            if not data: peers.remove(r); r.close()
            n+=data.count(b'\\n')
"""


def logfwd_config(kind, folder, target):
    text = "global\n maxconn 100\n nbthread 1\ndefaults\n mode http\n timeout connect 5s\n timeout client 30s\n timeout server 30s\n" + READY
    if kind == "udp":
        text += f"log-forward fw\n dgram-bind 127.0.0.1:{PORT + 2}\n bind 127.0.0.1:{PORT + 3}\n log 127.0.0.1:{target} local0\n"
    elif kind == "tcp":
        text += f"ring out\n format rfc3164\n size 4m\n maxlen 1200\n timeout connect 5s\n timeout server 30s\n server s 127.0.0.1:{target}\n"
        text += f"log-forward fw\n dgram-bind 127.0.0.1:{PORT + 2}\n bind 127.0.0.1:{PORT + 3}\n log ring@out local0\n"
    else:
        text += "ring out\n format rfc3164\n size 4m\n maxlen 1200\n"
        text += f"log-forward fw\n dgram-bind 127.0.0.1:{PORT + 2}\n bind 127.0.0.1:{PORT + 3}\n log ring@out local0\n"
    return write(f"{folder}/logfwd.cfg", text)


MESSAGE = (b"<134>Oct  6 01:02:03 host app[1]: " + b"x" * 200)[:200]


def send(source, rate, seconds):
    """Sends at `rate` a second, returns how many were sent."""
    sent, begin = 0, time.time()
    batch = max(1, rate // 500)
    if source == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("127.0.0.1", PORT + 2))
    else:
        s = socket.create_connection(("127.0.0.1", PORT + 3))
        block = (MESSAGE + b"\n") * batch
    while True:
        due = begin + sent / rate
        now = time.time()
        if now - begin >= seconds:
            break
        if due > now:
            time.sleep(due - now)
        if source == "udp":
            for _ in range(batch):
                s.send(MESSAGE)
        else:
            s.sendall(block)
        sent += batch
    s.close()
    return sent, time.time() - begin


def logfwd(output, binaries):
    folder = tempfile.mkdtemp(prefix="logfwd-")
    for source in ("udp", "tcp"):
        for binary in binaries:
            sink = None if output == "ring" else Sink("udp" if output == "udp" else "tcp")
            cfg = logfwd_config(output, folder, sink.port if sink else 0)
            proxy = Proxy(binary, cfg)
            time.sleep(0.3)
            rows, best = [], 0
            before = cpu(proxy.pid)
            sent, _ = send(source, 20000, 2)
            time.sleep(0.5)
            per = (cpu(proxy.pid) - before) / sent * 1e6
            got = sink.total() if sink else sent
            rows.append(f"at 20k/s {per:.1f} us CPU a message, {sent - got} lost")
            for rate in (50000, 100000, 200000, 400000):
                base = sink.total() if sink else 0
                before = cpu(proxy.pid)
                sent, took = send(source, rate, 1)
                time.sleep(0.7)
                got = sink.total() - base if sink else sent
                per = (cpu(proxy.pid) - before) / sent * 1e6
                rows.append(f"{sent / took / 1000:.0f}k/s: {sent - got} lost, {per:.1f} us")
                if sent - got > sent // 1000:
                    break
            print(f"log-forward {source}->{output} {binary}: " + "; ".join(rows) + f"; memory {memory(proxy.pid):.0f} MB, load {load()}", flush=True)
            proxy.stop()
            if sink:
                sink.stop()
    for output_kind in ("udp",) if output == "udp" else ("tcp",) if output == "tcp" else ():
        for binary in binaries:
            sink = Sink("tcp" if output_kind == "tcp" else "udp", read=False)
            cfg = logfwd_config(output_kind, folder, sink.port)
            proxy = Proxy(binary, cfg)
            start = memory(proxy.pid)
            for _ in range(3):
                send("udp", 50000, 2)
            time.sleep(0.5)
            print(f"still {output_kind} target {binary}: memory {start:.1f} -> {memory(proxy.pid):.1f} MB", flush=True)
            proxy.stop()
            sink.stop()


# ---------------------------------------------------------------- tokens and passwords

def keepalive(port, request, count, expect=b"200"):
    s = socket.create_connection(("127.0.0.1", port), 30)
    for _ in range(count):
        s.sendall(request)
        got = b""
        while b"\r\n\r\n" not in got:
            more = s.recv(4096)
            if not more:
                sys.exit("closed")
            got += more
        if got[9:12] != expect:
            sys.exit(f"status {got[:40]!r}")
    s.close()


def tokens(binaries):
    import base64, hashlib, hmac, json
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    folder = tempfile.mkdtemp(prefix="tokens-")
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
    rk = rsa.generate_private_key(65537, 2048)
    ek = ec.generate_private_key(ec.SECP256R1())
    for name, key in (("rs", rk), ("es", ek)):
        with open(f"{folder}/{name}.pem", "wb") as out:
            out.write(key.public_key().public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo))

    def token(alg):
        head = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode()) + b"." + b64(b'{"sub":"someone","exp":9999999999}')
        if alg == "HS256":
            sig = hmac.new(b"secretsecretsecretsecretsecretse", head, hashlib.sha256).digest()
        elif alg == "RS256":
            sig = rk.sign(head, padding.PKCS1v15(), hashes.SHA256())
        else:
            r, s = utils.decode_dss_signature(ek.sign(head, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return (head + b"." + b64(sig)).decode()

    def crypted(salt):
        return subprocess.run(["openssl", "passwd", "-" + salt, "-salt", "saltsalt", "pw"],
                              capture_output=True, text=True).stdout.strip()

    users = f"userlist plain\n user u insecure-password pw\nuserlist md5\n user u password {crypted('1')}\nuserlist sha512\n user u password {crypted('6')}\n"
    text = BASE.format(g=" nbthread 1\n") + users + READY
    jwts = (("HS256", '"secretsecretsecretsecretsecretse"'), ("RS256", f'"{folder}/rs.pem"'), ("ES256", f'"{folder}/es.pem"'))
    for i, (alg, key) in enumerate(jwts):
        text += (f"frontend j{alg}\n bind 127.0.0.1:{PORT + 1 + i}\n http-request set-var(txn.t) req.hdr(x-t)\n"
                 f' http-request deny unless {{ var(txn.t),jwt_verify("{alg}",{key}) 1 }}\n http-request return status 200\n')
    for i, name in enumerate(("plain", "md5", "sha512")):
        text += (f"frontend a{name}\n bind 127.0.0.1:{PORT + 4 + i}\n http-request deny unless {{ http_auth({name}) }}\n"
                 f" http-request return status 200\n")
    cfg = write(f"{folder}/tokens.cfg", text)
    cases = [(f"jwt {alg}", PORT + 1 + i, f"GET / HTTP/1.1\r\nhost: x\r\nx-t: {token(alg)}\r\n\r\n".encode(), n)
             for i, ((alg, _), n) in enumerate(zip(jwts, (20000, 5000, 5000)))]
    basic = base64.b64encode(b"u:pw").decode()
    cases += [(f"auth {name}", PORT + 4 + i, f"GET / HTTP/1.1\r\nhost: x\r\nauthorization: Basic {basic}\r\n\r\n".encode(), n)
              for i, (name, n) in enumerate((("plain", 20000), ("md5", 5000), ("sha512", 600)))]
    for binary in binaries:
        proxy = Proxy(binary, cfg)
        keepalive(PORT, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n", 100)
        out = []
        for label, port, request, count in cases:
            before = cpu(proxy.pid)
            keepalive(port, request, count)
            out.append(f"{label} {(cpu(proxy.pid) - before) / count * 1e6:.1f}")
        print(f"tokens {binary}: us CPU a request: " + ", ".join(out) + f"; memory {memory(proxy.pid):.1f} MB, load {load()}", flush=True)
        for label, port, request, count in (cases[1], cases[2], cases[5]):
            stop = [False]

            def heavy(port=port, request=request):
                while not stop[0]:
                    keepalive(port, request, 50)

            threads = [threading.Thread(target=heavy, daemon=True) for _ in range(4)]
            for t in threads:
                t.start()
            light = Light(pause=0.005)
            time.sleep(2)
            print(f"    beside 4 connections of {label}: {light.done()}")
            stop[0] = True
            for t in threads:
                t.join()
        proxy.stop()


# ---------------------------------------------------------------- server templates

def templates(folder, binaries):
    sys.path.insert(0, os.path.join(HERE, "../../compare-resolvers"))
    import dns
    queries = [0]

    def answer(q, tcp, times):
        queries[0] += 1
        if q.kind == dns.A:
            answers = [dns.record(b"\xc0\x0c", dns.A, bytes([127, 1, i // 200, i % 200 + 1])) for i in range(200)]
            return [(0, dns.reply(q, answers))]
        return [(0, dns.reply(q))]

    server = dns.Server(answer)
    cfg = write(f"{folder}/templates.cfg", BASE.format(g=" nbthread 1\n") + READY
                + f"resolvers r\n nameserver n 127.0.0.1:{server.port}\n accepted_payload_size 8192\n hold valid 1s\n"
                + " resolve_retries 3\n timeout resolve 1s\n"
                + "backend b\n server-template s 1000 one.test:80 resolvers r resolve-prefer ipv4 init-addr none\n")
    for binary in binaries:
        proxy = Proxy(binary, cfg)
        time.sleep(4)
        before, asked = cpu(proxy.pid), queries[0]
        time.sleep(8)
        print(f"templates {binary}: ready {proxy.ready:.2f} s, memory {memory(proxy.pid):.1f} MB, CPU at rest "
              f"{(cpu(proxy.pid) - before) / 8 * 1000:.1f} ms a second, {queries[0] - asked} queries in 8 s, load {load()}", flush=True)
        proxy.stop()


# ---------------------------------------------------------------- maps

def maps(count, folder, binaries):
    keys = [(i * 7919) % 1000003 for i in range(count)]
    files = {
        "str": "".join(f"/k{k} v{i}\n" for i, k in enumerate(keys)),
        "beg": "".join(f"/k{k}/ v{i}\n" for i, k in enumerate(keys)),
        "ip": "".join(f"10.{k >> 16 & 255}.{k >> 8 & 255}.{k & 255} v{i}\n" for i, k in enumerate(keys)),
        "reg": "".join(f"^/r{i}/[a-z]+[0-9]{{2}}$\n" for i in range(1000)),
    }
    for name, text in files.items():
        write(f"{folder}/{name}-{count}.map", text)
    rules = {
        "str": ("path,map_str({f}) -m found", "/k7919"),
        "beg": ("path,map_beg({f}) -m found", "/k7919/x"),
        "ip": ("req.hdr(x-a),map_ip({f}) -m found", "/"),
        "reg": ("path -m reg -f {f}", "/nothing/at/all/here"),
    }
    for name, (rule, path) in rules.items():
        f = f"{folder}/{name}-{count}.map"
        cfg = write(f"{folder}/maps.cfg", BASE.format(g=" nbthread 1\n") + READY
                    + f"frontend m\n bind 127.0.0.1:{PORT + 1}\n http-request set-var(txn.x) str(1) if {{ {rule.format(f=f)} }}\n"
                    + " http-request return status 200\n")
        for binary in binaries:
            proxy = Proxy(binary, cfg)
            rss = memory(proxy.pid)
            keepalive(PORT + 1, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n", 200)
            r = random.Random(2)
            base = []
            for n in (1, 2):
                # the same connection work without the look-up is the ready frontend
                before = cpu(proxy.pid)
                if n == 1:
                    keepalive(PORT, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n", 5000)
                else:
                    s = socket.create_connection(("127.0.0.1", PORT + 1), 30)
                    for i in range(5000 if name != "reg" else 1000):
                        k = keys[r.randrange(count)]
                        p = {"str": f"/k{k}", "beg": f"/k{k}/x", "ip": "/", "reg": f"/nothing/at/all/{i}"}[name]
                        s.sendall(f"GET {p} HTTP/1.1\r\nhost: x\r\nx-a: 10.{k >> 16 & 255}.{k >> 8 & 255}.{k & 255}\r\n\r\n".encode())
                        got = b""
                        while b"\r\n\r\n" not in got:
                            got += s.recv(4096)
                    s.close()
                base.append((cpu(proxy.pid) - before) / (5000 if name != "reg" or n == 1 else 1000) * 1e6)
            print(f"map {name} {count} {binary}: ready {proxy.ready:.2f} s, memory {rss:.0f} MB (peak {memory(proxy.pid, 'VmHWM'):.0f}), "
                  f"look-up {base[1] - base[0]:.1f} us above a plain request of {base[0]:.1f}, load {load()}", flush=True)
            proxy.stop()


def start(folder, binaries):
    cfg = write(f"{folder}/small.cfg", BASE.format(g="") + READY)
    got = {b: [] for b in binaries}
    for _ in range(20):
        for b in binaries:
            wall, used, _code = check_time(b, cfg)
            proxy = Proxy(b, cfg)
            got[b].append((wall, used, proxy.ready, cpu(proxy.pid), memory(proxy.pid)))
            proxy.stop()
    for b in binaries:
        columns = list(zip(*got[b]))
        median = lambda c: percentile(c, .5)
        print(f"start {b}: -c {median(columns[0]) * 1000:.1f} ms ({median(columns[1]) * 1000:.1f} CPU), first answer "
              f"{median(columns[2]) * 1000:.1f} ms ({median(columns[3]) * 1000:.1f} CPU), memory {median(columns[4]):.1f} MB, load {load()}")


if __name__ == "__main__":
    row, rest = sys.argv[1], sys.argv[2:]
    if row == "certs":
        certs(int(rest[0]), rest[1], rest[2:])
    elif row == "ca":
        authorities(rest[0], int(rest[1]), rest[2], rest[3:])
    elif row == "reload":
        reload(rest[0], int(rest[1]), rest[2], rest[3], rest[4:])
    elif row == "logfwd":
        logfwd(rest[0], rest[1:])
    elif row == "tokens":
        tokens(rest)
    elif row == "templates":
        templates(rest[0], rest[1:])
    elif row == "maps":
        maps(int(rest[0]), rest[1], rest[2:])
    elif row == "start":
        start(rest[0], rest[1:])
