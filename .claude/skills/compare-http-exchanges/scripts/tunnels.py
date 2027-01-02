#!/usr/bin/env python3
"""Cost of what is passed on and not understood: `mode tcp`, routing by SNI and WebSockets, small exchanges.

    tunnels.py LABEL=BINARY... [--rows tcp,tls,tlss,new,sni,sni2,ws1,ws2] [--threads 1,4] [--rounds 3] [--secs 1.5]
               [--conns 1,100] [--rate 8000] [--cpus 0/1/2] [--strace]
    tunnels.py LABEL=BINARY... --idle 2000        kB of VmRSS a connection: idle, and after a burst each way
                                                  (DHAT=FILE: under dhat, one row and binary; dhat_live.py FILE N)
                                                  Rows only asked for by name: h2s (a WebSocket of HTTP/1 to a
                                                  server of HTTP/2, which the reference in front of the echo plays; to
                                                  one of HTTP/3 the reference has none), flt (`mode tcp` with a filter), splice, sendproxy.
    tunnels.py LABEL=BINARY... --leave 15         clients and servers which leave at any time: descriptors and VmRSS

The binaries take turns row by row, so that the load of the machine hits them alike: give a copy of one build as twin
and the reference as C. The proxy runs on the first cores of --cpus (all with more than one thread), the echoing server
on the second, the load on the third. An exchange is 100 bytes each way. With one connection the load waits for the echo
and sends again; with more it sends at --rate (new connections at an eighth of it). Figures: p50 and p99 of the exchange
in microseconds, as the load sees them (the load is Python: compare, do not quote), and the CPU of the proxy in
microseconds an exchange (a connection for `new` and `sni`), medians of the rounds. `lost` counts exchanges and
connections which did not come back: a figure with any is void, and says so. --strace prints the system calls an
exchange instead of times. The default rows with one round and one thread take about a minute for one binary."""
import argparse, base64, hashlib, os, random, resource, select, selectors, signal, socket, ssl, statistics, struct
import subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
CERT = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/reg-tests/ssl/certs/common.pem"
PAYLOAD = b"x" * 99 + b"\n"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def client_context(alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


def hello():
    """A ClientHello which names a server."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = client_context().wrap_bio(incoming, outgoing, server_hostname="one.example.com")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


# ---------------------------------------------------------------- the server: echoes, answers an Upgrade

def serve(port, tls_port):
    sel = selectors.DefaultSelector()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT)
    for p, tls in ((port, False), (tls_port, True)):
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", p))
        ls.listen(4096)
        ls.setblocking(False)
        sel.register(ls, selectors.EVENT_READ, ("listen", tls))

    def drop(s):
        try:
            sel.unregister(s)
        except (KeyError, ValueError):
            pass
        s.close()

    def flush(s, st):
        try:
            while st["out"]:
                n = s.send(st["out"])
                del st["out"][:n]
        except (BlockingIOError, ssl.SSLWantWriteError, ssl.SSLWantReadError):
            pass
        except OSError:
            drop(s)
            return
        want = selectors.EVENT_READ if len(st["out"]) < 1 << 20 else 0
        want |= selectors.EVENT_WRITE if st["out"] else 0
        if s.fileno() >= 0:
            sel.modify(s, want, st)

    while True:
        for key, events in sel.select():
            s, st = key.fileobj, key.data
            if isinstance(st, tuple):
                try:
                    c, _ = s.accept()
                except OSError:
                    continue
                c.setblocking(False)
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if st[1]:
                    try:
                        c = ctx.wrap_socket(c, server_side=True, do_handshake_on_connect=False)
                    except OSError:  # reset already
                        c.close()
                        continue
                sel.register(c, selectors.EVENT_READ, {"out": bytearray(), "head": True, "in": b"", "shake": st[1]})
                continue
            if s.fileno() < 0:
                continue
            if st["shake"]:
                try:
                    s.do_handshake()
                    st["shake"] = False
                    sel.modify(s, selectors.EVENT_READ, st)
                except ssl.SSLWantReadError:
                    sel.modify(s, selectors.EVENT_READ, st)
                    continue
                except ssl.SSLWantWriteError:
                    sel.modify(s, selectors.EVENT_WRITE, st)
                    continue
                except OSError:
                    drop(s)
                    continue
            if events & selectors.EVENT_READ:
                try:
                    part = s.recv(65536)
                    while part and isinstance(s, ssl.SSLSocket) and s.pending():
                        part += s.recv(s.pending())
                except (BlockingIOError, ssl.SSLWantReadError):
                    part = None
                except OSError:
                    part = b""
                if part == b"":
                    drop(s)
                    continue
                if part:
                    if st["head"]:
                        st["in"] += part
                        if st["in"].startswith(b"GET ") or b"GET ".startswith(st["in"]):
                            end = st["in"].find(b"\r\n\r\n")
                            if end < 0:
                                continue
                            key_value = b""
                            for line in st["in"][:end].split(b"\r\n"):
                                name, _, value = line.partition(b":")
                                if name.lower() == b"sec-websocket-key":
                                    key_value = value.strip()
                            accept = base64.b64encode(hashlib.sha1(key_value + GUID).digest())
                            st["out"] += (b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n"
                                          b"upgrade: websocket\r\nsec-websocket-accept: " + accept + b"\r\n\r\n")
                            st["out"] += st["in"][end + 4:]
                        else:
                            st["out"] += st["in"]
                        st["head"], st["in"] = False, b""
                    else:
                        st["out"] += part
            flush(s, st)


# ---------------------------------------------------------------- the client's connections

def frame(ft, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ft, flags]) + struct.pack(">I", sid) + payload


def field(name, value):
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


class Conn:
    """One connection of the load: kind is "raw", "tls", "ws1" or "ws2"."""

    def __init__(self, kind, port):
        self.kind = kind
        s = socket.create_connection(("127.0.0.1", port), 10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if kind == "tls":
            s = client_context().wrap_socket(s, server_hostname="one.example.com")
        self.s, self.got, self.frames, self.unacked = s, 0, b"", 0
        if kind == "ws1":
            s.sendall(b"GET /ws HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n"
                      b"sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                part = s.recv(4096)
                if not part:
                    raise OSError("closed before 101")
                head += part
            if not head.startswith(b"HTTP/1.1 101"):
                raise OSError("no 101: %r" % head[:80])
        elif kind == "ws2":
            block = b"".join(field(*f) for f in (
                (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"http"), (b":path", b"/ws"),
                (b":authority", b"a"), (b"sec-websocket-version", b"13")))
            s.sendall(PREFACE + frame(4, 0, 0, struct.pack(">HI", 4, 1 << 30)) + frame(8, 0, 0, struct.pack(">I", 1 << 30))
                      + frame(1, 4, 1, block))
            self.status = None
            while self.status is None:
                part = s.recv(4096)
                if not part:
                    raise OSError("closed before the answer")
                self.take(part)
        s.setblocking(False)

    def send(self, data=PAYLOAD):
        if self.kind == "ws2":
            data = b"".join(frame(0, 0, 1, data[i:i + 16384]) for i in range(0, len(data), 16384))
        view = memoryview(data)
        while view:
            try:
                view = view[self.s.send(view):]
            except (BlockingIOError, ssl.SSLWantWriteError):
                ready(self.s, select.POLLOUT, 1)

    def take(self, part):
        """The payload bytes in what has arrived."""
        if self.kind != "ws2":
            return len(part)
        buf, n = self.frames + part, 0
        while len(buf) >= 9:
            size = int.from_bytes(buf[:3], "big")
            if len(buf) < 9 + size:
                break
            ft, flags, body = buf[3], buf[4], buf[9:9 + size]
            buf = buf[9 + size:]
            if ft == 0:
                n += size
                self.unacked += size
                if self.unacked > 1 << 20:
                    inc = struct.pack(">I", self.unacked)
                    self.s.send(frame(8, 0, 0, inc) + frame(8, 0, 1, inc))
                    self.unacked = 0
            elif ft == 4 and not flags & 1:
                self.s.send(frame(4, 1, 0))
            elif ft == 6 and not flags & 1:
                self.s.send(frame(6, 1, 0, body))
            elif ft == 1:
                self.status = body
            elif ft in (3, 7):
                raise OSError("reset or goaway")
        self.frames = buf
        return n

    def receive(self):
        """The payload bytes which can be read now; an end is an error."""
        total = 0
        try:
            while True:
                part = self.s.recv(65536)
                if not part:
                    raise OSError("closed")
                total += self.take(part)
                if not (isinstance(self.s, ssl.SSLSocket) and self.s.pending()):
                    return total
        except (BlockingIOError, ssl.SSLWantReadError):
            return total

    def close(self):
        self.s.close()


def ready(s, events, limit):
    """`select` does not take descriptors above 1023."""
    p = select.poll()
    p.register(s, events)
    return p.poll(limit * 1000)


def wait_echo(c, want, limit=5):
    end = time.monotonic() + limit
    got = 0
    while got < want:
        if not ready(c.s, select.POLLIN, max(0, end - time.monotonic())):
            raise OSError("no echo")
        got += c.receive()


# ---------------------------------------------------------------- the loads: (latencies, done, lost)

def standing(conns, secs, rate, count):
    """Exchanges over standing connections; `count` is called when the measured part begins and ends."""
    lat, lost, done = [], 0, 0
    ep = select.epoll()
    by_fd = {}
    for c in conns:
        ep.register(c.s.fileno(), select.EPOLLIN)
        by_fd[c.s.fileno()] = c
        c.sent = []
    for c in conns:  # warm up
        c.send()
        wait_echo(c, len(PAYLOAD))
    count()
    start = now = time.monotonic()
    due, nxt, turn, waiting = 1.0 / rate, start, 0, 0
    closed_loop = len(conns) == 1
    if closed_loop:
        c = conns[0]
        while now < start + secs:
            t = time.monotonic()
            try:
                c.send()
                wait_echo(c, len(PAYLOAD))
            except OSError:
                return lat, done, lost + 1
            now = time.monotonic()
            lat.append(now - t)
            done += 1
        count()
        return lat, done, lost
    while True:
        now = time.monotonic()
        if now < start + secs:
            while nxt <= now:
                c = conns[turn % len(conns)]
                turn += 1
                nxt += due
                if c.s.fileno() < 0:
                    lost += 1
                    continue
                try:
                    c.send()
                    c.sent.append(time.monotonic())
                    waiting += 1
                except OSError:
                    lost += 1
        elif not waiting or now > start + secs + 5:
            break
        timeout = max(0, nxt - time.monotonic()) if now < start + secs else 0.05
        select.select([ep], [], [], timeout)
        for fd, _ in ep.poll(0):
            c = by_fd[fd]
            try:
                c.got += c.receive()
            except OSError:
                ep.unregister(fd)
                lost += len(c.sent)
                waiting -= len(c.sent)
                c.sent = []
                c.close()
                continue
            t = time.monotonic()
            while c.got >= len(PAYLOAD) and c.sent:
                c.got -= len(PAYLOAD)
                lat.append(t - c.sent.pop(0))
                done += 1
                waiting -= 1
    count()
    ep.close()
    return lat, done, lost + waiting


def fresh(port, secs, rate, count, first):
    """Connect, send `first` (a list of pieces, or nothing for PAYLOAD), one exchange, close."""
    lat, lost, done = [], 0, 0

    def one():
        c = Conn("raw", port)
        try:
            if first:
                for i, piece in enumerate(first):
                    if i:
                        time.sleep(0.001)
                    c.send(piece)
                wait_echo(c, sum(map(len, first)))
            c.send()
            wait_echo(c, len(PAYLOAD))
        finally:
            c.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()

    for _ in range(20):
        one()
    count()
    start = nxt = time.monotonic()
    while time.monotonic() < start + secs:
        wait = nxt - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        nxt += 1.0 / rate
        t = time.monotonic()
        try:
            one()
        except OSError:
            lost += 1
            continue
        lat.append(time.monotonic() - t)
        done += 1
    count()
    return lat, done, lost


# ---------------------------------------------------------------- the proxy

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# Rows of --idle which run only where asked for: the kind of the load.
FEW = {"h2s": "ws1", "flt": "raw", "splice": "raw", "sendproxy": "raw"}


class Setup:
    def __init__(self, cpus):
        self.cpus = cpus.split("/")
        self.work = tempfile.mkdtemp(prefix="tunnels-")
        self.fronts = []
        self.server, self.server_tls = free_port(), free_port()
        self.child = subprocess.Popen(["taskset", "-c", self.cpus[1], sys.executable, "-B", os.path.abspath(__file__),
                                       "--serve", str(self.server), str(self.server_tls)])
        for p in (self.server, self.server_tls):
            listens(p)

    def config(self, row, threads):
        ports = {name: free_port() for name in ("plain", "tls", "tlss", "sni", "ws1", "ws2")}
        s, st = "127.0.0.1:%d" % self.server, "127.0.0.1:%d ssl verify none" % self.server_tls
        tcp = ["plain", "tls", "tlss"]
        # valgrind cannot write its file otherwise.
        # Splicing asks for descriptors of pipes too.
        text = ("global\n%s maxconn %d\n nbthread %d\n log stdout format raw local0\n" % (
                    " chroot /\n" if os.environ.get("DHAT") else "", 4000 if row == "splice" else 9000, threads)
                + "defaults\n mode tcp\n timeout client 120s\n timeout server 120s\n timeout connect 5s\n"
                + " timeout tunnel 120s\n")
        binds = {"plain": "", "tls": " ssl crt %s" % CERT, "tlss": "", "ws1": "", "ws2": " proto h2"}
        if os.environ.get("DHAT"):
            binds["tls"] = ""  # under valgrind a bind line with a certificate does not come up
        for name in tcp + ["ws1", "ws2"]:
            text += "listen l%s\n bind 127.0.0.1:%d%s\n server s %s\n" % (
                name, ports[name], binds[name], st if name == "tlss" else s)
            if name.startswith("ws"):
                text += " mode http\n"
            if row == "new" and name == "plain":
                text += " log global\n option tcplog\n"
        for name in [row] if row in FEW else []:
            ports[name] = free_port()
            if name == "h2s":
                far = free_port()
                self.front(far)
                text += "listen lh2s\n mode http\n bind 127.0.0.1:%d\n server s 127.0.0.1:%d proto h2\n" % (
                    ports[name], far)
            else:
                text += "listen l%s\n bind 127.0.0.1:%d\n %s\n server s %s%s\n" % (
                    name, ports[name], {"flt": "filter trace quiet", "splice": "option splice-auto",
                                        "sendproxy": "timeout queue 5s"}[name], s,
                    " send-proxy" if name == "sendproxy" else "")
        text += ("frontend fsni\n bind 127.0.0.1:%d\n tcp-request inspect-delay 5s\n" % ports["sni"]
                 + " tcp-request content accept if { req.ssl_hello_type 1 }\n"
                 + " use_backend bsni if { req.ssl_sni -i one.example.com }\n"
                 + "backend bsni\n server s %s\n" % s)
        path = os.path.join(self.work, "p.cfg")
        open(path, "w").write(text)
        return ports, path

    def front(self, port):
        """The reference as a server of HTTP/2 which passes WebSockets on to the echoing server."""
        path = os.path.join(self.work, "front.cfg")
        open(path, "w").write("global\n maxconn 9000\ndefaults\n mode http\n timeout client 120s\n timeout server 120s\n"
                              " timeout connect 5s\n timeout tunnel 120s\nfrontend f\n bind 127.0.0.1:%d proto h2\n default_backend b\n"
                              "backend b\n server s 127.0.0.1:%d\n" % (port, self.server))
        self.fronts.append(subprocess.Popen(["taskset", "-c", self.cpus[2], os.environ.get("UPSTREAM", "/home/user/upstream/ref")
                                             + "/haproxy", "-db", "-f", path], stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL))
        time.sleep(0.5)

    def start(self, binary, row, threads):
        ports, path = self.config(row, threads)
        cpus = self.cpus[0] if threads == 1 else "0-%d" % (os.cpu_count() - 1)
        err = open(os.path.join(self.work, "err"), "w")
        prefix = ["taskset", "-c", cpus]
        if os.environ.get("DHAT"):
            prefix += ["valgrind", "--tool=dhat", "--num-callers=20", "--dhat-out-file=" + os.environ["DHAT"]]
        p = subprocess.Popen(prefix + [binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=err)
        try:
            listens(ports["ws2"])
        except SystemExit:
            p.kill()
            sys.exit("%s did not start: %s" % (binary, open(os.path.join(self.work, "err")).read()[-1500:]))
        if p.poll() is not None:
            sys.exit("%s did not start: %s" % (binary, open(os.path.join(self.work, "err")).read()))
        return p, ports

    def end(self):
        for child in self.fronts:
            child.kill()
            child.wait()
        self.child.kill()
        self.child.wait()
        for f in os.listdir(self.work):
            os.unlink(os.path.join(self.work, f))
        os.rmdir(self.work)


def listens(port):
    for _ in range(12000 if os.environ.get("DHAT") else 500):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.02)
    sys.exit("nothing listens on %d" % port)


def end(p):
    p.send_signal(signal.SIGKILL)
    p.wait()


def cpu_ns(pid):
    total = 0
    for task in os.listdir("/proc/%d/task" % pid):
        total += int(open("/proc/%d/task/%s/schedstat" % (pid, task)).read().split()[0])
    return total


def status(pid, name):
    for line in open("/proc/%d/status" % pid):
        if line.startswith(name + ":"):
            return int(line.split()[1])


KIND = {"tcp": ("raw", "plain"), "tls": ("tls", "tls"), "tlss": ("raw", "tlss"), "ws1": ("ws1", "ws1"), "ws2": ("ws2", "ws2")}


class Strace:
    def __init__(self, pid, path):
        self.path = path
        self.p = subprocess.Popen(["strace", "-f", "-c", "-o", path, "-p", str(pid)], stderr=subprocess.DEVNULL)
        time.sleep(0.5)

    def end(self, done):
        self.p.send_signal(signal.SIGINT)
        self.p.wait()
        out = []
        for line in open(self.path):
            w = line.split()
            if len(w) >= 5 and w[0][0].isdigit() and w[-1] != "total":
                calls, name = int(w[3]), w[-1]
                errors = int(w[4]) if len(w) == 6 else 0
                if calls / max(done, 1) >= 0.02:
                    out.append((calls / done, name, errors / done))
        return " ".join("%s %.2f%s" % (n, c, "(%.2f failed)" % e if e >= 0.02 else "") for c, n, e in sorted(out, reverse=True))


def measure(setup, binary, row, n, threads, args, hello_bytes):
    p, ports = setup.start(binary, row, threads)
    marks, tracer = [], []

    def count():
        if args.strace and not marks:
            tracer.append(Strace(p.pid, os.path.join(setup.work, "strace")))
        marks.append(cpu_ns(p.pid))

    try:
        if row in ("new", "sni", "sni2"):
            first = None
            if row == "sni":
                first = [hello_bytes]
            elif row == "sni2":
                first = [hello_bytes[:60], hello_bytes[60:]]
            lat, done, lost = fresh(ports["plain" if row == "new" else "sni"], args.secs, args.rate / 8, count, first)
        else:
            kind, port = KIND[row]
            conns = [Conn(kind, ports[port]) for _ in range(n)]
            lat, done, lost = standing(conns, args.secs, args.rate, count)
            for c in conns:
                c.close()
        syscalls = tracer[0].end(done) if tracer else ""
    finally:
        if p.poll() is not None:
            print("  %s ended by itself (%s)" % (binary, p.returncode))
        end(p)
    lat.sort()
    if not lat:
        return None, None, None, lost + 1, syscalls
    return (lat[len(lat) // 2] * 1e6, lat[len(lat) * 99 // 100] * 1e6, (marks[-1] - marks[0]) / done / 1e3, lost, syscalls)


def timings(setup, bins, args):
    hello_bytes = hello()
    rows = []
    for row in args.rows.split(","):
        if row in ("new", "sni", "sni2"):
            rows.append((row, 1))
        else:
            rows += [(row, int(n)) for n in args.conns.split(",")]
    for threads in [int(t) for t in args.threads.split(",")]:
        for row, n in rows:
            got = {label: [] for label, _ in bins}
            for r in range(args.rounds):
                for label, binary in bins[r % len(bins):] + bins[:r % len(bins)]:
                    try:
                        got[label].append(measure(setup, binary, row, n, threads, args, hello_bytes))
                    except OSError as e:
                        print("  %s %s: %s" % (label, row, e), flush=True)
                        got[label].append((None, None, None, 1, ""))
            head = "%-5s %3d conn %d thr" % (row, n, threads)
            if args.strace:
                for label, _ in bins:
                    print("%s %-6s %s%s" % (head, label, got[label][0][4], "  LOST %d" % got[label][0][3] if got[label][0][3] else ""),
                          flush=True)
                continue
            cells = []
            for label, _ in bins:
                lost = sum(g[3] for g in got[label])
                good = [g for g in got[label] if g[0] is not None]
                cell = "%s %4.0f %5.0f %5.1f" % ((label,) + tuple(statistics.median(g[i] for g in good) for i in range(3))) if good \
                    else label + " none"
                cells.append(cell + (" LOST %d (void)" % lost if lost else ""))
            print("%s | %s" % (head, " | ".join(cells)), flush=True)


# ---------------------------------------------------------------- memory

def idle(setup, bins, args):
    n = args.idle
    print("kB a connection with %d of them, one thread: idle | after 64 kB up | after 64 kB down each" % n)
    kinds = [("tcp", "raw", "plain"), ("tls", "tls", "tls"), ("ws1", "ws1", "ws1"), ("ws2", "ws2", "ws2")]
    for name, kind, port in kinds + [(name, kind, name) for name, kind in FEW.items()]:
        if name not in args.rows.split(","):
            continue
        cells = []
        for label, binary in bins:
            p, ports = setup.start(binary, name, 1)
            try:
                time.sleep(0.3)
                base = status(p.pid, "VmRSS")
                conns = []
                for _ in range(n):
                    c = Conn(kind, ports[port])
                    c.send()
                    wait_echo(c, len(PAYLOAD))
                    conns.append(c)
                time.sleep(1)
                figures = [(status(p.pid, "VmRSS") - base) / n]
                burst = b"b" * 65536
                # Up: the server takes it all, the echo is read afterwards. Down is the echo of what was sent.
                for c in conns:
                    c.send(burst)
                    wait_echo(c, len(burst))
                time.sleep(1)
                figures.append((status(p.pid, "VmRSS") - base) / n)
                for c in conns:
                    c.send(burst)
                for c in conns:
                    wait_echo(c, len(burst))
                time.sleep(1)
                figures.append((status(p.pid, "VmRSS") - base) / n)
                cells.append("%s %.1f %.1f %.1f" % ((label,) + tuple(figures)))
                for c in conns:
                    c.close()
            except OSError as e:
                cells.append("%s LOST (%s)" % (label, e))
            finally:
                if os.environ.get("DHAT"):
                    p.send_signal(signal.SIGTERM)  # dhat writes at the end
                    p.wait(90)
                end(p)
        print("%-4s | %s" % (name, " | ".join(cells)), flush=True)


def leave(setup, bins, args):
    """Clients and servers which go at any time. The server closes when it is sent to, so both sides leave."""
    hello_bytes = hello()
    ways = [("raw", "plain"), ("tls", "tls"), ("raw", "tlss"), ("ws1", "ws1"), ("ws2", "ws2"), ("sni", "sni")]
    for label, binary in bins:
        p, ports = setup.start(binary, "new", 1)
        try:
            time.sleep(0.3)
            fds, rss = len(os.listdir("/proc/%d/fd" % p.pid)), status(p.pid, "VmRSS")
            rng = random.Random(1)
            first_rss, total, held = None, 0, []
            start = time.monotonic()
            while time.monotonic() < start + args.leave:
                kind, port = rng.choice(ways)
                stage = rng.randrange(6)
                try:
                    if kind == "sni":
                        c = Conn("raw", ports[port])
                        c.send(hello_bytes[:rng.choice((0, 3, 60, len(hello_bytes)))] or b"\x16")
                    elif stage == 0:
                        c = Conn("raw", ports[port]) if kind != "tls" else None
                        if c is None:
                            s = socket.create_connection(("127.0.0.1", ports[port]))
                            s.send(hello_bytes[:rng.randrange(1, len(hello_bytes))])
                            s.close()
                            total += 1
                            continue
                    else:
                        c = Conn(kind, ports[port])
                        if stage >= 2:
                            c.send(b"y" * rng.choice((1, 100, 20000, 200000)))
                        if stage >= 3:
                            ready(c.s, select.POLLIN, 0.002)
                            c.receive()
                    how = rng.randrange(3)
                    if how == 0:
                        c.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    elif how == 1 and kind == "raw":
                        c.s.shutdown(socket.SHUT_WR)
                        if rng.randrange(2):
                            held.append(c)
                            c = None
                    if c is not None:
                        c.close()
                except OSError:
                    pass
                total += 1
                if len(held) > 50:
                    held.pop(0).close()
                if first_rss is None and time.monotonic() > start + args.leave / 3:
                    first_rss = status(p.pid, "VmRSS")
            for c in held:
                c.close()
            time.sleep(1.5)
            print("%-6s %6d connections, descriptors %d -> %d, VmRSS kB %d, after a third %d, at the end %d" % (
                label, total, fds, len(os.listdir("/proc/%d/fd" % p.pid)), rss, first_rss or 0, status(p.pid, "VmRSS")),
                flush=True)
        finally:
            end(p)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--serve":
        serve(int(sys.argv[2]), int(sys.argv[3]))
        return
    a = argparse.ArgumentParser()
    a.add_argument("bins", nargs="+", metavar="LABEL=BINARY")
    a.add_argument("--rows", default="tcp,tls,tlss,new,sni,sni2,ws1,ws2")
    a.add_argument("--conns", default="1,100")
    a.add_argument("--threads", default="1")
    a.add_argument("--rounds", type=int, default=1)
    a.add_argument("--secs", type=float, default=1.5)
    a.add_argument("--rate", type=int, default=8000)
    a.add_argument("--cpus", default="0/1/2")
    a.add_argument("--strace", action="store_true")
    a.add_argument("--idle", type=int)
    a.add_argument("--leave", type=float)
    args = a.parse_args()
    bins = [tuple(b.split("=", 1)) for b in args.bins]
    for _, binary in bins:
        if not os.access(binary, os.X_OK):
            sys.exit("no such binary: " + binary)
    setup = Setup(args.cpus)
    os.sched_setaffinity(0, {int(args.cpus.split("/")[2])})
    try:
        if args.idle:
            idle(setup, bins, args)
        elif args.leave:
            leave(setup, bins, args)
        else:
            timings(setup, bins, args)
    finally:
        setup.end()


if __name__ == "__main__":
    main()
