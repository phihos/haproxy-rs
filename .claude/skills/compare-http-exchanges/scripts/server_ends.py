#!/usr/bin/env python3
"""server_ends.py [name-part...]: how the connection to a server ends, on both proxies: with a reset, a FIN, or both,
behind how many bytes, with a `close_notify` over TLS, behind which frames to a server of HTTP/2 - without and with
`option nolinger` in the backend. Each end (timeouts, aborts, early and complete responses, tunnels, mode tcp, kept
connections, the CLI, a soft stop) is run against an HTTP/1, a TLS and an HTTP/2 server of a script.

The reference itself gives these differently from run to run: `S2s1` or `S2S1s1` for an HTTP/2 server whose response
came in one read or two, `101 --` or `101 cD` of "tunnel server shuts", `B` for `2` in a socket's events, and most ends
of "tcp response ..." and "tcp server not reading".

SHOW=1 prints the whole table, else the lines which differ. OURS=, WORKERS=, SERVERS=h1,tls,h2,h2tls,unix,socks4,fcgi, OPTS=0,1. A unix socket, a server behind a SOCKS4 proxy
and a FastCGI application are not in the default set; the latter has no rows of tunnels and of mode tcp."""
import itertools, os, re, select, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
HERE = tempfile.mkdtemp(prefix="server-ends-")
RESET = b"\1\0\0\0\0\0\0\0"

def certificate():
    pem = os.path.join(HERE, "s.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=a", "-keyout",
                    pem + ".key", "-out", pem + ".crt"], check=True, capture_output=True)
    open(pem, "w").write(open(pem + ".crt").read() + open(pem + ".key").read())
    return pem

PEM = certificate()

# Below the ephemeral ports and handed out in turn, as timeline.py does.
NEXT_PORT = itertools.count(10000 + int.from_bytes(os.urandom(4), "big") % 22000)

def free_port():
    while True:
        p = 10000 + (next(NEXT_PORT) - 10000) % 22000
        with socket.socket() as s:
            try: s.bind(("127.0.0.1", p))
            except OSError: continue
        return p

def ended(sock):
    """What followed the end of the data which recv() has told of."""
    p = select.poll(); p.register(sock, select.POLLERR)
    p.poll(300)
    return "fin+rst" if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) else "fin"

class Server:
    """`reply` is a list of steps once the request's head (mode tcp: the first bytes) is here: bytes to send, a float to
    sleep, "shut", "stall" (read nothing for that long). Everything else is read until the connection ends."""
    def __init__(self, kind, case):
        self.kind, self.case = kind, case
        unix = kind == "unix"
        self.s = socket.socket(socket.AF_UNIX if unix else socket.AF_INET)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.s.bind(os.path.join(HERE, "s%d" % next(NEXT_PORT)) if unix else ("127.0.0.1", 0)); self.s.listen(64)
        self.port = self.s.getsockname() if unix else self.s.getsockname()[1]
        self.seen = {}; self.threads = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        n = 0
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            n += 1
            self.seen[n] = []
            t = threading.Thread(target=self.handle, args=(c, self.seen[n]), daemon=True)
            self.threads.append(t); t.start()

    def handle(self, c, seen):
        c.settimeout(9)
        got = 0
        tls = None
        def send(data):
            if tls:
                tls[0].write(data); c.sendall(tls[2].read())
            else: c.sendall(data)
        notified = []
        def recv():
            """Data, or b"" at the end of the connection."""
            while True:
                if not tls: return c.recv(65536)
                # What came with the handshake is here already.
                out = b""
                try:
                    while not notified:
                        piece = tls[0].read(65536)
                        if not piece: raise ssl.SSLZeroReturnError
                        out += piece
                except ssl.SSLWantReadError: pass
                except ssl.SSLZeroReturnError:
                    notified.append(1); seen.append("close_notify")
                if out: return out
                d = c.recv(65536)
                if not d: return b""
                tls[1].write(d)
        try:
            if self.kind in ("tls", "h2tls") and self.case.get("handshake"):
                c.recv(65536)
                if self.case["handshake"] == "garbage": c.sendall(b"junk\r\n\r\n")
                if self.case["handshake"] == "alert": c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                while c.recv(65536): pass
            elif self.kind in ("tls", "h2tls"):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(PEM)
                if self.kind == "h2tls": ctx.set_alpn_protocols(["h2"])
                inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                obj = ctx.wrap_bio(inc, out, server_side=True)
                while True:
                    try: obj.do_handshake(); break
                    except ssl.SSLWantReadError:
                        c.sendall(out.read())
                        d = c.recv(65536)
                        if not d: raise EOFError
                        inc.write(d)
                c.sendall(out.read())
                tls = (obj, inc, out)
            if self.kind == "socks4":
                # The request, which no user name lengthens, is granted.
                asked = b""
                while len(asked) < 9:
                    d = c.recv(9 - len(asked))
                    if not d: raise EOFError
                    asked += d
                c.sendall(b"\0\x5a" + bytes(6))
            if self.kind == "fcgi":
                self.fcgi(c, seen)
            elif self.kind.startswith("h2"):
                self.h2(send, recv, seen)
            else:
                self.h1(c, send, recv, seen)
            seen.append(ended(c))
        except ConnectionResetError: seen.append("reset")
        except BrokenPipeError: seen.append("broken-pipe")
        except socket.timeout: seen.append("open")
        except EOFError: seen.append("handshake-" + ended(c))
        except OSError as e: seen.append(type(e).__name__)
        finally:
            c.close()

    def h1(self, c, send, recv, seen):
        buf = b""; total = 0
        mark = b"\r\n\r\n" if self.case.get("mode", "http") == "http" else b""
        while True:
            d = recv()
            if not d: seen.append("got %s" % size(total)); return
            buf += d; total += len(d)
            if mark in buf: break
        for step in self.case.get("reply", []):
            if isinstance(step, float): time.sleep(step)
            elif step == "shut": c.shutdown(socket.SHUT_WR)
            # ("stall",): nothing is read for as long as the sleep which follows.
            elif isinstance(step, tuple): pass
            elif step == "again":
                # A second request on the same connection.
                buf = buf.split(mark, 1)[1]
                while mark not in buf:
                    d = recv()
                    if not d: seen.append("got %s" % size(total)); return
                    buf += d; total += len(d)
                seen.append("second")
            else:
                send(step)
        try:
            while True:
                d = recv()
                if not d: break
                total += len(d)
        finally:
            seen.append("got %s" % size(total))

    def fcgi(self, c, seen):
        buf, body, ended = b"", 0, False
        def record(kind, rid, data):
            c.sendall(struct.pack("!BBHHBB", 1, kind, rid, len(data), 0, 0) + data)
        def take():
            """The next record as (type, id, content), or None at the end of the connection."""
            nonlocal buf
            while len(buf) < 8 or len(buf) < 8 + int.from_bytes(buf[4:6], "big") + buf[6]:
                d = c.recv(65536)
                if not d: return None
                buf += d
            kind, rid, n, pad = buf[1], int.from_bytes(buf[2:4], "big"), int.from_bytes(buf[4:6], "big"), buf[6]
            content, buf = buf[8:8 + n], buf[8 + n + pad:]
            return kind, rid, content
        try:
            stall = any(isinstance(s, tuple) for s in self.case.get("reply", []))
            while True:
                got = take()
                if got is None: return
                if got[0] == 1: seen.append("begin")
                if got[0] == 2: seen.append("abort")
                # The request is answered once its parameters are through.
                if got[0] == 4 and not got[2]:
                    rid = got[1]
                    for step in self.case.get("reply", []):
                        if isinstance(step, float): time.sleep(step)
                        elif step == "shut": return
                        elif isinstance(step, bytes):
                            head, _, data = step.partition(b"\r\n\r\n")
                            if not head.startswith(b"HTTP/"): record(6, rid, step); continue
                            lines = head.split(b"\r\n")
                            out = b"Status: " + lines[0].split()[1] + b"\r\n"
                            out += b"".join(l + b"\r\n" for l in lines[1:]) + b"\r\n" + data
                            for at in range(0, len(out), 32768): record(6, rid, out[at:at + 32768])
                            length = re.search(rb"Content-Length: (\d+)", head)
                            if length and len(data) == int(length.group(1)):
                                record(6, rid, b""); record(3, rid, bytes(8))
                    if stall: time.sleep(2.5)
                if got[0] == 5: body += len(got[2])
        finally:
            seen.append("stdin %s" % size(body))

    def h2(self, send, recv, seen):
        buf = b""
        def take(n):
            nonlocal buf
            while len(buf) < n:
                d = recv()
                if not d: return None
                buf += d
            out, buf = buf[:n], buf[n:]
            return out
        def frame(kind, flags, sid, body=b""):
            send(len(body).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + body)
        data = 0
        stall = next((s for s in self.case.get("reply", []) if isinstance(s, tuple)), None)
        try:
            if take(24) is None: return
            frame(4, 0, 0, struct.pack(">HI", 4, 1 << 20))
            replied = set()
            while True:
                head = take(9)
                if head is None: return
                n, kind, flags, sid = int.from_bytes(head[:3], "big"), head[3], head[4], int.from_bytes(head[5:], "big")
                body = take(n)
                if body is None: return
                if kind == 4 and not flags & 1: frame(4, 1, 0)
                elif kind == 6 and not flags & 1: frame(6, 1, 0, body)
                elif kind == 0:
                    data += n
                    if n and not stall:
                        frame(8, 0, 0, n.to_bytes(4, "big")); frame(8, 0, sid, n.to_bytes(4, "big"))
                    if flags & 1: seen.append("es")
                elif kind == 3: seen.append("RST(%d)" % int.from_bytes(body, "big"))
                elif kind == 7: seen.append("GOAWAY(%d)" % int.from_bytes(body[4:8], "big"))
                elif kind == 1:
                    seen.append("HEADERS%s" % (" es" if flags & 1 else ""))
                    steps = list(self.case.get("reply", []))
                    if "again" in steps:
                        at = steps.index("again")
                        steps = steps[:at] if not replied else steps[at + 1:]
                    replied.add(sid)
                    for step in steps:
                        if isinstance(step, float): time.sleep(step)
                        elif isinstance(step, bytes): h2_reply(frame, sid, step)
                        elif step == "shut": return
        finally:
            seen.append("data %s" % size(data))

def h2_reply(frame, sid, step):
    """The response of HTTP/1 in `step` as frames: its status, a `content-length`, the body, the end if it is whole."""
    head, _, body = step.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/"):
        frame(0, 0, sid, step); return
    status = head.split()[1]
    block = b"\x08\x03" + status
    length = re.search(rb"Content-Length: (\d+)", head)
    if length: block += b"\x0f\x0d" + bytes([len(length.group(1))]) + length.group(1)
    whole = length is not None and len(body) == int(length.group(1))
    frame(1, 4 | (1 if whole and not body else 0), sid, block)
    if body: frame(0, 1 if whole else 0, sid, body)

def size(n):
    return str(n) if n < 4096 else ">4k"

def config(case, kind, opt, port, sport, stats):
    server = {"h1": "", "tls": "ssl verify none", "h2": "proto h2", "h2tls": "ssl verify none alpn h2",
              "unix": "", "socks4": "", "fcgi": "proto fcgi"}[kind]
    address = "unix@%s" % sport if kind == "unix" else "127.0.0.1:%d" % sport
    app = ""
    if kind == "socks4":
        # The server's address is never met: the proxy is the script.
        address, server = "127.0.0.2:80", "socks4 127.0.0.1:%d" % sport
    mode = case.get("mode", "http")
    return """global
    nbthread 1
    stats socket ipv4@127.0.0.1:%d level admin
    stats timeout 5s
    log stdout format raw local0
defaults
    log global
    log-format "%%ST %%ts %%B %%U te=%%[term_events]"
    mode %s
    timeout client %s
    timeout server %s
    timeout connect 2s
    %s
frontend fe
    bind 127.0.0.1:%d %s
    default_backend li
backend li
    %s
    %s
    server s1 %s %s %s
%s""" % (stats, mode, case.get("tc", "900ms"), case.get("ts", "900ms"), case.get("defaults", ""), port,
       "proto h2" if case.get("h2client") else "", "option nolinger" if opt else "",
       case.get("rules", "") + ("\n    use-fcgi-app a" if kind == "fcgi" else ""), address, server,
       case.get("server", ""), "fcgi-app a\n    docroot /r\n" if kind == "fcgi" else "")

def run(binary, case, kind, opt):
    server = Server(kind, case)
    fe, stats = free_port(), free_port()
    f = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False, dir=HERE)
    f.write(config(case, kind, opt, fe, server.port, stats)); f.close()
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    clients = []
    client = []
    try:
        def connect():
            for _ in range(250):
                try:
                    s = socket.socket()
                    if case.get("noread"): s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    s.settimeout(2); s.connect(("127.0.0.1", fe))
                    clients.append(s)
                    return s
                except OSError:
                    s.close()
                    if proc.poll() is not None: raise RuntimeError(proc.stdout.read().decode()[-300:])
                    time.sleep(0.02)
            raise RuntimeError("no listener")
        c = connect()
        got = [b""]
        def reader(s):
            try:
                while True:
                    d = s.recv(65536)
                    if not d: break
                    got[0] += d
            except OSError: pass
        if not case.get("noread"):
            threading.Thread(target=reader, args=(c,), daemon=True).start()
        for step in case["send"]:
            try:
                if isinstance(step, float): time.sleep(step)
                elif step == "SHUT": c.shutdown(socket.SHUT_WR)
                elif step in ("CLOSE", "RESET"):
                    if step == "RESET": c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
                    c.shutdown(socket.SHUT_RD) if step == "CLOSE" else None
                    c.close()
                elif step == "NEW":
                    c = connect(); threading.Thread(target=reader, args=(c,), daemon=True).start()
                elif step == "USR1": proc.send_signal(signal.SIGUSR1)
                elif isinstance(step, tuple):
                    q = socket.create_connection(("127.0.0.1", stats), timeout=2)
                    q.sendall(step[1].encode() + b"\n")
                    while q.recv(65536): pass
                    q.close()
                else: c.sendall(step)
            except OSError:
                client.append("send-failed")
        time.sleep(case.get("wait", 1.6))
    except (RuntimeError, OSError) as e:
        client.append(repr(e))
    finally:
        for t in server.threads:
            t.join(timeout=0.5)
        seen = {n: list(v) for n, v in server.seen.items()}
        proc.kill()
        logged = [l for l in proc.communicate()[0].decode(errors="replace").splitlines() if re.match(r"(\d{3}|-1) ", l)]
        server.s.close()
        for s in clients: s.close()
        os.unlink(f.name)
    # What a connection sees once the proxy is killed is not its doing.
    out = []
    for n, v in sorted(seen.items()):
        if not v or v[-1] not in ("fin", "fin+rst", "reset", "broken-pipe", "open", "handshake-fin", "handshake-fin+rst"):
            v = v + ["kept"]
        out.append("c%d[%s]" % (n, " ".join(v)))
    return " ".join(client + out + ["log[%s]" % l for l in logged]) or "no connection"

def request(method=b"POST", head=b"Content-Length: 40\r\n", body=b"0123456789"):
    return method + b" /u HTTP/1.1\r\nHost: a\r\n" + head + b"\r\n" + body

GET = b"GET /g HTTP/1.1\r\nHost: a\r\n\r\n"
PUT = request()
CHUNK = request(b"PUT", b"Transfer-Encoding: chunked\r\n", b"a\r\n0123456789\r\n")
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
PART = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"
UNTIL_CLOSE = b"HTTP/1.1 200 OK\r\n\r\nabc"
SAYS_CLOSE = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
NO = b"HTTP/1.1 413 Big\r\nContent-Length: 2\r\n\r\nno"
NO_CLOSE = b"HTTP/1.1 413 Big\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
UPGRADE = request(b"GET", b"Connection: upgrade\r\nUpgrade: x\r\n", b"")
CONNECT = b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n"
OK_TUNNEL = b"HTTP/1.1 200 OK\r\n\r\n"
# `:method: CONNECT`, `:authority: a:443`.
H2CONNECT = b"\x02\x07CONNECT\x01\x05a:443"
SWITCH = b"HTTP/1.1 101 Switch\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n"
BIG = b"HTTP/1.1 200 OK\r\nContent-Length: 4000000\r\n\r\n" + b"x" * 4000000
HUGE = request(head=b"Content-Length: 8000000\r\n", body=b"x" * 8000000)
H2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes.fromhex("000000040000000000")
def h2frame(kind, flags, sid, body=b""):
    return len(body).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + body
H2POST = H2 + h2frame(1, 4, 1, bytes.fromhex("838684410161")) + h2frame(0, 0, 1, b"0123456789")
H2GET = H2 + h2frame(1, 5, 1, bytes.fromhex("828684410161"))
CLI = lambda command: ("cli", command)
TCP = {"mode": "tcp"}

CASES = [
    # the client, within the request
    dict(name="ctimeout in body", send=[PUT]),
    dict(name="ctimeout in chunk", send=[CHUNK]),
    dict(name="client shut in body", send=[PUT, 0.3, "SHUT"]),
    dict(name="client close in body", send=[PUT, 0.3, "CLOSE"]),
    dict(name="client reset in body", send=[PUT, 0.3, "RESET"]),
    dict(name="client shut in body abortonclose", rules="option abortonclose", send=[PUT, 0.3, "SHUT"]),
    dict(name="bad chunk", send=[CHUNK, 0.3, b"zz\r\n"]),
    # the client, waiting for the response
    dict(name="client shut waiting", send=[GET, 0.3, "SHUT"]),
    dict(name="client close waiting", send=[GET, 0.3, "CLOSE"]),
    dict(name="client reset waiting", send=[GET, 0.3, "RESET"]),
    dict(name="client shut waiting abortonclose", rules="option abortonclose", send=[GET, 0.3, "SHUT"]),
    dict(name="client shut waiting keep-on", rules="no option abortonclose", send=[GET, 0.3, "SHUT"]),
    # the server is late or wrong
    dict(name="stimeout no response", send=[GET]),
    dict(name="stimeout in request body", tc="3s", send=[PUT]),
    dict(name="stimeout in response", reply=[PART], send=[GET]),
    dict(name="stimeout not reading", reply=[("stall",), 2.5], send=[HUGE], tc="4s", wait=2.5),
    dict(name="garbage", reply=[b"junk\r\n\r\n"], send=[GET]),
    dict(name="garbage in body", reply=[b"junk\r\n\r\n"], send=[PUT]),
    dict(name="server shut before response", reply=["shut"], send=[GET]),
    dict(name="server shut in response", reply=[PART, "shut"], send=[GET]),
    dict(name="server shut in body", reply=["shut"], send=[PUT]),
    dict(name="response deny", rules="http-response deny", reply=[OK], send=[GET]),
    dict(name="response return", rules="http-response return status 201", reply=[OK], send=[GET]),
    dict(name="response deny in part", rules="http-response deny", reply=[PART], send=[GET]),
    dict(name="retry on timeout", rules="retry-on response-timeout\n    retries 1", send=[GET], wait=2.4),
    dict(name="retry on 413", rules="retry-on 404\n    retries 1", reply=[b"HTTP/1.1 404 no\r\nContent-Length: 0\r\n\r\n"], send=[GET]),
    # the response is through or under way
    dict(name="response whole", reply=[OK], send=[GET]),
    dict(name="response whole then client closes", reply=[OK], send=[GET, 0.3, "CLOSE"]),
    dict(name="response says close", reply=[SAYS_CLOSE], send=[GET]),
    dict(name="response until close timeout", reply=[UNTIL_CLOSE], send=[GET]),
    dict(name="response until close ends", reply=[UNTIL_CLOSE, "shut"], send=[GET]),
    dict(name="early response", reply=[OK], send=[PUT]),
    dict(name="early response 413", reply=[NO], send=[PUT]),
    dict(name="early response says close", reply=[NO_CLOSE], send=[PUT]),
    dict(name="early response chunk", reply=[OK], send=[CHUNK]),
    dict(name="early response then the rest", reply=[OK], send=[PUT, 0.3, b"x" * 30]),
    dict(name="early response then client closes", reply=[OK], send=[PUT, 0.3, "CLOSE"]),
    dict(name="early response in part", reply=[PART], send=[PUT]),
    dict(name="client closes in response", reply=[PART], send=[GET, 0.3, "CLOSE"]),
    dict(name="client resets in response", reply=[PART], send=[GET, 0.3, "RESET"]),
    dict(name="client does not read", reply=[BIG], send=[GET], noread=True, wait=2.5),
    dict(name="server-close whole", rules="option http-server-close", reply=[OK], send=[GET]),
    dict(name="httpclose whole", rules="option httpclose", reply=[OK], send=[GET]),
    dict(name="server-close early", rules="option http-server-close", reply=[OK], send=[PUT]),
    # CLI and stop
    dict(name="shutdown sessions", send=[GET, 0.3, CLI("shutdown sessions server li/s1")]),
    dict(name="shutdown sessions in body", send=[PUT, 0.3, CLI("shutdown sessions server li/s1")]),
    dict(name="server maint shutdown-sessions", server="on-marked-down shutdown-sessions",
         send=[PUT, 0.3, CLI("set server li/s1 health down")]),
    # kept connections
    dict(name="kept reuse never", rules="http-reuse never", reply=[OK], send=[GET, 0.3, "CLOSE"]),
    dict(name="kept idle purged", rules="http-reuse always", server="pool-purge-delay 300ms", reply=[OK], send=[GET], ts="4s"),
    dict(name="kept idle timeout", rules="http-reuse always", reply=[OK], send=[GET], wait=2.6),
    dict(name="kept not pooled", rules="http-reuse always", server="pool-max-conn 0", reply=[OK], send=[GET, 0.3, "CLOSE"]),
    dict(name="kept maint", rules="http-reuse always", reply=[OK], send=[GET, 0.3, CLI("set server li/s1 state maint")], ts="4s"),
    dict(name="kept soft stop", rules="http-reuse always", reply=[OK], send=[GET, 0.3, "USR1"], ts="4s"),
    dict(name="kept then ctimeout", rules="http-reuse always", reply=[OK, "again"], send=[GET, 0.3, PUT]),
    dict(name="kept then stimeout", rules="http-reuse always", reply=[OK, "again"], send=[GET, 0.3, GET]),
    dict(name="kept then other client", rules="http-reuse always", reply=[OK, "again"], send=[GET, 0.3, "CLOSE", "NEW", GET]),
    dict(name="kept then client aborts", rules="http-reuse always", reply=[OK, "again"], send=[GET, 0.3, PUT, 0.2, "CLOSE"]),
    dict(name="kept then server shuts", rules="http-reuse always", reply=[OK, "again", "shut"], send=[GET, 0.3, GET]),
    # tunnels
    dict(name="tunnel client closes", reply=[SWITCH], send=[UPGRADE, 0.3, "CLOSE"]),
    dict(name="tunnel client shuts", reply=[SWITCH], send=[UPGRADE, 0.3, "SHUT"]),
    dict(name="tunnel client resets", reply=[SWITCH], send=[UPGRADE, 0.3, "RESET"]),
    dict(name="tunnel idle", reply=[SWITCH], send=[UPGRADE]),
    dict(name="tunnel timeout", rules="timeout tunnel 500ms", reply=[SWITCH], send=[UPGRADE], tc="3s", ts="3s"),
    dict(name="tunnel connect client shuts", reply=[OK_TUNNEL], send=[CONNECT, 0.3, "SHUT"]),
    dict(name="tunnel connect client shuts server answers", reply=[SWITCH, 0.6, b"later"], send=[UPGRADE, 0.3, "SHUT"]),
    dict(name="h2 connect client ends", h2client=True, reply=[OK_TUNNEL, 0.8, b"later"],
         send=[H2 + h2frame(1, 4, 1, H2CONNECT), 0.3, h2frame(0, 1, 1, b"bye")]),
    dict(name="client shuts, server answers later", reply=[0.6, OK], send=[GET, 0.3, "SHUT"]),
    dict(name="client shuts in body, server answers later", reply=[0.6, OK], send=[PUT, 0.3, "SHUT"]),
    dict(name="keep-on: client shuts, server answers later", rules="no option abortonclose", reply=[0.6, OK],
         send=[GET, 0.3, "SHUT"]),
    dict(name="keep-on: client shuts, server answers in part", rules="no option abortonclose", reply=[0.6, PART],
         send=[GET, 0.3, "SHUT"]),
    dict(name="keep-on: client shuts in body, answers later", rules="no option abortonclose", reply=[0.6, OK],
         send=[PUT, 0.3, "SHUT"]),
    dict(name="handshake stalls", handshake="stall", send=[GET], wait=2.8),
    dict(name="handshake garbage", handshake="garbage", send=[GET]),
    dict(name="handshake alert", handshake="alert", send=[GET]),
    dict(name="handshake stalls with alpn", handshake="stall", server="alpn h2,http/1.1", send=[GET], wait=2.8),
    dict(name="handshake garbage with alpn", handshake="garbage", server="alpn h2,http/1.1", send=[GET]),
    dict(name="handshake alert with sni", handshake="alert", server="sni str(a)", send=[GET]),
    dict(name="handshake stalls, client leaves", handshake="stall", send=[GET, 0.5, "CLOSE"]),
    dict(name="handshake stalls, client resets", handshake="stall", rules="option abortonclose",
         send=[GET, 0.5, "RESET"]),
    dict(name="handshake name refused", server="verify required ca-file %s.crt verifyhost nobody" % PEM, send=[GET]),
    dict(name="handshake certificate unknown", server="verify required ca-file @system-ca", send=[GET]),
    dict(name="tunnel server shuts", reply=[SWITCH, "shut"], send=[UPGRADE]),
    # a client of HTTP/2
    dict(name="h2 client resets stream", h2client=True, send=[H2POST, 0.3, h2frame(3, 0, 1, (8).to_bytes(4, "big"))]),
    dict(name="h2 client closes", h2client=True, send=[H2POST, 0.3, "CLOSE"]),
    dict(name="h2 client timeout in body", h2client=True, send=[H2POST]),
    dict(name="h2 early response", h2client=True, reply=[OK], send=[H2POST]),
    dict(name="h2 stimeout", h2client=True, send=[H2GET]),
    # mode tcp
    dict(TCP, name="tcp client closes", send=[b"hi", 0.3, "CLOSE"]),
    dict(TCP, name="tcp client shuts", send=[b"hi", 0.3, "SHUT"]),
    dict(TCP, name="tcp client resets", send=[b"hi", 0.3, "RESET"]),
    dict(TCP, name="tcp client timeout", tc="600ms", ts="3s", send=[b"hi"]),
    dict(TCP, name="tcp server timeout", tc="3s", ts="600ms", send=[b"hi"]),
    dict(TCP, name="tcp both timeouts", send=[b"hi"]),
    dict(TCP, name="tcp server shuts", reply=[b"yo", "shut"], send=[b"hi"]),
    dict(TCP, name="tcp server shuts then client closes", reply=[b"yo", "shut"], send=[b"hi", 0.3, "CLOSE"]),
    dict(TCP, name="tcp client shuts then server shuts", reply=[0.5, "shut"], send=[b"hi", "SHUT"]),
    dict(TCP, name="tcp client-fin", defaults="timeout client-fin 300ms", reply=[b"yo", "shut"], send=[b"hi"], tc="3s", ts="3s"),
    dict(TCP, name="tcp server-fin", defaults="timeout server-fin 300ms", send=[b"hi", 0.3, "SHUT"], tc="3s", ts="3s"),
    dict(TCP, name="tcp response close", rules="tcp-response content close", reply=[b"yo"], send=[b"hi"]),
    dict(TCP, name="tcp response reject", rules="tcp-response content reject", reply=[b"yo"], send=[b"hi"]),
    dict(TCP, name="tcp shutdown sessions", send=[b"hi", 0.3, CLI("shutdown sessions server li/s1")]),
    dict(TCP, name="tcp client does not read", reply=[b"y" * 4000000], send=[b"hi"], noread=True, wait=2.5),
    dict(TCP, name="tcp server not reading", reply=[("stall",), 2.5], send=[b"x" * 8000000], tc="4s", wait=2.5),
    dict(TCP, name="tcp soft stop hard", defaults="", send=[b"hi", 0.3, CLI("shutdown sessions server li/s1")]),
]

def main():
    words = sys.argv[1:]
    servers = os.environ.get("SERVERS", "h1,tls,h2").split(",")
    opts = [int(o) for o in os.environ.get("OPTS", "0,1").split(",")]
    jobs = [(c, kind, opt) for c in CASES for kind in servers for opt in opts
            if (not words or any(w in c["name"] for w in words))
            and not (c.get("mode") == "tcp" and (kind.startswith("h2") or kind == "fcgi"))
            and not (kind == "fcgi" and ("tunnel" in c["name"] or "connect" in c["name"]))
            and not ("handshake" in c and kind not in ("tls", "h2tls"))]
    def both(job):
        with ThreadPoolExecutor(2) as p:
            r = p.submit(run, REF, *job)
            o = p.submit(run, OURS, *job)
            return job, r.result(), o.result()
    differ = 0
    with ThreadPoolExecutor(int(os.environ.get("WORKERS", 6))) as pool:
        for (case, kind, opt), r, o in pool.map(both, jobs):
            differ += r != o
            if r != o or os.environ.get("SHOW"):
                print("%-50s %-5s %s ref  %s" % (case["name"], kind, "nolinger" if opt else "-       ", r))
                if r != o: print("%-50s %-5s %s ours %s" % ("", "", "        ", o))
    shutil.rmtree(HERE)
    print(differ, "of", len(jobs), "differ")

main()
