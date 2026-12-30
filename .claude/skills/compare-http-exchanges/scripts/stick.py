#!/usr/bin/env python3
"""Random sequences of clients against the reference haproxy and ours, both with
stick tables; after each client the entries are read through a second frontend
of each proxy and compared: connections, sessions, requests, errors, failures,
bytes, glitches and holders, in HTTP/1, HTTP/2 and TCP.

    python3 -B stick.py [seed ...]        # STEPS=40 clients per seed
"""
import json
import os
import random
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

# Not RLIMIT_AS, which the arenas of many threads reserve far more of than they use.
resource.setrlimit(resource.RLIMIT_DATA, (2 << 30, 2 << 30))
threading.stack_size(256 * 1024)
REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))

STORE = ("store conn_cnt,conn_cur,conn_rate(100s),sess_cnt,http_req_cnt,http_err_cnt,"
         "http_fail_cnt,bytes_in_rate(100s),bytes_out_rate(100s),gpc0,gpt0,glitch_cnt")
FETCHES = ["conn_cnt", "conn_cur", "conn_rate", "sess_cnt", "http_req_cnt", "http_err_cnt",
           "http_fail_cnt", "bytes_in_rate", "bytes_out_rate", "gpc0", "gpt0", "glitch_cnt", "trackers"]
TABLES = [("sip", "ipv4(127.0.0.1)"), ("sk", "str(k1)"), ("sk", "str(k2)"), ("stcp", "ipv4(127.0.0.1)"),
          ("sb", "ipv4(127.0.0.1)")]


def config(fe, h2, tcp, probe, server):
    values = " ".join("%%[%s,table_%s(%s)]" % (key, f, t) for t, key in TABLES for f in FETCHES)
    lines = ["""
global
    nbthread 1
    tune.h2.fe.glitches-threshold 0
defaults
    mode http
    timeout client 1s
    timeout server 300ms
    timeout connect 1s
    timeout tarpit 50ms
    timeout http-request 600ms
    timeout http-keep-alive 1s
"""]
    for name, kind in (("sip", "ip"), ("sk", "string len 16"), ("stcp", "ip"), ("sb", "ip")):
        lines.append("backend %s\n    stick-table type %s size 100 %s\n" % (name, kind, STORE))
    lines.append("""
frontend web
    bind 127.0.0.1:{fe}
    bind 127.0.0.1:{h2} proto h2
    tcp-request connection track-sc0 src table sip
    http-request track-sc1 hdr(x-k) table sk if {{ hdr(x-k) -m found }}
    http-request deny if {{ path /deny }}
    http-request tarpit if {{ path /tarpit }}
    http-request redirect location /x if {{ path /redirect }}
    http-request auth if {{ path /auth }}
    http-request return status 404 if {{ path /ret404 }}
    http-request reject if {{ path /reject }}
    http-request silent-drop if {{ path /drop }}
    http-request sc-inc-gpc0(1) if {{ path /inc }}
    http-request sc-set-gpt0(1) hdr(x-v) if {{ path /inc }}
    http-request wait-for-body time 400ms if {{ path /wait }}
    http-response track-sc2 status table sk if {{ path /restrack }}
    use_backend be if !{{ path /dead }}
    default_backend dead

backend be
    http-request track-sc2 src table sb
    option http-server-close
    server s1 127.0.0.1:{server}

backend dead
    server d 127.0.0.1:1

frontend tcpfe
    mode tcp
    bind 127.0.0.1:{tcp}
    tcp-request inspect-delay 200ms
    tcp-request session track-sc1 src table sip if {{ src 127.0.0.1 }}
    tcp-request content track-sc0 src table stcp
    tcp-request content reject if {{ req.payload(0,3) -m str BAD }}
    tcp-request content accept if {{ req.len gt 0 }}
    default_backend tcpbe

backend tcpbe
    mode tcp
    server s1 127.0.0.1:{server}

frontend probe
    bind 127.0.0.1:{probe}
    http-request return status 200 hdr x-t "{values}"
""".format(fe=fe, h2=h2, tcp=tcp, probe=probe, server=server, values=values))
    return "".join(lines)


RESERVED = []


def free_port():
    """A port below those the kernel gives out, kept from other scripts by a name
    of its own until this one ends: haproxy shares ports (SO_REUSEPORT), so two
    runs side by side would answer each other's requests unnoticed."""
    while True:
        port = random.SystemRandom().randrange(20000, 32000)
        name = socket.socket(socket.AF_UNIX)
        try:
            name.bind("\0haproxy-rs-port-%d" % port)
            with socket.socket() as s:
                s.bind(("127.0.0.1", port))
        except OSError:
            name.close()
            continue
        RESERVED.append(name)
        return port


def serve(conn):
    """The server: the path says what it does."""
    buf = b""
    conn.settimeout(3)
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
                if not buf.startswith((b"GET", b"POST", b"HEAD")):
                    conn.sendall(b"pong" * 50)
                    return
            head, buf = buf.split(b"\r\n\r\n", 1)
            path = head.split(b" ")[1]
            length = 0
            for line in head.lower().split(b"\r\n"):
                if line.startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            while len(buf) < length:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
            buf = buf[length:]
            if path == b"/s404":
                conn.sendall(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n")
            elif path == b"/s500":
                conn.sendall(b"HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n")
            elif path == b"/s501":
                conn.sendall(b"HTTP/1.1 501 No\r\nContent-Length: 0\r\n\r\n")
            elif path == b"/sclose":
                return
            elif path == b"/sjunk":
                conn.sendall(b"junk\r\n\r\n")
                return
            elif path == b"/sslow":
                time.sleep(0.5)
                return
            elif path == b"/scut":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                # So that the head is read before the end.
                time.sleep(0.05)
                return
            elif path == b"/big":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"x" * 5000)
            elif path == b"/early":
                conn.sendall(b"HTTP/1.1 103 Early\r\n\r\nHTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except OSError:
        pass
    finally:
        conn.close()


def server():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(256)

    def accept():
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return sock.getsockname()[1]


PATHS = ["/", "/big", "/deny", "/tarpit", "/redirect", "/auth", "/ret404", "/reject", "/inc", "/restrack",
         "/s404", "/s500", "/s501", "/sclose", "/sjunk", "/sslow", "/scut", "/early", "/dead", "/wait", "/drop"]


def h1_request(r):
    path = r.choice(PATHS)
    headers = [b"Host: h"]
    if r.random() < 0.7:
        headers.append(b"X-K: " + r.choice([b"k1", b"k2"]))
    headers.append(b"X-V: %d" % r.randrange(100))
    body = b""
    method = b"GET"
    if r.random() < 0.2 or path == "/wait":
        method = b"POST"
        body = b"b" * r.choice([1, 100, 3000])
        headers.append(b"Content-Length: %d" % len(body))
    return b"%s %s HTTP/1.1\r\n%s\r\n\r\n%s" % (method, path.encode(), b"\r\n".join(headers), body)


BAD = [b"GET / HTTP/1.1\r\nbad header\r\n\r\n", b"GET http HTTP/9\r\n\r\n", b"\x01\x02\r\n\r\n",
       b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", b"TRACE / HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
       b"PRI * HTTP/2.0\r\n\r\n", b"GET / HTTP/1.1\r\nX: " + b"a" * 20000]


def read_all(c, wait=1.5):
    c.settimeout(wait)
    try:
        while c.recv(65536):
            pass
    except OSError:
        pass


def read_one(c):
    """Waits for one response, or the end."""
    c.settimeout(1.5)
    got = b""
    try:
        while True:
            data = c.recv(65536)
            if not data:
                return False
            got += data
            while b"\r\n\r\n" in got:
                head, rest = got.split(b"\r\n\r\n", 1)
                if head.startswith(b"HTTP/1.1 1"):
                    got = rest
                    continue
                length = None
                for line in head.lower().split(b"\r\n"):
                    if line.startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                if length is not None and len(rest) >= length:
                    return b"connection: close" not in head.lower()
                break
    except OSError:
        return False


def h1_client(r, port):
    """A connection with requests, which may end at any point."""
    requests = [h1_request(r) for _ in range(r.choice([1, 1, 2, 3, 5]))]
    ending = r.choice(["read", "read", "read", "cut", "bad", "leave", "half", "idle"])
    steps = [("req", q) for q in requests]
    if ending == "cut":
        q = h1_request(r)
        steps.append(("cut", q[:r.randrange(len(q))], r.choice(["close", "reset", "wait", "shut"])))
    elif ending == "bad":
        steps.append(("req", r.choice(BAD)))
    elif ending == "leave":
        steps.append(("leave", h1_request(r), r.choice(["close", "reset", "shut"])))
    elif ending == "half":
        steps.append(("half", h1_request(r)))
    return ending, steps


def finish(c, how):
    if how == "reset":
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    elif how == "shut":
        c.shutdown(socket.SHUT_WR)
        read_all(c)
    elif how == "wait":
        read_all(c)


def run_h1(port, steps):
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        for step in steps:
            c.sendall(step[1])
            if step[0] == "req":
                if not read_one(c):
                    break
            elif step[0] == "cut":
                time.sleep(0.03)
                finish(c, step[2])
            elif step[0] == "leave":
                time.sleep(0.02)
                finish(c, step[2])
            else:
                # Once the server has had time to answer.
                time.sleep(0.15)
                c.shutdown(socket.SHUT_WR)
                read_all(c)
    except OSError:
        pass
    c.close()


def literal(name, value):
    def text(s):
        assert len(s) < 127
        return bytes([len(s)]) + s
    return b"\x00" + text(name) + text(value)


def frame(kind, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


def h2_client(r, port):
    """Frames of a connection: streams one after the other or together, some of
    them broken or reset."""
    frames, sid, streams = [], 1, []
    for _ in range(r.choice([1, 2, 3, 4])):
        path = r.choice([p for p in PATHS if p not in ("/drop",)])
        headers = [(b":method", b"GET"), (b":scheme", b"http"), (b":path", path.encode()), (b":authority", b"h"),
                   (b"x-v", b"7")]
        if r.random() < 0.7:
            headers.append((b"x-k", r.choice([b"k1", b"k2"])))
        kind = r.choice(["ok"] * 8 + ["badpath", "upper", "reset", "even", "zerowu", "connhdr", "trace"])
        if kind == "badpath":
            headers[2] = (b":path", b"hello")
        elif kind == "upper":
            headers.append((b"X-Up", b"1"))
        elif kind == "connhdr":
            headers.append((b"connection", b"close"))
        block = b"".join(literal(*h) for h in headers)
        if kind == "even":
            frames.append((frame(1, 5, sid + 1, block), None))
        elif kind == "zerowu":
            frames.append((frame(8, 0, 0, b"\0\0\0\0"), None))
        elif kind == "reset":
            frames.append((frame(1, 5, sid, block) + frame(3, 0, sid, struct.pack(">I", 8)), None))
        else:
            frames.append((frame(1, 5, sid, block), sid))
        sid += 2
    return frames, r.random() < 0.5


def run_h2(port, frames, together):
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    c.settimeout(1.5)
    buf = b""
    done = set()

    def until(sid):
        nonlocal buf
        while sid not in done:
            while len(buf) >= 9:
                length = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + length:
                    break
                kind, flags, s = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
                buf = buf[9 + length:]
                if kind == 4 and not flags & 1:
                    c.sendall(frame(4, 1, 0))
                if kind == 3 or (kind in (0, 1) and flags & 1):
                    done.add(s)
                if kind == 7:
                    raise OSError("goaway")
            if sid in done:
                break
            data = c.recv(65536)
            if not data:
                raise OSError("closed")
            buf += data

    try:
        c.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0))
        for data, sid in frames:
            # Time for the server's answers to the streams before.
            if not sid or b"/reject" in data:
                time.sleep(0.1)
            c.sendall(data)
            if sid and not together:
                until(sid)
        for _, sid in frames:
            if sid:
                until(sid)
    except OSError:
        pass
    # Closing over unread bytes would reset the connection.
    try:
        c.settimeout(0.2)
        while c.recv(65536):
            pass
    except OSError:
        pass
    c.close()


def run_tcp(port, what):
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        if what == "good":
            c.sendall(b"ping" * 700)
            c.settimeout(1.5)
            c.recv(100)
        elif what == "bad":
            c.sendall(b"BAD thing")
            read_all(c)
        elif what == "silent":
            time.sleep(0.4)
        elif what == "quit":
            pass
        else:
            c.sendall(b"pi")
            time.sleep(0.1)
            finish(c, "reset")
    except OSError:
        pass
    c.close()


def probe(port):
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    c.sendall(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
    got = b""
    while True:
        data = c.recv(65536)
        if not data:
            break
        got += data
    c.close()
    line = next(l for l in got.split(b"\r\n") if l.startswith(b"x-t:"))
    return line[4:].split()


class Proxy:
    def __init__(self, binary, server_port):
        self.ports = [free_port() for _ in range(4)]
        fe, h2, tcp, pr = self.ports
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
            f.write(config(fe, h2, tcp, pr, server_port))
        self.cfg = f.name
        self.proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", pr), timeout=1).close()
                return
            except OSError:
                if self.proc.poll() is not None:
                    sys.exit(self.proc.stdout.read().decode())
                time.sleep(0.02)

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        os.unlink(self.cfg)


def named(values):
    names = ["%s(%s).%s" % (t, k, f) for t, k in TABLES for f in FETCHES]
    return dict(zip(names, values))


def main():
    seeds = [int(a) for a in sys.argv[1:]] or [1]
    server_port = server()
    total = 0
    sample = {"cases": seeds, "reached": [], "differ": [], "crashed": []}
    for seed in seeds:
        r = random.Random(seed)
        ref, ours = Proxy(REF, server_port), Proxy(OURS, server_port)
        try:
            history = []
            for step in range(int(os.environ.get("STEPS", "40"))):
                proto = r.choice(os.environ.get("PROTO", "h1 h1 h1 h2 tcp").split())
                if proto == "h1":
                    ending, what = h1_client(r, None)
                    act = lambda p: run_h1(p.ports[0], what)
                    shown = what
                elif proto == "h2":
                    frames, together = h2_client(r, None)
                    act = lambda p: run_h2(p.ports[1], frames, together)
                    shown = (together, frames)
                else:
                    shown = r.choice(["good", "bad", "silent", "quit", "reset"])
                    act = lambda p: run_tcp(p.ports[2], shown)
                history.append((proto, shown))
                results = []

                def one(p):
                    act(p)
                    # What goes on after the client has gone takes up to a timeout.
                    before = None
                    for _ in range(40):
                        time.sleep(0.05)
                        now = probe(p.ports[3])
                        cur = [v for k, v in named(now).items() if k.endswith(("conn_cur", "trackers"))]
                        if now == before and all(v in (b"0", b"-") for v in cur):
                            break
                        before = now
                    results.append((p, now))

                threads = [threading.Thread(target=one, args=(p,)) for p in (ref, ours)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                got = {p: named(v) for p, v in results}
                # The point: the reference has something in a table.
                if seed not in sample["reached"] and any(v not in (b"0", b"-") for v in got[ref].values()):
                    sample["reached"].append(seed)
                diff = {k: (got[ref][k], got[ours].get(k)) for k in got[ref]
                        if got[ref][k] != got[ours].get(k)}
                if diff:
                    sample["differ"].append(seed)
                    total += 1
                    print("seed", seed, "step", step, proto, repr(shown)[:int(os.environ.get("WIDE", "600"))])
                    if os.environ.get("HISTORY"):
                        for past in history:
                            print("   ", repr(past)[:300].replace("b" * 20, "b.."))
                    for k, (a, b) in diff.items():
                        print("    %s ref=%s ours=%s" % (k, a.decode(), (b or b"?").decode()))
                    break
        finally:
            if (ref.proc.poll() or 0) < 0:
                sample["crashed"].append(seed)
            ref.stop()
            ours.stop()
    print("differences:", total)
    print("SAMPLE " + json.dumps(sample))


if __name__ == "__main__":
    main()
