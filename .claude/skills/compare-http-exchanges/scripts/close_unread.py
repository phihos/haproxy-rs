#!/usr/bin/env python3
"""What a client which is still sending sees when the proxy closes: all of the answer or not, an end or a reset.

    close_unread.py HAPROXY [ONLY-CASE]      as root (its own network namespace)

Every case runs for HTTP/1 and TCP, in clear and over TLS. The client sends `head`, then `extra` bytes at once with it
(`with`), or a moment later while nobody reads them (`later`), or after it has seen the answer (`after`); then it reads
to the end. Printed: status line, bytes received, and how it ended. Compare the outputs of two binaries.
"""
import os, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../compare-namespaces"))
import lab

BIG = b"r" * 300000


def server(port, mode):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(200)

    def one(c):
        with c:
            c.settimeout(5)
            try:
                data = c.recv(100)
                if not data:
                    return
                body = BIG if mode == "big" else b"ok"
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n%s\r\n%s"
                          % (len(body), b"connection: close\r\n" if mode != "keep" else b"", body))
                if mode == "linger":
                    time.sleep(0.5)
            except OSError:
                pass

    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()


CONFIG = """global
    stats socket unix@{d}/s level admin
    nbthread 1
    ssl-default-bind-options no-tls-tickets
defaults
    mode http
    timeout connect 2s
    timeout client 1s
    timeout server 2s
    timeout http-request 1s
frontend http
    bind 127.0.0.1:12001
    bind 127.0.0.1:12002 ssl crt {d}/crt.pem
    http-request deny if {{ path /deny }}
    http-request return status 200 content-type text/plain string hello if {{ path /return }}
    http-request reject if {{ path /reject }}
    use_backend big if {{ path /big }}
    use_backend keep if {{ path /keep }}
    default_backend close
frontend nolinger
    option nolinger
    bind 127.0.0.1:12005
    http-request return status 200 content-type text/plain string hello if {{ path /return }}
    default_backend close
frontend tcp
    mode tcp
    bind 127.0.0.1:12003
    bind 127.0.0.1:12004 ssl crt {d}/crt.pem
    tcp-request inspect-delay 300ms
    tcp-request content reject if {{ req.payload(0,4) -m str KILL }}
    tcp-request content accept if {{ req.len gt 0 }}
    use_backend tbig if {{ req.payload(0,3) -m str BIG }}
    default_backend tclose
backend close
    server s 127.0.0.1:12011
backend big
    server s 127.0.0.1:12012
backend keep
    server s 127.0.0.1:12013
backend tclose
    mode tcp
    server s 127.0.0.1:12011
backend tbig
    mode tcp
    server s 127.0.0.1:12012
"""


def get(path, more=b""):
    return b"GET " + path + b" HTTP/1.1\r\nhost: a\r\n" + more + b"\r\n"


def post(path, length, more=b""):
    return b"POST " + path + b" HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n" % length + more + b"\r\n"


CLOSE = b"connection: close\r\n"
# name, port, head, size of extra (None: nothing)
CASES = []
for tls, port in ((False, 12001), (True, 12002)):
    for path in (b"/deny", b"/return", b"/reject", b"/close", b"/big"):
        for size in (10, 20000, 1000000):
            CASES.append(("post" + path.decode(), tls, port, post(path, size), size))
        CASES.append(("pipelined" + path.decode(), tls, port, get(path, CLOSE), 200))
        CASES.append(("pipelined-big" + path.decode(), tls, port, get(path, CLOSE), 100000))
    CASES.append(("bad-request", tls, port, b"GET / HTTP/1.1\r\nbad header\r\n\r\n", 30000))
    CASES.append(("h10", tls, port, b"GET /return HTTP/1.0\r\n\r\n", 30000))
    CASES.append(("half-head", tls, port, b"GET /return HTTP/1.1\r\nho", None))
    CASES.append(("half-body", tls, port, post(b"/close", 100), 10))
    CASES.append(("idle-then-junk", tls, port, get(b"/keep"), 3))
for size in (10, 20000, 1000000):
    CASES.append(("post/nolinger", False, 12005, post(b"/return", size), size))
    CASES.append(("post/nolinger-fwd", False, 12005, post(b"/close", size), size))
for tls, port in ((False, 12003), (True, 12004)):
    for head in (b"KILL", b"DATA", b"BIG!"):
        for size in (10, 20000, 1000000):
            CASES.append(("tcp-" + head.decode(), tls, port, head, size))


def run(case, when):
    name, tls, port, head, size = case
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        s = context.wrap_socket(s, suppress_ragged_eofs=False)
    extra = b"x" * (size or 0)
    got, sent = [], []

    def send(data):
        try:
            s.sendall(data)
            sent.append("sent")
        except OSError as e:
            sent.append(type(e).__name__)

    try:
        s.sendall(head + extra if when == "with" else head)
    except OSError as e:
        sent.append(type(e).__name__)
    if when == "later":
        time.sleep(0.02)
        send(extra)
    data, end, asked = b"", "", False
    try:
        while True:
            part = s.recv(65536)
            if not part:
                end = "end"
                break
            data += part
            if when == "after" and not asked and b"\r\n\r\n" in data:
                asked = True
                time.sleep(0.1)
                send(extra)
    except ssl.SSLEOFError:
        end = "end without close_notify"
    except OSError as e:
        end = type(e).__name__
    s.close()
    first = data.split(b"\r\n")[0].decode(errors="replace")
    return f"{first!r} {len(data)} {end}"


def main():
    lab.enter()
    d = tempfile.mkdtemp(prefix="cu")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=a",
                    "-keyout", f"{d}/key", "-out", f"{d}/c"], check=True, capture_output=True)
    open(f"{d}/crt.pem", "w").write(open(f"{d}/c").read() + open(f"{d}/key").read())
    open(f"{d}/cfg", "w").write(CONFIG.format(d=d))
    server(12011, "close")
    server(12012, "big")
    server(12013, "keep")
    p = subprocess.Popen([os.path.abspath(sys.argv[1]), "-db", "-f", f"{d}/cfg"], stdout=sys.stderr)

    try:
        time.sleep(0.5)
        for case in CASES:
            label = f"{case[0]}{' tls' if case[1] else ''} {case[4]}"
            if len(sys.argv) > 2 and sys.argv[2] not in label:
                continue
            for when in ("with", "later", "after") if case[4] is not None else ("with",):
                seen = []
                for _ in range(3):
                    r = run(case, when)
                    if r not in seen:
                        seen.append(r)
                print(f"{label} {when}: {' | '.join(sorted(seen))}")
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)


main()
