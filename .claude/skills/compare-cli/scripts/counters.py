#!/usr/bin/env python3
"""What `show stat typed` and `show info typed` of the reference and of ours say
after the same traffic, value by value.

    python3 -B counters.py <reference haproxy> <our haproxy> [kind...] [-a]

A kind is one sort of traffic (KINDS below). For each, both binaries run in turn
with the same configuration; the client talks, both listings are read, once
while the last connections are still open (`held`) and once after they are gone.
Differences are printed as `F.2.0.7.stot ref ours`. `-a` also shows what depends
on the moment (TIMES, VOLATILE)."""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FCGI_APP = os.path.join(HERE, "../../compare-fastcgi/scripts/app.py")

# Values which depend on the moment, on the machine or on what is not ported.
VOLATILE = re.compile(
    r"\.(rate|rate_max|req_rate|req_rate_max|conn_rate|conn_rate_max|lastsess|lastchg|downtime|check_duration|agent_duration)\.1$"
)
TIMES = re.compile(r"\.([qcrt]time(_max)?)\.1$")
INFO_VOLATILE = re.compile(
    r"\.(Pid|Uptime|Uptime_sec|Start_time_sec|Memmax_MB|Memmax_bytes|Ulimit-n|Maxsock|Maxconn|Hard_maxconn|Maxpipes|PoolAlloc_MB|PoolUsed_MB|"
    r"PoolAlloc_bytes|PoolUsed_bytes|Tasks|Run_queue|Idle_pct|BootTime_ms|node|Version|Release_date|Build info|Worker_id|"
    r"ConnRate|MaxConnRate|SessRate|MaxSessRate|SslRate|MaxSslRate|SslFrontendKeyRate|SslFrontendMaxKeyRate|"
    r"SslBackendKeyRate|SslBackendMaxKeyRate|SslFrontendSessionReuse_pct|CompressBpsIn|CompressBpsOut|BytesOutRate)\.1$"
)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def origin(sock):
    """An HTTP/1.1 server: `/big/N` answers N bytes of text, `/slow/MS` waits,
    `/chunk/N` answers N bytes chunked, `/cache` may be stored, `/close` closes,
    anything else `ok`. A request body is read."""

    def handle(c):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    more = c.recv(65536)
                    if not more:
                        return
                    data += more
                head, data = data.split(b"\r\n\r\n", 1)
                path = head.split(b" ")[1]
                length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                length = int(length.group(1)) if length else 0
                while len(data) < length:
                    more = c.recv(65536)
                    if not more:
                        return
                    data += more
                data = data[length:]
                parts = path.split(b"?")[0].split(b"/")
                extra = b""
                body = b"ok"
                if len(parts) > 2 and parts[-2] == b"slow":
                    time.sleep(int(parts[-1]) / 1000)
                if len(parts) > 2 and parts[-2] in (b"big", b"chunk"):
                    body = (b"abcdefgh " * (int(parts[-1]) // 9 + 1))[: int(parts[-1])]
                if b"cache" in parts:
                    extra = b"Cache-Control: max-age=60\r\n"
                if b"close" in parts:
                    extra += b"Connection: close\r\n"
                if b"chunk" in parts:
                    answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n" + extra + b"\r\n"
                    for at in range(0, len(body), 1000):
                        piece = body[at : at + 1000]
                        answer += b"%x\r\n%s\r\n" % (len(piece), piece)
                    answer += b"0\r\n\r\n"
                else:
                    answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n%s\r\n%s" % (len(body), extra, body)
                c.sendall(answer)
                if b"close" in parts:
                    return
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = sock.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def start_origin():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(100)
    threading.Thread(target=origin, args=(s,), daemon=True).start()
    return s.getsockname()[1]


class Client:
    def __init__(self, ports, work):
        self.ports = ports
        self.work = work
        self.held = []
        self.processes = []

    def open(self, port="fe"):
        s = socket.create_connection(("127.0.0.1", self.ports[port]), 5)
        s.settimeout(5)
        return s

    def answer(self, s):
        data = b""
        try:
            while True:
                if b"\r\n\r\n" in data:
                    head, body = data.split(b"\r\n\r\n", 1)
                    length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                    if length and len(body) >= int(length.group(1)):
                        return data
                    if re.search(rb"(?i)\r\ntransfer-encoding:.*chunked", head) and body.endswith(b"0\r\n\r\n"):
                        return data
                more = s.recv(65536)
                if not more:
                    return data
                data += more
        except OSError:
            return data

    def get(self, *paths, port="fe", hold=False, method=b"GET", headers=b"", body=b""):
        """One connection, the requests one after the other."""
        s = self.open(port)
        for path in paths:
            length = b"content-length: %d\r\n" % len(body) if body else b""
            s.sendall(b"%s %s HTTP/1.1\r\nhost: a\r\n%s%s\r\n%s" % (method, path.encode(), headers, length, body))
            self.answer(s)
        if hold:
            self.held.append(s)
        else:
            s.close()
        time.sleep(0.1)

    def send(self, data, port="fe", wait=0.2, hold=False):
        s = self.open(port)
        s.sendall(data)
        s.settimeout(wait)
        try:
            while s.recv(65536):
                pass
        except OSError:
            pass
        if hold:
            self.held.append(s)
        else:
            s.close()
        time.sleep(0.1)

    def later(self, data, port="fe"):
        """Sends and does not wait: the request is under way when the listings
        are read."""
        s = self.open(port)
        s.sendall(data)
        self.held.append(s)
        time.sleep(0.15)

    def curl(self, url, *args, port="fe", scheme="http"):
        """`url` is one path or several, over one connection."""
        urls = [f"{scheme}://127.0.0.1:{self.ports[port]}{p}" for p in url.split()]
        subprocess.run(["curl", "-sk", "-o", "/dev/null", "--max-time", "5", *args, *(a for u in urls[1:] for a in ["-o", "/dev/null"]), *urls], check=False)
        time.sleep(0.15)

    def close(self):
        # The newest first: who waits in a queue leaves before who it waits for.
        for s in reversed(self.held):
            s.close()
            time.sleep(0.05)
        self.held = []
        for p in self.processes:
            p.kill()
            p.wait()
        time.sleep(0.4)


def h1(c):
    c.get("/", "/a", "/big/5000")
    c.get("/chunk/3000")
    c.get("/", method=b"POST", body=b"x" * 3000)
    c.get("/close")
    c.send(b"GET / HTTP/1.1\r\nbad\x01: x\r\n\r\n")
    c.send(b"")
    c.send(b"GET / HT")
    c.get("/deny")
    c.get("/", hold=True)


def h2(c):
    c.curl("/ /big/5000 /chunk/3000", "--http2-prior-knowledge", port="h2")
    c.curl("/", "--http2-prior-knowledge", "-d", "x" * 3000, port="h2")
    c.curl("/ /big/100000", port="toh2")


def tls(c):
    c.curl("/ /big/5000", "--http1.1", port="tls", scheme="https")
    c.curl("/", port="tls", scheme="https")
    c.curl("/ /big/300", "--http1.1", port="totls")
    c.send(b"GET / HTTP/1.1\r\n\r\n", port="tls")


def compression(c):
    c.get("/big/5000", "/chunk/3000", "/big/10", headers=b"accept-encoding: gzip\r\n", port="comp")
    c.get("/big/5000", port="comp")
    c.get("/big/5000", headers=b"accept-encoding: gzip\r\n", port="compbe")


def cache(c):
    c.get("/cache/big/5000", "/cache/big/5000", "/cache/big/5000", "/big/50", port="cache")
    c.get("/cache/big/100", port="cachebe")
    c.get("/cache/big/100", port="cachebe")


def queue(c):
    for _ in range(3):
        c.later(b"GET /slow/1500 HTTP/1.1\r\nhost: a\r\n\r\n", port="queue")


def queued(c):
    queue(c)
    time.sleep(5.0)


def idle(c):
    for _ in range(3):
        c.get("/", port="reuse")
    for _ in range(3):
        c.later(b"GET /slow/700 HTTP/1.1\r\nhost: a\r\n\r\n", port="reuse")
    time.sleep(1.2)
    c.get("/", "/", port="reuse", hold=True)


def tcp(c):
    c.get("/", "/big/5000", port="tcp")
    c.get("/", port="tcp", hold=True)


def errors(c):
    c.get("/", port="dead")
    c.get("/", port="none")
    c.send(b"GET /slow/900 HTTP/1.1\r\nhost: a\r\n\r\n", port="short", wait=1.5)
    c.send(b"GET /slow/300 HTTP/1.1\r\nhost: a\r\n\r\n", port="fe", wait=0.05)
    time.sleep(0.5)


def fcgi(c):
    log = c.work + "/app.log"
    c.processes.append(subprocess.Popen([sys.executable, FCGI_APP, str(c.ports["app"]), log]))
    time.sleep(0.4)
    c.get("/a.php?b=ok", "/a.php?b=big&n=5000", port="fcgi")
    c.get("/a.php?b=echo", method=b"POST", body=b"y" * 2000, port="fcgi")
    c.get("/a.php?b=stderr", port="fcgi", hold=True)


def contstats(c):
    """Read while a long answer is under way."""
    s = c.open("cont")
    s.sendall(b"GET /big/100 HTTP/1.1\r\nhost: a\r\n\r\n")
    c.answer(s)
    c.later(b"POST /slow/9000 HTTP/1.1\r\nhost: a\r\ncontent-length: 1000\r\n\r\n" + b"z" * 1000, port="cont")
    c.held.append(s)
    # A tunnel which stays open, of a `mode tcp` frontend and of an upgrade.
    c.later(b"GET /big/300 HTTP/1.1\r\nhost: a\r\n\r\n", port="conttcp")
    s = c.open("cont")
    s.sendall(b"CONNECT a:1 HTTP/1.1\r\nhost: a\r\n\r\n")
    time.sleep(0.2)
    s.sendall(b"GET /big/200 HTTP/1.1\r\nhost: a\r\n\r\n")
    c.held.append(s)
    time.sleep(5.3)


def checks(c):
    time.sleep(0.6)
    # The checks go on with the profile as it has been changed.
    ask(c.work + "/adm.sock", b"set http-hardening trusted http1.accept.payload-with-any-method on\n")
    time.sleep(0.6)


KINDS = {
    f.__name__: f
    for f in [h1, h2, tls, compression, cache, queue, queued, idle, tcp, errors, fcgi, contstats, checks]
}

CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    tune.ssl.default-dh-param 2048

defaults
    mode http
    timeout client 20s
    timeout server 20s
    timeout connect 500ms
"""

PLAIN = """
frontend fe
    bind 127.0.0.1:{fe}
    option socket-stats
    http-request deny if {{ path /deny }}
    default_backend be

backend be
    server s1 127.0.0.1:{origin}
"""

SECTIONS = {
    "h1": PLAIN,
    "h2": """
frontend h2
    bind 127.0.0.1:{h2} proto h2
    option socket-stats
    default_backend be

frontend toh2
    bind 127.0.0.1:{toh2}
    default_backend h2be

backend be
    server s1 127.0.0.1:{origin}

backend h2be
    server s1 127.0.0.1:{h2} proto h2
""",
    "tls": """
frontend tls
    bind 127.0.0.1:{tls} ssl crt {dir}/c.pem alpn h2,http/1.1
    option socket-stats
    default_backend be

frontend totls
    bind 127.0.0.1:{totls}
    default_backend tlsbe

backend be
    server s1 127.0.0.1:{origin}

backend tlsbe
    server s1 127.0.0.1:{tls} ssl verify none
""",
    "compression": """
frontend comp
    bind 127.0.0.1:{comp}
    option socket-stats
    filter compression
    compression algo gzip
    default_backend be

frontend compbe
    bind 127.0.0.1:{compbe}
    default_backend cbe

backend be
    server s1 127.0.0.1:{origin}

backend cbe
    compression algo gzip
    server s1 127.0.0.1:{origin}
""",
    "cache": """
cache c
    total-max-size 4
    max-age 60

frontend cache
    bind 127.0.0.1:{cache}
    option socket-stats
    http-request cache-use c
    http-response cache-store c
    default_backend be

frontend cachebe
    bind 127.0.0.1:{cachebe}
    default_backend cbe

backend be
    server s1 127.0.0.1:{origin}

backend cbe
    http-request cache-use c
    http-response cache-store c
    server s1 127.0.0.1:{origin}
""",
    "queue": """
frontend queue
    bind 127.0.0.1:{queue}
    default_backend qbe

backend qbe
    server s1 127.0.0.1:{origin} maxconn 1
""",
    "idle": """
frontend reuse
    bind 127.0.0.1:{reuse}
    default_backend rbe

backend rbe
    http-reuse always
    server s1 127.0.0.1:{origin}
""",
    "tcp": """
listen tcp
    mode tcp
    bind 127.0.0.1:{tcp}
    option socket-stats
    server s1 127.0.0.1:{origin}
""",
    "errors": PLAIN
    + """
listen dead
    bind 127.0.0.1:{dead}
    retries 2
    server x 127.0.0.1:1

listen none
    bind 127.0.0.1:{none}

listen short
    bind 127.0.0.1:{short}
    timeout server 300ms
    server x 127.0.0.1:{origin}
""",
    "fcgi": """
frontend fcgi
    bind 127.0.0.1:{fcgi}
    default_backend fbe

backend fbe
    use-fcgi-app app
    server s1 127.0.0.1:{app} proto fcgi

fcgi-app app
    docroot /srv/www
    option keep-conn
""",
    "contstats": """
frontend cont
    bind 127.0.0.1:{cont}
    option contstats
    option socket-stats
    default_backend be

frontend conttcp
    mode tcp
    bind 127.0.0.1:{conttcp}
    option contstats
    default_backend contbe

backend be
    server s1 127.0.0.1:{origin}

backend contbe
    mode tcp
    server s1 127.0.0.1:{origin}
""",
    "checks": """
backend be
    option httpchk GET /
    server s1 127.0.0.1:{origin} check inter 200ms
""",
}
SECTIONS["queued"] = SECTIONS["queue"]

def pem(dir):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
         "-keyout", dir + "/k", "-out", dir + "/c"],
        check=True, capture_output=True,
    )
    with open(dir + "/c.pem", "wb") as out:
        out.write(open(dir + "/c", "rb").read() + open(dir + "/k", "rb").read())


def ask(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(command)
    out = b""
    while more := s.recv(65536):
        out += more
    s.close()
    return out.decode("latin1")


def listing(path):
    """`show stat typed` and `show info typed` as name -> value."""
    values = {}
    for command, prefix in ((b"show info typed\n", "info."), (b"show stat typed\n", "")):
        for line in ask(path, command).splitlines():
            key, _, rest = line.partition(":")
            if rest:
                values[prefix + key] = rest.split(":", 2)[2]
    return values


def run(binary, kind, ports, pemfile):
    dir = tempfile.mkdtemp(prefix="cnt")
    shutil.copy(pemfile, dir + "/c.pem")
    config = (CONFIG + SECTIONS[kind]).format(dir=dir, **ports)
    with open(dir + "/a.cfg", "w") as f:
        f.write(config)
    log = open(dir + "/log", "w+b")
    process = subprocess.Popen([binary, "-f", dir + "/a.cfg", "-db"], stdout=log, stderr=log)
    client = Client(ports, dir)
    try:
        for _ in range(100):
            if os.path.exists(dir + "/adm.sock"):
                break
            if process.poll() is not None:
                log.seek(0)
                sys.exit(f"{binary} {kind}: {log.read().decode()}")
            time.sleep(0.05)
        time.sleep(0.1)
        KINDS[kind](client)
        time.sleep(0.2)
        held = listing(dir + "/adm.sock")
        client.close()
        after = listing(dir + "/adm.sock")
    finally:
        client.close()
        process.kill()
        process.wait()
        shutil.rmtree(dir, ignore_errors=True)
    return held, after


def main():
    reference, ours = sys.argv[1:3]
    all_values = "-a" in sys.argv
    kinds = [k for k in sys.argv[3:] if k != "-a"] or list(KINDS)
    work = tempfile.mkdtemp(prefix="cntp")
    pem(work)
    origin_port = start_origin()
    total = 0
    for kind in kinds:
        ports = {name: free_port() for name in set(re.findall(r"\{(\w+)\}", SECTIONS[kind])) - {"dir"}}
        ports["origin"] = origin_port
        ports.setdefault("app", free_port())
        ref = run(reference, kind, ports, work + "/c.pem")
        our = run(ours, kind, ports, work + "/c.pem")
        shown = set()
        for phase, a, b in zip(("held", "after"), ref, our):
            for key in sorted(set(a) | set(b)):
                if not all_values:
                    skip = INFO_VOLATILE if key.startswith("info.") else VOLATILE
                    if skip.search(key) or TIMES.search(key):
                        continue
                x, y = a.get(key, "<none>"), b.get(key, "<none>")
                if x != y and (key, x, y) not in shown:
                    shown.add((key, x, y))
                    total += 1
                    print(f"{kind} {phase} {key} ref={x} ours={y}")
    shutil.rmtree(work, ignore_errors=True)
    print(f"{total} values differ")


if __name__ == "__main__":
    main()
