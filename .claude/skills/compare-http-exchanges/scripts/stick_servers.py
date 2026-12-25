#!/usr/bin/env python3
"""Which server `stick` rules send each request to, in the reference and ours:
random users, servers put in maintenance and back over the CLI, one which
refuses connections, store-response, tables of another backend and mode tcp.

    python3 -B stick_servers.py [seed ...]       # STEPS=150 per seed
"""
import os
import random
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))

# name of the backend, what it says about persistence
BACKENDS = {
    "src": "stick-table type ip size 100\n    stick on src",
    "hdr": "stick-table type string len 8 size 100 expire 1h\n    stick match hdr(x-u)\n    stick store-request hdr(x-u)",
    "match": "stick-table type string size 100\n    stick match hdr(x-u)\n    stick store-request hdr(x-u) if METH_POST",
    "resp": "stick-table type string size 100 srvkey addr\n    stick store-response res.hdr(x-sid)\n"
            "    stick match hdr(x-u)",
    "other": "stick on hdr(x-u) table shared",
    "other2": "stick on hdr(x-u) table shared",
    "first": "stick-table type integer size 100 nopurge\n    stick on hdr(x-n)\n    stick on hdr(x-u) if METH_POST",
    "persist": "stick-table type string size 100 srvkey name\n    stick on hdr(x-u)\n    option persist",
    "tcp": "mode tcp\n    stick-table type ip size 100\n    stick on src",
    "tcpresp": "mode tcp\n    stick-table type binary len 2 size 100\n    tcp-response inspect-delay 1s\n"
               "    tcp-response content accept if { res.len gt 0 }\n    stick store-response res.payload(13,2)\n"
               "    stick match req.payload(0,2)",
    "cookie": "stick-table type string size 100\n    stick on hdr(x-u)\n    cookie C insert indirect",
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(conn, name):
    buf = b""
    conn.settimeout(3)
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
            head, buf = buf.split(b"\r\n\r\n", 1)
            sid = b""
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"x-give:"):
                    sid = b"x-sid: " + line.split(b":", 1)[1].strip() + b"\r\n"
            conn.sendall(b"HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                         % (sid, len(name), name))
            return
    except OSError:
        pass
    finally:
        conn.close()


def server(name):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(256)

    def accept():
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=serve, args=(conn, name), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return sock.getsockname()[1]


def config(ports, cli, servers, dead):
    text = """
global
    nbthread 1
    stats socket {cli} level admin
defaults
    mode http
    balance roundrobin
    timeout client 1s
    timeout server 1s
    timeout connect 200ms
    retries 2
    option redispatch 1
backend shared
    stick-table type string size 100
""".format(cli=cli)
    for port, (name, lines) in zip(ports, BACKENDS.items()):
        mode = "    mode tcp\n" if lines.startswith("mode tcp") else ""
        text += "frontend f_%s\n%s    bind 127.0.0.1:%d\n    default_backend %s\n" % (name, mode, port, name)
        text += "backend %s\n    %s\n" % (name, lines)
        for n, sport in enumerate(servers):
            text += "    server s%d 127.0.0.1:%d cookie s%d\n" % (n + 1, sport, n + 1)
        text += "    server s4 127.0.0.1:%d\n    server s5 127.0.0.1:%d non-stick\n" % (dead, servers[0])
    return text


class Proxy:
    def __init__(self, binary, servers, dead):
        self.ports = [free_port() for _ in BACKENDS]
        self.cli = tempfile.mktemp(suffix=".sock")
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
            f.write(config(self.ports, self.cli, servers, dead))
        self.cfg = f.name
        self.proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", self.ports[-1]), timeout=1).close()
                return
            except OSError:
                if self.proc.poll() is not None:
                    sys.exit(self.proc.stdout.read().decode())
                time.sleep(0.02)

    def command(self, line):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(self.cli)
            s.sendall(line.encode() + b"\n")
            while s.recv(65536):
                pass

    def request(self, backend, method, headers):
        port = self.ports[list(BACKENDS).index(backend)]
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=3)
            c.sendall(b"%s / HTTP/1.1\r\nHost: h\r\n%sConnection: close\r\nContent-Length: 0\r\n\r\n"
                      % (method, headers))
            got = b""
            while True:
                data = c.recv(65536)
                if not data:
                    break
                got += data
            c.close()
        except OSError as e:
            return repr(e)
        head, _, body = got.partition(b"\r\n\r\n")
        cookie = [l for l in head.split(b"\r\n") if l.lower().startswith(b"set-cookie")]
        return (head.split(b"\r\n")[0], body if b" 200 " in head else b"", cookie)

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        os.unlink(self.cfg)


def main():
    seeds = [int(a) for a in sys.argv[1:]] or [1]
    servers = [server(b"s%d" % n) for n in (1, 2, 3)]
    dead = free_port()
    total = 0
    for seed in seeds:
        r = random.Random(seed)
        ref, ours = Proxy(REF, servers, dead), Proxy(OURS, servers, dead)
        history = []
        try:
            for step in range(int(os.environ.get("STEPS", "150"))):
                if r.random() < 0.08:
                    line = "set server %s/s%d state %s" % (
                        r.choice(list(BACKENDS)), r.randrange(1, 6), r.choice(["maint", "ready", "ready", "drain"]))
                    history.append(line)
                    ref.command(line)
                    ours.command(line)
                    continue
                backend = r.choice(list(BACKENDS))
                method = r.choice([b"GET", b"POST"])
                headers = b""
                if r.random() < 0.9:
                    headers += b"x-u: %s\r\n" % r.choice([b"a", b"b", b"c", b"d", b"eeeeeeeeeeee", b"eeeeeeef", b"g"])
                if r.random() < 0.3:
                    headers += b"x-n: %d\r\n" % r.randrange(3)
                if r.random() < 0.5:
                    headers += b"x-give: %s\r\n" % r.choice([b"a", b"b", b"c", b"g"])
                if backend == "cookie" and r.random() < 0.3:
                    headers += b"Cookie: C=s%d\r\n" % r.randrange(1, 4)
                history.append((backend, method, headers))
                a, b = ref.request(backend, method, headers), ours.request(backend, method, headers)
                if a != b:
                    total += 1
                    print("seed", seed, "step", step)
                    for past in history:
                        if str(past).find(backend) >= 0:
                            print("   ", past)
                    print("    ref ", a)
                    print("    ours", b)
                    break
        finally:
            ref.stop()
            ours.stop()
    print("differences:", total)


if __name__ == "__main__":
    main()
