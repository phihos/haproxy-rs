#!/usr/bin/env python3
"""Is a connection which the client has closed counted out before the next one of that client is looked at?

    reconnect.py BINARY [ITERATIONS] [name-part...]

A client closes and comes back at once, over and over, and each new connection says what it was counted with:
`fe_conn` at `tcp-request connection` and, at the request, `fe_conn`, `dst_conn`, `src_conn_cur` and the
`conn_cur` of a stick table. Scenarios: HTTP/1 (`h1`), kept connections of three requests (`kept`), one of
twenty held connections closed before each new one (`pool`), HTTP/2 (`h2`), TLS (`tls`), `mode tcp` (`tcp`,
from the log: the values are taken at accept and at the first data), and `maxconn 1` of the frontend (`max1`)
and of `global` (`gmax1`), where the figure is the share of connections which waited more than 20 ms; each
with one thread and with four. A line says how often each answer came, so C's own variation shows as such.

The answer of one connection is `accept/request fe_conn dst_conn src_conn_cur sc0_conn_cur`.
"""
import collections
import os
import resource
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

SCENARIOS = ["h1", "kept", "pool", "h2", "tls", "tcp", "max1", "gmax1"]


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def config(scenario, threads, port, cert, back):
    glob = f"global\n    nbthread {threads}\n    maxconn {1 if scenario == 'gmax1' else 200}\n"
    if scenario == "tcp":
        glob += "    log stdout format raw daemon\n"
    text = glob + """defaults
    timeout client 10s
    timeout server 10s
    timeout connect 10s
    timeout http-keep-alive 10s
"""
    bind = f"127.0.0.1:{port}"
    if scenario == "tls":
        bind += f" ssl crt {cert}"
    if scenario == "h2":
        bind += " proto h2"
    tcp = scenario == "tcp"
    text += f"""listen f
    mode {'tcp' if tcp else 'http'}
    bind {bind}
    maxconn {1 if scenario == 'max1' else 100}
    stick-table type ip size 1k expire 1m store conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection set-var(sess.a) fe_conn
"""
    if tcp:
        text += f"""    log global
    log-format "%[var(sess.a)]/%[var(sess.b)] %[var(sess.c)] %[var(sess.d)] %[var(sess.e)]"
    tcp-request inspect-delay 5s
    tcp-request content set-var(sess.b) fe_conn if {{ req.len gt 0 }}
    tcp-request content set-var(sess.c) dst_conn if {{ req.len gt 0 }}
    tcp-request content set-var(sess.d) src_conn_cur if {{ req.len gt 0 }}
    tcp-request content set-var(sess.e) sc0_conn_cur if {{ req.len gt 0 }}
    tcp-request content accept if {{ req.len gt 0 }}
    server s 127.0.0.1:{back}
frontend b
    mode http
    bind 127.0.0.1:{back}
    http-request return status 200 content-type text/plain string ok
"""
    else:
        text += """    http-request return status 200 content-type text/plain lf-string "%[var(sess.a)]/%[fe_conn] %[dst_conn] %[src_conn_cur] %[sc0_conn_cur]"
"""
    return text


class Peer:
    def __init__(self, port, scenario):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.scenario = scenario
        if scenario == "tls":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.s = ctx.wrap_socket(self.s)
        self.stream = -1
        self.buf = b""

    def read_until(self, done):
        while True:
            found = done(self.buf)
            if found is not None:
                return found
            data = self.s.recv(4096)
            if not data:
                raise EOFError
            self.buf += data

    def h1(self):
        self.s.sendall(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")

        def done(buf):
            head, sep, body = buf.partition(b"\r\n\r\n")
            if not sep:
                return None
            size = int(head.lower().split(b"content-length:")[1].split()[0])
            if len(body) < size:
                return None
            self.buf = body[size:]
            return body[:size].decode()

        return self.read_until(done)

    def h2(self):
        def frame(kind, flags, stream, payload):
            return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload

        out = b""
        if self.stream < 0:
            out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"")
            self.stream = 1
        else:
            self.stream += 2
        out += frame(1, 5, self.stream, b"\x82\x84\x86\x41\x01x")
        self.s.sendall(out)
        body = []

        def done(buf):
            while len(buf) >= 9:
                size = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + size:
                    break
                kind, flags = buf[3], buf[4]
                payload, buf = buf[9 : 9 + size], buf[9 + size :]
                self.buf = buf
                if kind == 4 and not flags & 1:
                    self.s.sendall(frame(4, 1, 0, b""))
                if kind == 0:
                    body.append(payload)
                if kind in (0, 1) and flags & 1:
                    return b"".join(body).decode()
                if kind in (3, 7):
                    raise EOFError
            return None

        return self.read_until(done)

    def ask(self):
        if self.scenario == "h2":
            return self.h2()
        answer = self.h1()
        # In `mode tcp` the values are in the log.
        return "" if self.scenario == "tcp" else answer

    def close(self):
        self.s.close()


def drive(scenario, port, iterations):
    answers, slow, failed = collections.Counter(), 0, 0
    pool = []
    if scenario == "pool":
        pool = [Peer(port, scenario) for _ in range(20)]
        for p in pool:
            p.ask()
    for _ in range(iterations):
        if pool:
            pool.pop(0).close()
        start = time.monotonic()
        try:
            p = Peer(port, scenario)
            answer = p.ask()
            if scenario == "kept":
                p.ask()
                p.ask()
        except (OSError, EOFError, ssl.SSLError):
            failed += 1
            continue
        slow += time.monotonic() - start > 0.02
        answers[answer] += 1
        if scenario == "pool":
            pool.append(p)
        else:
            p.close()
    for p in pool:
        p.close()
    return answers, slow, failed


def run(binary, scenario, threads, iterations, tmp, cert):
    port, back = free_ports(2)
    path = os.path.join(tmp, "c.cfg")
    with open(path, "w") as f:
        f.write(config(scenario, threads, port, cert, back))
    log = open(os.path.join(tmp, "log"), "w+b")
    proxy = subprocess.Popen([binary, "-f", path, "-db"], stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(200):
            if proxy.poll() is not None:
                log.seek(0)
                raise SystemExit(f"haproxy ended: {log.read()[:2000]!r}")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.02)
        time.sleep(0.2)
        skip = log.seek(0, 2)
        answers, slow, failed = drive(scenario, port, iterations)
        if scenario == "tcp":
            time.sleep(0.3)
            log.seek(skip)
            # What the frontend's connections log; the second proxy logs nothing.
            answers = collections.Counter(
                line for line in log.read().decode(errors="replace").splitlines() if "/" in line and " " in line
            )
    finally:
        proxy.kill()
        proxy.wait()
    total = sum(answers.values())
    text = " ".join(f"[{a}]:{n}" if a else f"ok:{n}" for a, n in answers.most_common(4))
    if len(answers) > 4:
        text += f" others:{total - sum(n for _, n in answers.most_common(4))}"
    print(f"{scenario:6} t{threads} n={total} failed={failed} slow={slow} {text}", flush=True)


def main():
    binary = os.path.abspath(sys.argv[1])
    iterations = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    wanted = sys.argv[3:] or SCENARIOS
    tmp = tempfile.mkdtemp(prefix="reconnect-")
    try:
        cert = os.path.join(tmp, "c.pem")
        subprocess.run(
            f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=x "
            f"-keyout {tmp}/k -out {tmp}/c 2>/dev/null && cat {tmp}/c {tmp}/k > {cert}",
            shell=True,
            check=True,
        )
        for name in wanted:
            scenario, _, only = name.partition(":")
            for threads in [int(only)] if only else [1, 4]:
                run(binary, scenario, threads, iterations, tmp, cert)
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
