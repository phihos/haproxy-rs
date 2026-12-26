#!/usr/bin/env python3
"""Reverse HTTP between two proxies, in each pairing of reference and ours.

    python3 -B rhttp.py REFERENCE_DIR OUR_BINARY [PAIRING...]     # CC CO OC OO: edge, then dev

`edge` accepts clients and, on a second port, the connections `attach-srv`
gives to its `server rhttp@`. `dev` makes them with `bind rhttp@`, through a
relay which cuts the first bytes of each in two or breaks them off, and
answers from a server of the script. Every pairing is to print what CC does.
"""
import collections
import hashlib
import http.client
import http.server
import os
import resource
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402

resource.setrlimit(resource.RLIMIT_DATA, (2 << 30, 2 << 30))  # not RLIMIT_AS: threads reserve
threading.stack_size(256 * 1024)
TMP = tempfile.mkdtemp(prefix="rhttp-")


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self, body):
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(bytes(range(251)) * (int(self.path.rsplit("/", 1)[1]) // 251))

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        self.answer(hashlib.sha256(body).hexdigest().encode())


class Relay:
    """Passes connections on; `plan` says what is done to the next one."""

    def __init__(self, target):
        self.target = target
        self.plan = []          # (direction, offset, "split" or "break")
        self.done = []
        self.lock = threading.Lock()
        self.socks = []
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=256)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            a, _ = self.listener.accept()
            with self.lock:
                act = self.plan.pop(0) if self.plan else None
            try:
                b = socket.create_connection(("127.0.0.1", self.target))
            except OSError:
                a.close()
                continue
            self.socks.append((a, b))
            threading.Thread(target=self.pass_on, args=(a, b, act), daemon=True).start()

    def pass_on(self, a, b, act):
        passed = {a: 0, b: 0}
        other = {a: b, b: a}
        try:
            while True:
                for s in select.select([a, b], [], [])[0]:
                    data = s.recv(65536)
                    if not data:
                        return
                    way = "dev" if s is a else "edge"
                    start = passed[s]
                    passed[s] += len(data)
                    if act and act[0] == way and start < act[1] < passed[s] + (act[2] == "break"):
                        other[s].sendall(data[: act[1] - start])
                        self.done.append(act)
                        if act[2] == "break":
                            return
                        time.sleep(0.02)
                        data = data[act[1] - start:]
                    other[s].sendall(data)
        except OSError:
            pass
        finally:
            a.close()
            b.close()

    def drop(self):
        socks, self.socks = self.socks, []
        for pair in socks:
            for s in pair:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def start(binary, name, text):
    path = os.path.join(TMP, name + ".cfg")
    with open(path, "w") as f:
        f.write(text)
    log = open(os.path.join(TMP, name + ".log"), "ab")
    return subprocess.Popen(["timeout", "120", binary, "-db", "-f", path], stdout=log, stderr=log)


def stop(process):
    process.terminate()
    process.wait()


DEFAULTS = """global
    expose-experimental-directives
defaults
    mode http
    log stdout format raw local0
    option httplog
    timeout connect 2s
    timeout client 20s
    timeout server 20s
"""


def edge_config(pub, priv, tls, certs):
    bind, server, rule = "proto h2", "", "tcp-request session attach-srv be-reverse/dev"
    if tls:
        bind = f"ssl crt {certs}/common.pem verify required ca-verify-file {certs}/ca-auth.crt alpn h2"
        server = "ssl sni hdr(x-name) verify none"
        rule += " name ssl_c_s_dn(CN)"
    return f"""{DEFAULTS}
frontend pub
    bind 127.0.0.1:{pub}
    default_backend be-reverse
backend be-reverse
    server dev rhttp@ {server}
frontend priv
    bind 127.0.0.1:{priv} {bind}
    {rule}
"""


def dev_config(relay, origin, tls, certs, lines, nbconn):
    server = "proto h2"
    if tls:
        server = f"ssl crt {certs}/client1.pem verify none alpn h2"
    binds = "".join(f"    bind rhttp@be-pre/srv nbconn {nbconn}\n" for _ in range(lines))
    return f"""{DEFAULTS}
frontend fe
{binds}    default_backend be
backend be-pre
    server srv 127.0.0.1:{relay} {server}
backend be
    server app 127.0.0.1:{origin}
"""


def request(port, path, body=None, name="client1"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        c.request("POST" if body is not None else "GET", path, body, {"x-name": name})
        r = c.getresponse()
        data = r.read()
        return f"{r.status} {len(data)} {hashlib.sha256(data).hexdigest()[:8]}"
    except (OSError, http.client.HTTPException) as e:
        return type(e).__name__
    finally:
        c.close()


def until_ok(port, limit=8.0):
    """Whether a request is answered within `limit` seconds."""
    end = time.time() + limit
    while time.time() < end:
        if request(port, "/n/251").startswith("200"):
            return True
        time.sleep(0.05)
    return False


def pairing(edge, dev, certs, origin, tls):
    out = []
    pub, priv = free_port(), free_port()
    relay = Relay(priv)
    edge_cfg = edge_config(pub, priv, tls, certs)
    e = start(edge, "edge", edge_cfg)
    time.sleep(0.3)
    out.append(f"no connection: {request(pub, '/n/251')}")
    d = start(dev, "dev", dev_config(relay.port, origin, tls, certs, 1, 2))
    out.append(f"attached: {until_ok(pub)}")
    for path in ["/n/0", "/n/251", "/n/100400", "/n/3012000"]:
        out.append(f"GET {path}: {request(pub, path)}")
    out.append(f"POST 1MB: {request(pub, '/p', os.urandom(1) * 1000000)[:6]}")
    with ThreadPoolExecutor(10) as pool:
        got = sorted(pool.map(lambda i: request(pub, f"/n/{251 * (i % 7)}"), range(100)))
    statuses = collections.Counter(g[:3] for g in got)
    out.append(f"100 at once: only {sorted(statuses)}, most refused: {statuses['503'] > 50}")
    if tls:
        out.append(f"other name: {request(pub, '/n/251', name='client99')}")
    stop(d)
    time.sleep(0.3)
    out.append(f"dev gone: {request(pub, '/n/251')}")
    d = start(dev, "dev", dev_config(relay.port, origin, tls, certs, 1, 2))
    out.append(f"dev back: {until_ok(pub)}")
    stop(e)
    relay.drop()
    time.sleep(1.5)
    e = start(edge, "edge", edge_cfg)
    out.append(f"edge back: {until_ok(pub)}")
    stop(d)

    if not tls:
        # Each new connection is cut at the next place; the line makes another
        # as soon as this one is dropped.
        places = [(way, at, "split") for way, n in [("dev", 68), ("edge", 45)] for at in range(1, n)]
        relay.plan = list(places)
        d = start(dev, "dev", dev_config(relay.port, origin, tls, certs, 1, 1))
        failed = []
        for place in places:
            if not until_ok(pub, 5):
                failed.append(place)
            relay.drop()
            time.sleep(0.03)
        out.append(f"split at {len(places)} places: failed at {failed}")
        out.append(f"places reached: {len(places) - len(relay.plan)}")
        stop(d)
        relay.drop()
        places = [(way, at, "break") for way, n in [("dev", 68), ("edge", 40)] for at in range(1, n)]
        relay.plan = list(places)
        d = start(dev, "dev", dev_config(relay.port, origin, tls, certs, 16, 1))
        end = time.time() + 30
        while relay.plan and time.time() < end:
            time.sleep(0.2)
        out.append(f"broken off at {len(places)} places: {len(relay.plan)} left")
        out.append(f"answers after: {until_ok(pub)}")
        stop(d)
    stop(e)
    return out


def main():
    reference, ours = sys.argv[1], sys.argv[2]
    certs = os.path.join(reference, "reg-tests/connection/certs")
    binary = {"C": os.path.join(reference, "haproxy"), "O": os.path.abspath(ours)}
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    origin.daemon_threads = True
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    differ = False
    for tls in (False, True):
        expected = None
        for name in sys.argv[3:] or ["CC", "CO", "OC", "OO"]:
            got = pairing(binary[name[0]], binary[name[1]], certs, origin.server_port, tls)
            if expected is None:
                expected = got
                print(f"== {name}{' TLS' if tls else ''}", *got, sep="\n")
            elif got != expected:
                differ = True
                print(f"== {name}{' TLS' if tls else ''} differs:")
                print(*(f"{a}   <>   {b}" for a, b in zip(expected, got) if a != b), sep="\n")
            else:
                print(f"== {name}{' TLS' if tls else ''}: the same")
    print("logs and configurations:", TMP)
    return differ


if __name__ == "__main__":
    sys.exit(main())
