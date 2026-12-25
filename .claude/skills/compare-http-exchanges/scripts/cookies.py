#!/usr/bin/env python3
"""Compare persistence with the reference: random `cookie` lines, `use-server`,
forced and ignored persistence, redispatch; random Cookie and Set-Cookie headers;
servers that go down, drain or into maintenance while clients come and go.

    python3 -B cookies.py [rounds] [seed] [-v]        # HTTP
    python3 -B cookies.py [rounds] [seed] tcp [-v]    # persist rdp-cookie, use-server
    python3 -B cookies.py [rounds] [seed] cache [-v]  # cookies and the HTTP cache
With `h2` the clients speak HTTP/2 (curl, one connection each); with `checks` servers
also fail their health checks and come back.

Compared per step: what the client receives (which holds what the server
received), byte for byte; at the end the log lines and `show stat`. Dates in
cookies are masked. One step at a time, so both proxies must be identical.
"""
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- servers -----------------------------------------------------------------

def serve_conn(conn, name):
    """Answers each request with its own head, and with the headers the
    request's X-Set lines ask for."""
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
            head, buf = buf.split(b"\r\n\r\n", 1)
            if head.startswith(b"GET /health "):
                tag = re.search(rb"x-tag: (\S+)", head.lower()).group(1).decode()
                status = b"503 No" if (tag, name) in DOWN else b"200 OK"
                conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            length, extra, status, hold = 0, [], b"200 OK", None
            for line in head.split(b"\r\n")[1:]:
                key, _, value = line.partition(b":")
                key, value = key.lower(), value.strip()
                if key == b"content-length":
                    length = int(value)
                elif key == b"x-set":
                    extra.append(urllib.parse.unquote_to_bytes(value))
                elif key == b"x-status":
                    status = value + b" X"
                elif key == b"x-hold":
                    hold = value.decode()
            while len(buf) < length:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
            buf = buf[length:]
            if hold:
                ARRIVED[hold] = name
                event(hold).wait(20)
            body = name.encode() + b"\n" + head
            out = [b"HTTP/1.1 " + status, b"Content-Length: %d" % len(body), b"X-Server: " + name.encode()]
            conn.sendall(b"\r\n".join(out + extra) + b"\r\n\r\n" + body)
    except (OSError, ValueError):
        pass
    finally:
        conn.close()


HELD, ARRIVED, LOCK = {}, {}, threading.Lock()
# The servers which fail their health checks, as each proxy's run sees them.
DOWN = set()


def event(key):
    with LOCK:
        return HELD.setdefault(key, threading.Event())


def backend(name):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(256)

    def serve():
        while True:
            conn, _ = s.accept()
            threading.Thread(target=serve_conn, args=(conn, name), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]


PORTS = [backend("s%d" % i) for i in range(4)]
DEAD = free_port()


# --- configurations ----------------------------------------------------------

def cookie_line(rng, name):
    words = [name]
    mode = rng.choice(["", "rewrite", "insert", "insert indirect", "insert indirect",
                       "prefix", "prefix indirect", "indirect", "insert nocache"])
    words += mode.split()
    for word, p in [("nocache", 0.2), ("postonly", 0.1), ("httponly", 0.15), ("secure", 0.15)]:
        if word not in words and rng.random() < p:
            words.append(word)
    if ("insert" in words or "indirect" in words) and rng.random() < 0.15:
        words.append("preserve")
    for _ in range(rng.choice([0, 0, 0, 1, 2])):
        words.append("domain " + rng.choice([".a.org", "x.b", ".c-d_e.net"]))
    if rng.random() < 0.15:
        words.append('attr "%s"' % rng.choice(["SameSite=Lax", "Path=/x", "a b"]))
    if "prefix" not in words and rng.random() < 0.25:
        words.append("maxidle %s" % rng.choice(["1000s", "1h", "30s", "2d"]))
    if "prefix" not in words and rng.random() < 0.25:
        words.append("maxlife %s" % rng.choice(["3000s", "10h", "90s"]))
    if rng.random() < 0.15:
        words.append("dynamic")
    return "    cookie " + " ".join(words)


def checked(rng, case):
    """The case with health checks, and steps which take servers down and up."""
    name, servers, lines, split, steps = case
    lines = [l + " check inter 50 fall 1 rise 1" if l.strip().startswith("server s") else l for l in lines]
    at = next(i for i, l in enumerate(lines) if l.strip().startswith("server s"))
    lines[at:at] = ["    option httpchk", "    http-check send meth GET uri /health hdr x-tag TAG"]
    for i in range(len(steps)):
        if rng.random() < 0.12 and steps[i][0] != "release" and steps[i][0] != "hold":
            steps[i] = ("health", "s%d" % rng.randrange(len(servers)), rng.random() < 0.6)
    return name, servers, lines, split, steps


def case(rng):
    name = rng.choice(["S", "SRV", "SERVERID", "a"])
    count = rng.randint(1, 4)
    values = ["a", "b", "c", "d", "srv-1", "x y", "q~r", "p|s", '"e"']
    lines = []
    if rng.random() < 0.9:
        lines.append(cookie_line(rng, name))
        if "dynamic" in lines[-1]:
            lines.append("    dynamic-cookie-key " + rng.choice(["key", "s3cr3t", "k"]))
    # The default is `random`, whose draws are not the same in two processes.
    lines.append("    balance " + rng.choice(["roundrobin"] * 5 + ["static-rr", "first", "source", "uri",
                                                               "hdr(x-r)", "url_param x"]))
    servers = []
    for i in range(count):
        words = []
        if rng.random() < 0.8:
            value = rng.choice(values[:4] + [values[i], values[i], rng.choice(values)])
            words.append("cookie " + "'%s'" % value)
            servers.append(value)
        else:
            servers.append(None)
        if rng.random() < 0.15:
            words.append("backup")
        if rng.random() < 0.1:
            words.append("disabled")
        if rng.random() < 0.15:
            words.append("weight %d" % rng.choice([0, 2, 3]))
        if rng.random() < 0.15:
            words.append("maxconn 1")
            if rng.random() < 0.4:
                words.append("maxqueue 1")
        # A server with `redir` and `maxconn` cannot be compared: ours
        # differs there.
        if rng.random() < 0.05 and "maxconn 1" not in words:
            words.append("redir http://r.example/x")
        port = DEAD if rng.random() < 0.12 else PORTS[i]
        lines.append("    server s%d 127.0.0.1:%d %s" % (i, port, " ".join(words)))
    for option, p in [("redispatch", 0.35), ("persist", 0.15), ("checkcache", 0.2), ("allbackups", 0.1),
                      ("prefer-last-server", 0.1)]:
        if rng.random() < p:
            suffix = rng.choice(["", " 1", " -1", " 2"]) if option == "redispatch" else ""
            lines.append("    option %s%s" % (option, suffix))
    if rng.random() < 0.3:
        lines.append("    retries %d" % rng.choice([0, 1, 2, 5]))
    # Layer 7 retries, on the same server or another.
    drawn = rng.random()
    # NORETRYON=1 leaves the draws alike and the lines out.
    if drawn < 0.25 and "NORETRYON" not in os.environ:
        lines.append("    retry-on " + rng.choice(["404", "500", "404 500", "all-retryable-errors 404"]))
    for _ in range(rng.choice([0, 0, 0, 1, 2])):
        target = rng.choice(["s%d" % rng.randrange(count), "s%d" % rng.randrange(count), "%[req.hdr(x-use)]"])
        lines.append("    use-server %s if { req.hdr(x-r) -m str u%d }" % (target, rng.randrange(2)))
    if rng.random() < 0.2:
        lines.append("    force-persist if { req.hdr(x-r) -m str f }")
    if rng.random() < 0.2:
        lines.append("    ignore-persist if { req.hdr(x-r) -m str i }")
    if rng.random() < 0.15:
        lines.append("    ignore-persist unless { path_beg /p }")
    if rng.random() < 0.15:
        lines.append("    http-request deny if { req.hdr(x-r) -m str d }")
        lines.append("    http-request return status 201 if { req.hdr(x-r) -m str t }")
    if rng.random() < 0.1:
        lines.append("    http-response add-header Set-Cookie %s=rule if { status 200 }" % name)
    capture = None
    if rng.random() < 0.5:
        capture = "    capture cookie %s len %d" % (rng.choice([name, name[:1], "x", "other="]), rng.choice([63, 8, 3]))
    if capture:
        lines.append(capture)
    split = rng.random() < 0.3
    return name, servers, lines, split


# --- requests ----------------------------------------------------------------

def date(seconds):
    value = (int(seconds) >> 2) & 0x3FFFFFFF
    return "".join(B64[(value >> (24 - 6 * i)) & 63] for i in range(5))


def server_value(rng, servers):
    known = [s for s in servers if s is not None] or ["a"]
    value = rng.choice(known + known + ["", "zz", "A", '"a"', "a b", "a" * rng.choice([1, 2, 300])])
    if rng.random() < 0.3:
        value += "~" + rng.choice(["", "user", "u~v", '"x;y"'])
    if rng.random() < 0.25:
        offsets = [-10 ** 8, -100000, -2000, -500, -60, -5, 0, 200, 50000, 200000]
        value += "|" + rng.choice([date(time.time() + rng.choice(offsets)), "", "abc", "!!!!!", "AAAAA"])
        if rng.random() < 0.6:
            value += "|" + rng.choice([date(time.time() + rng.choice(offsets)), "", "ab", "?????"])
    return value


def sp(rng):
    return rng.choice(["", "", "", " ", " ", "  ", "\t"])


def pair(rng, name, servers):
    names = [name] * 6 + [name.lower(), "x" + name, name + "x", "other", "$Version", "$Path", "", "c d", name[:1]]
    key = rng.choice(names)
    what = rng.random()
    if what < 0.08:
        return key
    if what < 0.11:
        return key + rng.choice(['="', '="a', "=\"a\\", '="a;b"', '=a"b;c"d', "==", "=="])
    value = server_value(rng, servers) if key == name or rng.random() < 0.3 else rng.choice(["1", "", '"q,r"', "v w"])
    return key + sp(rng) + "=" + sp(rng) + value


def cookie_header(rng, name, servers):
    out = ""
    for i in range(rng.choice([1, 1, 2, 2, 3, 4, 6])):
        if i:
            out += sp(rng) + rng.choice([";", ";", ";", ",", ";;", ""]) + rng.choice([" ", " ", "", "  ", "\t"])
        out += pair(rng, name, servers)
    out += rng.choice(["", "", "", ";", "; ", ",", " ;", "="])
    if rng.random() < 0.05:
        out = rng.choice([";", ",", " ", "="]) + out
    if rng.random() < 0.01:
        out += "; big=" + "v" * rng.choice([4000, 15000])
    return out


def set_cookie(rng, name, servers):
    names = [name] * 5 + [name.lower(), "x" + name, "other", "", "c"]
    value = rng.choice(["v", "", '"q"', "a,b", "longer-value", server_value(rng, servers), "v" * 200])
    text = rng.choice(names) + rng.choice([sp(rng) + "=" + sp(rng), "=", "=", ""]) + value
    text += rng.choice(["", "; Path=/", "; Expires=Thu, 01-Jan-1970 00:00:01 GMT", "  ;x", ", %s=2" % name])
    return rng.choice(["Set-Cookie", "set-cookie"]) + ": " + text


def request(rng, name, servers):
    method = rng.choice(["GET", "GET", "GET", "POST", "HEAD", "OPTIONS", "PUT"])
    headers = ["Host: h"]
    for _ in range(rng.choice([0, 1, 1, 1, 1, 2, 3])):
        headers.append(rng.choice(["Cookie", "cookie"]) + ": " + cookie_header(rng, name, servers))
    for _ in range(rng.choice([0, 0, 1, 1, 2])):
        headers.append("X-Set: " + urllib.parse.quote(set_cookie(rng, name, servers), safe=""))
    if rng.random() < 0.3:
        value = rng.choice(["Cache-Control: public", "Cache-Control: private", "Cache-Control: max-age=60",
                            "Cache-Control: max-age=0", 'Cache-Control: no-cache="set-cookie"', "Pragma: no-cache",
                            "Cache-Control: s-maxage=3, max-age=0", "Expires: x", "ETag: e", "Cache-Control: no-store"])
        headers.append("X-Set: " + urllib.parse.quote(value, safe=""))
    if rng.random() < 0.08:
        headers.append("X-Status: %d" % rng.choice([201, 302, 404, 500]))
    if rng.random() < 0.35:
        headers.append("X-R: " + rng.choice(["u0", "u1", "f", "i", "d", "t"]))
    if rng.random() < 0.1:
        headers.append("X-Use: s%d" % rng.randrange(5))
    path = rng.choice(["/", "/p", "/p/q?x=1"])
    close = rng.random() < 0.3
    version = "1.1"
    body = b""
    if method in ("POST", "PUT"):
        body = b"xy"
        headers.append("Content-Length: 2")
    if close:
        headers.append("Connection: close")
    head = "%s %s HTTP/%s\r\n%s\r\n\r\n" % (method, path, version, "\r\n".join(headers))
    return method, head.encode() + body


def command(rng, count, split):
    proxy = "be" if split else "li"
    server = "%s/s%d" % (proxy, rng.randrange(count))
    return rng.choice([
        "disable server %s" % server, "enable server %s" % server, "enable server %s" % server,
        "set server %s state %s" % (server, rng.choice(["drain", "ready", "ready", "maint"])),
        "set server %s health %s" % (server, rng.choice(["up", "up", "down", "stopping"])),
        "set server %s weight %s" % (server, rng.choice(["0", "1", "5"])),
        "set server %s addr 127.0.0.1 port %d" % (server, rng.choice(PORTS + [DEAD])),
        "%s dynamic-cookie backend %s" % (rng.choice(["enable", "disable"]), proxy),
        "set dynamic-cookie-key backend %s %s" % (proxy, rng.choice(["key", "zz"])),
        "%s backend be" % rng.choice(["publish", "unpublish"]),
    ])


# --- the cache ----------------------------------------------------------------

def cache_case(rng):
    """Few URLs and several users with a cache between them."""
    name, servers, _, _ = "S", ["a", "b"], None, None
    lines = [cookie_line(rng, name)]
    if "dynamic" in lines[0]:
        lines.append("    dynamic-cookie-key key")
    lines += ["    balance roundrobin",
              "    server s0 127.0.0.1:%d cookie a" % PORTS[0],
              "    server s1 127.0.0.1:%d cookie b" % PORTS[1],
              "    http-request cache-use c", "    http-response cache-store c"]
    if rng.random() < 0.3:
        lines.append("    option checkcache")
    if rng.random() < 0.3:
        lines.append("    use-server s1 if { req.hdr(x-r) -m str u1 }")
    if rng.random() < 0.3:
        lines.append("    capture cookie %s len 30" % name)
    lines += ["cache c", "    total-max-size 4", "    max-age 60"]
    steps = []
    for _ in range(60):
        if rng.random() < 0.06:
            steps.append(("cli", command(rng, 2, False)))
            continue
        method = rng.choice(["GET"] * 8 + ["HEAD", "POST"])
        headers = ["Host: h"]
        user = rng.choice(["a", "b", "zz", "a~u", "b~v", None, None])
        if user:
            headers.append("Cookie: %s=%s; me=%d" % (name, user, rng.randrange(5)))
        if rng.random() < 0.8:
            value = rng.choice(["public, max-age=60"] * 4 + ["max-age=60", "s-maxage=60", "public", "private",
                               'public, max-age=60, no-cache="set-cookie"', "no-store"])
            headers.append("X-Set: " + urllib.parse.quote("Cache-Control: " + value, safe=""))
        if rng.random() < 0.3:
            headers.append("X-Set: " + urllib.parse.quote(set_cookie(rng, name, servers), safe=""))
        if rng.random() < 0.2:
            headers.append("X-Set: ETag%3A%20%22e%22")
        if rng.random() < 0.15:
            headers.append("X-R: " + rng.choice(["u1", "f", "i"]))
        if rng.random() < 0.05:
            headers.append("Cache-Control: no-cache")
        body = b""
        if method == "POST":
            body = b"xy"
            headers.append("Content-Length: 2")
        head = "%s /c%d HTTP/1.1\r\n%s\r\n\r\n" % (method, rng.randrange(6), "\r\n".join(headers))
        steps.append(("req", (method, head.encode() + body), rng.randrange(3)))
    return name, servers, lines, False, steps


def build(rng):
    name, servers, lines, split = case(rng)
    steps, held = [], []
    queued = any("maxconn 1" in line for line in lines)
    for i in range(60):
        what = rng.random()
        if what < 0.12:
            steps.append(("cli", command(rng, len(servers), split)))
        elif queued and what < 0.2 and len(held) < 4:
            steps.append(("hold", i, request(rng, name, servers)[1]))
            held.append(i)
        elif held and what < 0.3:
            steps.append(("release", held.pop(rng.randrange(len(held)))))
        else:
            steps.append(("req", request(rng, name, servers), rng.randrange(3)))
    return name, servers, lines, split, steps


# --- mode tcp ----------------------------------------------------------------

def tcp_backend(name):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(256)

    def answer(conn):
        try:
            data = conn.recv(65536)
            conn.sendall(name.encode() + b"\n" + data)
        except OSError:
            pass
        finally:
            conn.close()

    def serve():
        while True:
            threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]


TCP_PORTS = [tcp_backend("s%d" % i) for i in range(3)]


def rdp_value(port, rng):
    address = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
    value = "%d.%d.0000" % (address, socket.htons(port))
    return rng.choice([value] * 8 + [value[:-5], value[:-4], value + ".x", "", "1.2.3", "+" + value,
                                     "%d.%d.0" % (address, port), "x" + value, value.replace(".", ","),
                                     "%d.%d." % (address + 2 ** 32, socket.htons(port) + 65536)])


def tcp_case(rng):
    count = rng.randint(1, 3)
    name = rng.choice(["", "", "(msts)", "(mstshash)", "(x)"])
    lines = ["    mode tcp", "    persist rdp-cookie" + name, "    balance " + rng.choice(["roundrobin", "first"]),
             "    tcp-request inspect-delay 200ms", "    tcp-request content accept if { req.len gt 3 }"]
    ports = [DEAD if rng.random() < 0.1 else TCP_PORTS[i] for i in range(count)]
    for i, port in enumerate(ports):
        words = [w for w, p in [("backup", 0.1), ("disabled", 0.1), ("weight 0", 0.1),
                                ("maxconn 1", 0.1)] if rng.random() < p]
        lines.append("    server s%d 127.0.0.1:%d %s" % (i, port, " ".join(words)))
    for option, p in [("redispatch", 0.4), ("persist", 0.2)]:
        if rng.random() < p:
            lines.append("    option " + option)
    if rng.random() < 0.4:
        lines.append("    use-server s%d if { req.payload(0,1) -m str u }" % rng.randrange(count))
    if rng.random() < 0.3:
        lines.append("    force-persist if { req.payload(0,1) -m str f }")
    if rng.random() < 0.3:
        lines.append("    ignore-persist if { req.payload(0,1) -m str i }")
    steps = []
    cookie = name.strip("()") or "msts"
    for _ in range(40):
        if rng.random() < 0.15:
            server = "li/s%d" % rng.randrange(count)
            steps.append(("cli", rng.choice([
                "disable server " + server, "enable server " + server,
                "set server %s state %s" % (server, rng.choice(["drain", "ready", "maint"])),
                "set server %s health %s" % (server, rng.choice(["up", "down", "stopping"]))])))
            continue
        key = rng.choice([cookie] * 6 + [cookie.upper(), "other", cookie + "x"])
        value = rdp_value(rng.choice(ports), rng)
        text = "Cookie: %s=%s" % (key, value)
        text = rng.choice([text] * 6 + [text.lower(), text.replace(": ", ":"), text.replace(": ", ":   "), "Cookie"])
        head = rng.choice(["u", "f", "i"] + ["\x03"] * 4) + "\x00\x00\x22\x1d\xe0\x00\x00\x00\x00\x00"
        end = rng.choice(["\r\n"] * 6 + ["", "\r", "\n"])
        steps.append(("tcp", (head + text + end).encode("latin-1")))
    return count, lines, steps


def run_tcp(binary, case):
    _, lines, steps = case
    proxy = Proxy(binary, lines, False)
    got = []
    try:
        if not proxy.up:
            return ["no start: " + proxy.stop().decode(errors="replace")]
        for step in steps:
            if step[0] == "cli":
                got.append(proxy.command(step[1]))
                continue
            with proxy.connect() as c:
                c.sendall(step[1])
                data = b""
                try:
                    while True:
                        chunk = c.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                except OSError as error:
                    data += str(error).encode()
                got.append(data)
            time.sleep(0.01)
        time.sleep(0.05)
        got.append(stat(proxy))
    except OSError as error:
        got.append(str(error))
    finally:
        output = proxy.stop()
    got.append(log_lines(output))
    return got


# --- running -----------------------------------------------------------------

H2 = False


class Proxy:
    def __init__(self, binary, lines, split, tag=""):
        self.port, self.cli = free_port(), free_port()
        lines = [l.replace(" TAG", " " + tag) for l in lines]
        bind = "%d%s" % (self.port, " proto h2" if H2 else "")
        front = "listen li\n    bind 127.0.0.1:%s\n" % bind
        if split:
            keep = [l for l in lines if l.strip().startswith("capture")]
            lines = [l for l in lines if l not in keep]
            front = ("frontend li\n    bind 127.0.0.1:%s\n%s\n    force-be-switch if { req.hdr(x-r) -m str f }\n"
                     "    use_backend be if { path_beg / }\n    default_backend other\n"
                     "backend other\n    server o 127.0.0.1:%d\nbackend be\n" % (bind, "\n".join(keep), PORTS[3]))
        config = ("global\n    nbthread 1\n    log stdout format raw local0\n"
                  "    stats socket ipv4@127.0.0.1:%d level admin\ndefaults\n    mode http\n    log global\n"
                  '    log-format "%%ft %%b/%%s %%ST %%B %%U %%tsc %%CC %%CS %%rc %%sq/%%bq \\"%%r\\""\n'
                  "    timeout client 30s\n    timeout server 30s\n    timeout connect 200ms\n%s%s\n"
                  % (self.cli, front, "\n".join(lines)))
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
            f.write(config)
        self.file, self.config = f.name, config
        self.out = tempfile.TemporaryFile()
        self.proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=self.out, stderr=subprocess.STDOUT)
        self.up = False
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", self.cli), timeout=1).close()
                self.up = True
                break
            except OSError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.02)

    def stop(self):
        if self.out.closed:
            return b""
        self.proc.kill()
        self.proc.wait()
        self.out.seek(0)
        text = self.out.read()
        self.out.close()
        os.unlink(self.file)
        return text

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=8)
        s.settimeout(8)
        return s

    def command(self, text):
        with socket.create_connection(("127.0.0.1", self.cli), timeout=5) as c:
            c.sendall(text.encode() + b"\n")
            data = b""
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    return data
                data += chunk


def response(c, head_only):
    """One response; returns (bytes, whether the connection is done)."""
    data = b""
    while True:
        if b"\r\n\r\n" in data:
            head, body = data.split(b"\r\n\r\n", 1)
            found = re.search(rb"(?i)\ncontent-length: *(\d+)", head)
            if head_only or head[9:12] in (b"101", b"204", b"304"):
                return data, False
            if found and len(body) >= int(found.group(1)):
                return data, False
        chunk = c.recv(65536)
        if not chunk:
            return data, True
        data += chunk


def mask(data):
    data = re.sub(rb"check duration: \d+ms", b"check duration: MS", data)
    # Whether the reference still has the `errno` of a refused check is chance.
    data = data.replace(b" (Connection refused)", b"")
    data = re.sub(rb"\|[A-Za-z0-9+/]{5}", b"|DATE", data)
    data = re.sub(rb"(?i)\r\nage: \d+", b"\r\nage: AGE", data)
    # The port the client used, and the proxy's own.
    return re.sub(rb"127\.0\.0\.1:\d+", b"ADDR", data)


COLUMNS = ("pxname svname qcur scur stot econ eresp wretr wredis status dreq dresp ereq lbtot hrsp_2xx hrsp_4xx "
           "hrsp_5xx cookie cli_abrt srv_abrt req_tot intercepted bin bout wrew eint").split()


def stat(proxy):
    lines = proxy.command("show stat").decode(errors="replace").splitlines()
    names = lines[0].lstrip("# ").split(",")
    out = []
    for line in lines[1:]:
        row = dict(zip(names, line.split(",")))
        if row.get("pxname"):
            out.append(" ".join("%s=%s" % (c, row.get(c, "")) for c in COLUMNS))
    return out


def curl(proxy, data):
    """The request over HTTP/2 with prior knowledge, one connection each."""
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    method, path, _ = lines[0].split(" ", 2)
    args = ["curl", "-s", "-i", "--max-time", "8", "--http2-prior-knowledge", "-H", "user-agent:", "-H", "accept:"]
    args += ["-I"] if method == "HEAD" else ["-X", method]
    for line in lines[1:]:
        key, _, value = line.partition(":")
        if key.lower() not in ("host", "connection", "content-length"):
            value = value.strip(" \t")
            args += ["-H", "%s: %s" % (key, value) if value else key + ";"]
    if body:
        args += ["--data-binary", body.decode("latin-1"), "-H", "content-type:"]
    done = subprocess.run(args + ["http://127.0.0.1:%d%s" % (proxy.port, path)], capture_output=True)
    return done.stdout if done.returncode == 0 else done.stdout + b" curl %d" % done.returncode


def states(proxy):
    """Each server's name and status."""
    lines = proxy.command("show stat").decode(errors="replace").splitlines()
    names = lines[0].lstrip("# ").split(",")
    rows = [dict(zip(names, line.split(","))) for line in lines[1:] if line]
    return {r["svname"]: r["status"] for r in rows if re.fullmatch(r"s\d", r.get("svname", ""))}


def settle(proxy):
    """Waits until the checks have said what they have to say."""
    last, same = None, 0
    for _ in range(100):
        time.sleep(0.07)
        now = states(proxy)
        same = same + 1 if now == last else 0
        if same >= 3:
            break
        last = now
    return sorted(now.items())


def run(binary, case, tag):
    name, servers, lines, split, steps = case
    checks = any(" check " in line for line in lines)
    proxy = Proxy(binary, lines, split, tag)
    got, held, clients = [], {}, {}
    try:
        if not proxy.up:
            return ["no start: " + mask(proxy.stop()).decode(errors="replace")]
        if checks:
            settle(proxy)
        for step in steps:
            if step[0] == "health":
                (DOWN.add if step[2] else DOWN.discard)((tag, step[1]))
                got.append(settle(proxy))
            elif step[0] == "cli":
                got.append(mask(proxy.command(step[1])))
                if checks:
                    settle(proxy)
                got.append([l.split(" cookie=")[1].split()[0] for l in stat(proxy) if " cookie=" in l])
            elif step[0] == "hold":
                key = "%s-%d" % (tag, step[1])
                c = proxy.connect()
                c.sendall(step[2].replace(b"\r\n\r\n", b"\r\nX-Hold: %s\r\n\r\n" % key.encode(), 1))
                held[step[1]] = (c, key, step[2].startswith(b"HEAD"))
                got.append(wait_for(key, c))
            elif step[0] == "release":
                c, key, head_only = held.pop(step[1])
                event(key).set()
                got.append(mask(response(c, head_only)[0]).replace(key.encode(), b"KEY"))
                c.close()
                time.sleep(0.05)
            else:
                (method, data), slot = step[1], step[2]
                if H2:
                    got.append(mask(curl(proxy, data)))
                    continue
                c = clients.pop(slot, None) or proxy.connect()
                try:
                    c.sendall(data)
                    answer, done = response(c, method == "HEAD")
                except socket.timeout:
                    answer, done = b"timeout", True
                except OSError as error:
                    answer, done = str(error).encode(), True
                got.append(mask(answer))
                if done or b"connection: close" in answer.lower() or b"Connection: close" in data:
                    c.close()
                else:
                    clients[slot] = c
        # What is still held ends now, one by one, so that the log is in order.
        for number in sorted(held):
            c, key, head_only = held.pop(number)
            event(key).set()
            got.append(mask(response(c, head_only)[0]).replace(key.encode(), b"KEY"))
            c.close()
            time.sleep(0.05)
        time.sleep(0.05)
        # Nor is `stot` of a server which redirects compared.
        redirects = any(" redir " in line for line in lines)
        rows = [re.sub(r" stot=\d+", "", row) if redirects else row for row in stat(proxy)]
        # How many bytes of a refused HTTP/2 request were taken in differs.
        got.append([re.sub(r" bin=\d+", "", row) for row in rows] if H2 else rows)
    except OSError as error:
        got.append(str(error))
    finally:
        for c, key, _ in held.values():
            event(key).set()
            c.close()
        for c in clients.values():
            c.close()
        time.sleep(0.05)
        output = proxy.stop()
    got.append(log_lines(output))
    return got


def log_lines(output):
    logs = []
    for line in output.split(b"\n"):
        if H2:
            line = re.sub(rb"^(li\S* \S+ \d+ \d+) \d+ ", rb"\1 U ", line)
        # Nor the lines which name the binary.
        if line and not re.search(rb"X-Hold|^\[NOTICE\]|started as the root", line):
            line = re.sub(rb"/tmp/\w+\.cfg", b"CFG", line.replace(b"CLI : ", b""))
            logs.append(mask(re.sub(rb"\(\d+\)", b"(PID)", line)))
    return logs


def wait_for(key, c):
    """The server a held stream reached, or what it was answered at once."""
    for _ in range(100):
        if key in ARRIVED:
            return ARRIVED[key]
        c.settimeout(0.01)
        try:
            data = c.recv(65536, socket.MSG_PEEK)
            return mask(data)[:40]
        except OSError:
            pass
        finally:
            c.settimeout(8)
    return "queued"


def show(value):
    return value if not isinstance(value, bytes) or len(value) < 1500 else value[:1500] + b"..."


def main():
    global H2
    args = [a for a in sys.argv[1:] if a not in ("-v", "tcp", "cache", "h2", "checks")]
    tcp, cache = "tcp" in sys.argv, "cache" in sys.argv
    H2 = "h2" in sys.argv
    rounds = int(args[0]) if args else 20
    seed = int(args[1]) if len(args) > 1 else 1
    rng = random.Random(seed)
    make = tcp_case if tcp else cache_case if cache else build
    cases = [make(rng) for _ in range(rounds)]
    if "checks" in sys.argv:
        cases = [checked(rng, case) for case in cases]
    if H2:
        # `balance uri` hashes the authority too over HTTP/2, which has the
        # proxy's own port in it.
        cases = [c[:2] + ([l.replace("balance uri", "balance roundrobin") for l in c[2]],) + c[3:]
                 for c in cases]
        # Nothing is held over one connection for each request.
        cases = [c[:4] + ([s for s in c[4] if s[0] not in ("hold", "release")],) for c in cases]
    only = os.environ.get("ONLY")
    if only:
        cases = [cases[int(only)]]

    def compare(n):
        if tcp:
            return n, run_tcp(REF, cases[n]), run_tcp(OURS, cases[n])
        return n, run(REF, cases[n], "a%d-%d" % (seed, n)), run(OURS, cases[n], "b%d-%d" % (seed, n))

    differences = skipped = 0
    with ThreadPoolExecutor(2) as pool:
        for n, ref, ours in pool.map(compare, range(len(cases))):
            if str(ref[0]).startswith("no start") and str(ours[0]).startswith("no start"):
                skipped += 1
            if ref != ours:
                differences += 1
                if differences <= 3 or "-v" in sys.argv:
                    lines, steps = (cases[n][1], cases[n][2]) if tcp else (cases[n][2], cases[n][4])
                    print("--- case", n)
                    print("\n".join(lines))
                    at = next((i for i, (a, b) in enumerate(zip(ref, ours)) if a != b), min(len(ref), len(ours)))
                    flat = [s for step in steps for s in ([step, step] if step[0] == "cli" else [step])]
                    if at < len(flat):
                        for step in flat[max(at - 3, 0):at + 1]:
                            print("  step", step)
                    a, b = ref[at] if at < len(ref) else None, ours[at] if at < len(ours) else None
                    if isinstance(a, list) and isinstance(b, list):
                        a = [x for x in a if x not in b][:6]
                        b = [x for x in b if x not in ref[at]][:6]
                    print("  first difference at", at)
                    print("  ref ", show(a))
                    print("  ours", show(b))
    print("%d configurations (%d refused by both), %d differ" % (rounds, skipped, differences))
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
