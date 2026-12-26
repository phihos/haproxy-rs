#!/usr/bin/env python3
"""Random requests and responses through the cache of the reference and ours, and diff what the client gets, what the
server is asked, the statistics and `show cache`.

    cache.py ROUNDS SEED [profile...]     profiles: plain check vary evict hints comp two
    cache.py -v ...                       print the exchanges of a differing round

A request carries the response the server is to give (X-Spec), and the server numbers its responses, so a body tells
which response was served. Run from the repository; `OURS` and `REF` name the binaries.
"""
import base64, json, os, random, re, socket, subprocess, sys, tempfile, threading, time, gzip
from email.utils import formatdate

HERE = os.path.dirname(os.path.abspath(__file__))
OURS = os.environ.get("OURS", "target/debug/haproxy")
REF = os.environ.get("REF")
if not REF:
    out = subprocess.run([sys.executable, os.path.join(HERE, "../../catch-up/scripts/port.py"), "where"],
                         capture_output=True, text=True).stdout
    REF = re.search(r"\./haproxy\): (\S+)", out).group(1) + "/haproxy"


class Server:
    def __init__(self):
        self.count = 0
        self.seen = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(100)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        buf = b""
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    data = conn.recv(65536)
                    if not data:
                        return
                    buf += data
                head, buf = buf.split(b"\r\n\r\n", 1)
                lines = head.split(b"\r\n")
                headers = dict((k.lower(), v.strip()) for k, _, v in (l.partition(b":") for l in lines[1:]))
                length = int(headers.get(b"content-length", 0))
                while len(buf) < length:
                    data = conn.recv(65536)
                    if not data:
                        return
                    buf += data
                buf = buf[length:]
                self.count += 1
                self.seen.append(b"\n".join(l for l in lines if not l.lower().startswith(b"x-spec")))
                spec = json.loads(base64.b64decode(headers.get(b"x-spec", b"e30=")))
                if not self.respond(conn, lines[0].split()[0], spec):
                    conn.close()
                    return
        except OSError:
            pass

    def respond(self, conn, method, spec):
        status = spec.get("status", 200)
        size = spec.get("size", 10)
        number = b"%d." % self.count
        body = (number * (size // len(number) + 1))[:size]
        if spec.get("gzip"):
            body = gzip.compress(body, mtime=0)
        framing = spec.get("framing", "clen")
        out = b"HTTP/1.1 %d Reason\r\n" % status
        for name, value in spec.get("headers", []):
            out += name.encode() + b": " + value.encode("latin-1") + b"\r\n"
        if status == 204:
            conn.sendall(out + b"\r\n")
            return True
        cut = spec.get("cut")
        if framing == "clen":
            out += b"Content-Length: %d\r\n\r\n" % len(body)
            if method != b"HEAD":
                out += body[: len(body) // 2] if cut else body
            conn.sendall(out)
            return not cut
        if framing == "chunked":
            out += b"Transfer-Encoding: chunked\r\n\r\n"
            if method == b"HEAD":
                conn.sendall(out)
                return True
            # In one write: how much of a body is at hand at once shows in the size of what is stored.
            step = max(1, size // 3)
            for at in range(0, len(body), step):
                piece = body[at : at + step]
                out += b"%x\r\n" % len(piece) + piece + b"\r\n"
            if not cut:
                out += b"0\r\n"
                if spec.get("trailer"):
                    out += b"X-Trail: %d\r\n" % self.count
                out += b"\r\n"
            conn.sendall(out)
            return not cut
        out += b"Connection: close\r\n\r\n"
        conn.sendall(out + (b"" if method == b"HEAD" else body))
        return False


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PROFILES = {
    "plain": dict(cache="total-max-size 1\n max-age 30", rules=""),
    "check": dict(cache="total-max-size 1\n max-age 30", rules=" option checkcache\n"),
    "vary": dict(cache="total-max-size 1\n max-age 30\n process-vary on\n max-secondary-entries 3", rules=""),
    "evict": dict(cache="total-max-size 1\n max-age 30\n max-object-size 200000", rules=""),
    "hints": dict(cache="total-max-size 1\n max-age 30\n early-hints on ratio 10", rules=""),
    "comp": dict(cache="total-max-size 1\n max-age 30\n process-vary on",
                 rules=" filter cache c\n filter compression\n compression algo gzip\n"
                       " compression type text/plain\n"),
    "two": dict(cache="total-max-size 1\n max-age 30\n\ncache d\n total-max-size 1\n max-age 5\n process-vary on", rules=""),
}


def config(profile, port, server, sock):
    use = [" http-request cache-use c"]
    store = [" http-response cache-store c"]
    extra = [
        " http-request deny if { req.hdr(x-deny) -m found }",
        " http-request set-header x-added 1 if { req.hdr(x-add) -m found }",
        " http-request set-path /rewritten if { req.hdr(x-rewrite) -m found }",
        " http-response set-header x-before %[res.cache_hit]",
    ]
    if profile == "two":
        use = [" http-request cache-use c if { path_beg /a }", " http-request cache-use d"]
        store = [" http-response cache-store c if { res.hdr(x-c) -m found }", " http-response cache-store d",
                 " http-response cache-store c"]
    after = [
        " http-response set-header x-hit %[res.cache_hit]",
        " http-response set-header x-name %[res.cache_name]",
        " http-after-response set-header x-after %[res.cache_hit]",
    ]
    lines = use + extra + store + after
    return (
        f"global\n stats socket {sock} level admin\ndefaults\n mode http\n timeout client 2s\n timeout server 2s\n"
        f" timeout connect 2s\nlisten l\n bind 127.0.0.1:{port}\n{PROFILES[profile]['rules']}"
        + "\n".join(lines)
        + f"\n server s 127.0.0.1:{server}\ncache c\n {PROFILES[profile]['cache']}\n"
    )


def date(offset):
    return formatdate(time.time() + offset, usegmt=True)


def pick(rng, chance, values):
    return [rng.choice(values)] if rng.random() < chance else []


CACHE_CONTROL = [
    "max-age=20", "max-age=20", "max-age=20", "public", "private", "private=\"x\"", "no-cache", "no-cache=\"set-cookie\"",
    "no-cache=x", "no-store", "max-age=0", "s-maxage=0", "s-maxage=20", "MAX-AGE=20", "max-age=\"20\"", "max-age= 20",
    "max-age=-1", "max-age=x", "max-age=", "Public", "public, max-age=20", "max-age=20, private", "s-maxage=20, max-age=0",
    "max-age=0, public", "no-transform", "must-revalidate", "s-maxage=x", "s-maxage", "max-age=99999999999999999999",
    "max-age=20,no-store", "private,max-age=20", "stale-while-revalidate=5", "community=\"a,private,b\"", "x=\"a\", public",
]


def response_spec(rng, profile, now):
    spec = {"headers": []}
    h = spec["headers"]
    spec["status"] = rng.choice([200] * 12 + [203, 204, 206, 301, 302, 404, 500])
    for _ in range(rng.choice([0, 1, 1, 1, 2])):
        h.append(["Cache-Control", rng.choice(CACHE_CONTROL)])
    if rng.random() < 0.15:
        h.append(["Expires", rng.choice([date(60), date(-60), "Fri, 01 Jan 2100 00:00:00 GMT", "Fri, 31 Dec 9999 23:59:59 GMT", "0", "garbage", "Thu, 01 Jan 1970 00:00:00 GMT", "Sunday, 06-Nov-94 08:49:37 GMT"])])
    h += [["ETag", v] for v in pick(rng, 0.35, ['"a"', '"b"', 'W/"a"', "a", '"a', '""', 'w/"a"'])]
    h += [["Last-Modified", v] for v in pick(rng, 0.25, [date(-3600), date(-10), "Sun Nov  6 08:49:37 1994", "junk", "Sat, 01 Jan 2000 00:00:00 GMT"])]
    h += [["Date", v] for v in pick(rng, 0.1, [date(0), "Sat, 01 Jan 2000 00:00:00 GMT", "x"])]
    h += [["Age", v] for v in pick(rng, 0.08, ["0", "5", "5000", "19", "20", "21", "100", "-1", "x", "1.5", "4294967296", "5, 7", "99999999999999999999"])]
    h += [["Pragma", v] for v in pick(rng, 0.04, ["no-cache", "No-Cache", "x", "no-cache, x"])]
    h += [["Set-Cookie", v] for v in pick(rng, 0.4 if profile == "check" else 0.08, ["a=b", "a=b; Secure"])]
    if rng.random() < {"vary": 0.6, "two": 0.4, "comp": 0.3}.get(profile, 0.04):
        h.append(["Vary", rng.choice(["accept-encoding", "Accept-Encoding", "referer", "origin", "accept-encoding, referer",
                                      "origin,accept-encoding", "*", "cookie", "accept-encoding,", "", "referer, x-foo"])])
        if rng.random() < 0.1:
            h.append(["Vary", rng.choice(["origin", "user-agent"])])
    h += [["Content-Encoding", v] for v in pick(rng, 0.12 if profile in ("vary", "comp") else 0.02,
                                              ["gzip", "br", "identity", "deflate", "x-gzip", "bogus", "gzipp", "gzip, br", "snappy", ""])]
    h += [["Content-Type", v] for v in pick(rng, 0.5, ["text/plain", "text/html"])]
    if profile == "hints" or rng.random() < 0.05:
        for _ in range(rng.choice([0, 1, 1, 2])):
            h.append(["Link", rng.choice(["</a.css>; rel=preload; as=style", "</b>; rel=next", "<//x>; rel=preconnect, </c>; rel=prefetch",
                                          "</d>; rel=\"preload modulepreload\"", "</e>; rel=\" preload\"", "</f>; rel=next; rel=preload",
                                          "g; rel=preload", "</h>;rel = dns-prefetch", "</i>; crossorigin; rel=preload"])])
    if profile == "two" and rng.random() < 0.3:
        h.append(["X-C", "1"])
    if rng.random() < 0.05:
        h.append(["Connection", "close"])
    sizes = [0, 1, 10, 10, 100, 700, 900, 1100, 3000, 5000, 17000, 40000]
    if profile == "evict":
        sizes = [30000, 60000, 90000, 150000, 199000, 201000, 100, 5000]
    spec["size"] = rng.choice(sizes)
    spec["framing"] = rng.choice(["clen"] * 6 + ["chunked"] * 2 + ["close"])
    if spec["framing"] == "chunked" and rng.random() < 0.2:
        spec["trailer"] = True
    if spec["framing"] != "close" and rng.random() < 0.05:
        spec["cut"] = True
    return spec


def request(rng, profile):
    method = rng.choice(["GET"] * 14 + ["HEAD"] * 2 + ["POST", "PUT", "DELETE", "OPTIONS"])
    paths = ["/a", "/a", "/a", "/b", "/a?x=1", "/%61", "/A", "/a/", "//a", "/rewritten"]
    if profile == "evict":
        paths = ["/%d" % i for i in range(25)]
    path = rng.choice(paths)
    host = rng.choice(["h", "h", "h", "h:80", "H", "h2", "h, h2"])
    target = path
    if rng.random() < 0.06:
        target = rng.choice(["http://h", "https://h", "http://h2", "HTTP://h"]) + path
    version = "1.0" if rng.random() < 0.05 else "1.1"
    headers = [["Host", host]] if rng.random() > 0.02 else []
    if rng.random() < 0.02:
        headers.append(["Host", "h2"])
    headers += [["Authorization", v] for v in pick(rng, 0.06, ["Basic eDp5", ""])]
    headers += [["Cookie", "s=1"]] if rng.random() < 0.08 else []
    for _ in range(rng.choice([1, 1, 2]) if rng.random() < 0.12 else 0):
        headers.append(["Cache-Control", rng.choice(["max-age=0", "no-cache", "no-store", "max-stale=5", "min-fresh=5", "only-if-cached",
                                                      "public", "x, no-cache", "No-Cache=1", "max-age", "x"])])
    headers += [["Pragma", v] for v in pick(rng, 0.05, ["no-cache", "No-cache", "x", "no-cache, x"])]
    if profile in ("vary", "two", "comp") or rng.random() < 0.05:
        for _ in range(rng.choice([0, 1, 1, 1, 2])):
            headers.append(["Accept-Encoding", rng.choice(["gzip", "GZIP", "br", "gzip, br", "identity", "identity;q=0", "gzip;q=0", "*",
                                                            "*;q=0", "gzip;q=0.0, br", "bogus", "snappy", "", "deflate;x", "x-gzip",
                                                            "gzip, deflate, br, zstd", " , gzip", "br;q=0.00, identity;q=0, gzip"])])
        if rng.random() < 0.03:
            headers.append(["Accept-Encoding", ", ".join(["gzip"] * rng.choice([15, 16, 17]))])
        for name, values, chance in [("Referer", ["http://r/1", "http://r/2", "HTTP://R/1"], 0.35), ("Origin", ["o1", "o2"], 0.25)]:
            if rng.random() < chance:
                headers.append([name, rng.choice(values)])
                if rng.random() < 0.08:
                    headers.append([name, rng.choice(values)])
    headers += [["If-None-Match", v] for v in pick(rng, 0.12, ['"a"', 'W/"a"', '"b"', "*", "a", '"x", "a"', "", '"x", *', 'x, "a"'])]
    headers += [["If-Modified-Since", v] for v in pick(rng, 0.08, [date(0), date(-3600), date(-10), "Sat, 01 Jan 2000 00:00:00 GMT", "junk", "Sun Nov  6 08:49:37 1994"])]
    headers += [["Range", "bytes=0-3"]] if rng.random() < 0.04 else []
    for name, chance in [("x-add", 0.03), ("x-deny", 0.02), ("x-rewrite", 0.03)]:
        if rng.random() < chance:
            headers.append([name, "1"])
    body = b"abc" if method in ("POST", "PUT") or (method == "GET" and rng.random() < 0.03) else b""
    if body:
        headers.append(["Content-Length", str(len(body))])
    return dict(method=method, target=target, version=version, headers=headers, body=body.decode(),
                spec=response_spec(rng, profile, time.time()), abandon=rng.random() < 0.03)


def raw(req):
    head = f"{req['method']} {req['target']} HTTP/{req['version']}\r\n"
    for name, value in req["headers"]:
        head += f"{name}: {value}\r\n"
    head += "X-Spec: " + base64.b64encode(json.dumps(req["spec"]).encode()).decode() + "\r\nConnection: close\r\n\r\n"
    return head.encode("latin-1") + req["body"].encode()


def exchange(port, req):
    conn = socket.create_connection(("127.0.0.1", port), 3)
    conn.settimeout(4)
    out = b""
    try:
        conn.sendall(raw(req))
        while True:
            data = conn.recv(65536)
            if not data:
                break
            out += data
            if req["abandon"] and len(out) > 100:
                break
    except OSError:
        out += b"<error>"
    conn.close()
    if req["abandon"]:
        # How much was read is chance, and so is what the proxy stored of a response the client left.
        time.sleep(0.05)
        return out.split(b"\r\n")[0]
    return out


def normal(out):
    """The responses, heads as they are but for `age`, bodies without chunking."""
    result = []
    while out.startswith(b"HTTP/"):
        head, sep, out = out.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        headers = {l.partition(b":")[0].lower(): l.partition(b":")[2].strip() for l in lines[1:]}
        status = int(lines[0].split()[1])
        lines = [b"age: *" if l.lower().startswith(b"age:") else l for l in lines]
        body, trailers = out, b""
        if headers.get(b"transfer-encoding") == b"chunked" and body:
            data = b""
            while body:
                size, _, body = body.partition(b"\r\n")
                try:
                    n = int(size, 16)
                except ValueError:
                    data += b"<bad chunk>"
                    break
                if n == 0:
                    trailers = body
                    break
                data += body[:n]
                body = body[n + 2 :]
            else:
                data += b"<cut>"
            body = data
        if headers.get(b"content-encoding") == b"gzip":
            try:
                # Where the compressor flushed depends on what was at hand; compare the content.
                body = b"gz:" + gzip.decompress(body)
            except Exception:
                pass
        body += trailers
        age = headers.get(b"age")
        result.append((lines, len(body), body[:60], body[-30:], age))
        if status >= 200:
            break
        result[-1] = (lines, 0, b"", b"", None)
    if not result:
        result.append(out)
    return result


def same(a, b):
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if not isinstance(x, tuple):
            if x != y:
                return False
            continue
        if x[:4] != y[:4]:
            return False
        if (x[4] is None) != (y[4] is None):
            return False
        if x[4] is not None and x[4] != y[4] and abs(int(x[4].split(b",")[-1] or 0) - int(y[4].split(b",")[-1] or 0)) > 1:
            return False
    return True


def cli(sock, command):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock)
    s.sendall(command.encode() + b"\n")
    out = b""
    while True:
        data = s.recv(65536)
        if not data:
            return out.decode("latin-1")
        out += data


def shown(sock, exact_sizes):
    entries = []
    for line in cli(sock, "show cache").splitlines():
        m = re.match(r"0x\w+ hash:\d+ vary:0x(\w{8})(\w{16})(\w{16}) type:(\w+) size:(\d+) \((\d+) blocks\), refcount:(\d+), expire:(-?\d+)", line)
        if m:
            entries.append((m[1], m[2] == "0" * 16, m[3] == "0" * 16, m[4], int(m[5]) if exact_sizes else 0, int(m[6]), int(m[7])))
        elif line:
            entries.append(re.sub(r"0x\w+", "P", line))
    return sorted(entries, key=str)


def stats(sock):
    out = cli(sock, "show stat").splitlines()
    names = out[0].lstrip("# ").split(",")
    keep = ["svname", "cache_lookups", "cache_hits", "cache_hint_hits", "intercepted", "req_tot", "hrsp_2xx", "hrsp_3xx",
            "hrsp_4xx", "hrsp_5xx", "comp_rsp"]
    return [[dict(zip(names, l.split(",")))[k] for k in keep] for l in out[1:] if l.startswith("l,")]


REACHED, CRASHED = [], []


def round_(profile, seed, verbose):
    rng = random.Random(seed)
    sides = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for name, binary in [("ref", REF), ("ours", OURS)]:
                server = Server()
                port, sock = free_port(), f"{tmp}/{name}.sock"
                path = f"{tmp}/{name}.cfg"
                with open(path, "w") as f:
                    f.write(config(profile, port, server.port, sock))
                proc = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=open(f"{tmp}/{name}.err", "w"))
                for _ in range(200):
                    # Not a connection to the port: C counts an empty one as a request.
                    try:
                        cli(sock, "show cache")
                        break
                    except OSError:
                        time.sleep(0.02)
                else:
                    print(open(f"{tmp}/{name}.err").read())
                    raise SystemExit(f"{binary} did not start")
                sides.append((server, port, sock, proc))
            history = []
            abandoned = False
            for step in range(60):
                req = request(rng, profile)
                if profile == "evict":
                    req["abandon"] = False
                got = []
                for server, port, sock, proc in sides:
                    before = len(server.seen)
                    out = exchange(port, req)
                    got.append((normal(out), server.seen[before:]))
                history.append((req, got))
                abandoned |= req["abandon"]
                if rng.random() < 0.02:
                    time.sleep(1.1)
                seen = [[b"\n".join(sorted(s.split(b"\n"))) for s in g[1]] for g in got]
                if req["abandon"]:
                    ok = got[0][0] == got[1][0]
                else:
                    ok = same(got[0][0], got[1][0]) and seen[0] == seen[1]
                if not ok:
                    print(f"DIFF profile={profile} seed={seed} step={step}")
                    for i, (r, g) in enumerate(history):
                        if verbose or i == step:
                            print(f" step {i}: {r['method']} {r['target']} {r['version']} {r['headers']} body={r['body']!r} abandon={r['abandon']}")
                            print(f"   spec {r['spec']}")
                            print("   ref ", g[0])
                            if not same(g[0][0], g[1][0]) or g[0][1] != g[1][1]:
                                print("   ours", g[1])
                    return False
            time.sleep(0.1)
            # The point: the reference answered from its cache.
            try:
                if any(int(row[2] or 0) for row in stats(sides[0][2])):
                    REACHED.append(seed)
            except (OSError, ValueError, IndexError):
                pass
            if any(p.poll() is not None for *_, p in sides):
                print(f"DIED profile={profile} seed={seed}: {[p.poll() for *_, p in sides]}")
                return False
            # A response its client left may or may not have been read whole.
            if not abandoned:
                for what, take in [("show cache", lambda s: shown(s, profile != "evict")), ("show stat", stats)]:
                    a, b = take(sides[0][2]), take(sides[1][2])
                    if a != b:
                        print(f"DIFF {what} profile={profile} seed={seed}\n ref  {a}\n ours {b}")
                        return False
            return True
        finally:
            if sides and (sides[0][3].poll() or 0) < 0:
                CRASHED.append(seed)
            for *_, proc in sides:
                proc.kill()
                proc.wait()


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [a for a in args if a != "-v"]
    rounds, seed = int(args[0]), int(args[1])
    profiles = args[2:] or list(PROFILES)
    end = time.time() + float(os.environ.get("SECONDS_LIMIT", "3600"))
    failed = done = 0
    sample = {"cases": [], "differ": []}
    for n in range(rounds):
        if time.time() > end:
            break
        profile = profiles[n % len(profiles)]
        done += 1
        ok = round_(profile, seed * 100000 + n, verbose)
        failed += not ok
        sample["cases"].append(seed * 100000 + n)
        if not ok:
            sample["differ"].append(seed * 100000 + n)
        if failed >= int(os.environ.get("STOP_AFTER", "4")):
            break
    print(f"{done - failed} of {done} rounds identical")
    print("SAMPLE " + json.dumps(dict(sample, reached=REACHED, crashed=CRASHED)))
    sys.stdout.flush()
    os._exit(1 if failed else 0)


main()
