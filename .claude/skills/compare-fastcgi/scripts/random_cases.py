#!/usr/bin/env python3
"""Random FastCGI exchanges through both binaries, each with a proxy and an application of its own.

usage: random_cases.py SEED COUNT       REF, OURS and WORK as run.py

A case draws the fcgi-app options, the request (or two at once) and what app.py answers. Compared: what the client got,
what the application got and what haproxy logged. The last line is for compare-with-reference/scripts/sample_runtime.py.
"""
import json
import os
import random
import re
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run import BIN, D, norm, run  # noqa: E402

BASE = """global
    nbthread 1
    log stderr format raw local0
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 1s
    log global
    option httplog
frontend fe
    bind 127.0.0.1:FEPORT
    default_backend be
backend be
    use-fcgi-app app
    server s1 127.0.0.1:APPPORT proto fcgi
fcgi-app app
    log-stderr global
    docroot /srv/www
"""


def case(seed, number):
    r = random.Random("%d/%d" % (seed, number))
    options = ""
    for option in ["option keep-conn", "option mpxs-conns", "option get-values", "index index.php",
                   "path-info ^(/.+\\.php)(/.*)?$", "option max-reqs 2", "pass-header x-a", "set-param X_Y yes",
                   "no option keep-conn"]:
        if r.random() < 0.2:
            options += "    %s\n" % option

    def cgi():
        head = b""
        for _ in range(r.choice([0, 1, 1, 2, 4])):
            head += r.choice([b"Status: 201 Made", b"Status: 404", b"Status: x", b"Status: 99", b"Content-Type: a/b",
                              b"Content-Length: 3", b"Content-Length: -1", b"Location: /x", b"Location: http://a/",
                              b"X-A: 1", b"Set-Cookie: a=1", b"Connection: close", b"Transfer-Encoding: chunked",
                              b"bad header", b": x", b"X-Long: " + b"v" * 3000]) + r.choice([b"\r\n", b"\r\n", b"\n"])
        return head + r.choice([b"\r\n", b"\r\n", b"\n", b""]) + r.choice([b"", b"abc", b"z" * 20000])

    def request(k):
        behaviour = r.choice(["ok", "ok", "echo", "clen", "short", "long", "status", "loc", "nl", "stderr", "split",
                              "noend", "close", "partial", "endonly", "endfirst", "other", "proto", "garbage", "big",
                              "raw", "raw", "raw"])
        query = "b=%s&c=%d%d" % (behaviour, number, k)
        if behaviour == "raw":
            query += "&h=" + _record(6, cgi()).hex() + _record(6, b"").hex() + _record(3, bytes(8)).hex()
            query = query.replace("b=raw", "b=raw2")
        if behaviour == "big":
            query += "&n=%d&p=%d" % (r.choice([1, 8192, 16384, 65536, 200000]), r.choice([0, 0, 7, 255]))
        if behaviour == "proto":
            query += "&p=%d" % r.randrange(5)
        if len(query) > 7000:
            query = "b=ok&c=%d%d" % (number, k)
        method = r.choice(["GET", "GET", "POST", "PUT", "HEAD", "OPTIONS"])
        path = r.choice(["/a.php", "/a.php", "/", "/d/", "/a.php/x/y", "/%61.php", "/x"])
        head = "%s %s?%s HTTP/1.1\r\nHost: h\r\nConnection: close\r\n" % (method, path, query)
        for _ in range(r.choice([0, 0, 1, 3])):
            head += r.choice(["x-a: 1", "X-B: 2", "proxy: x", "content-type: a/b", "authorization: Basic YTpi",
                              "x-a: again", "cookie: a=1"]) + "\r\n"
        body = b""
        if method in ("POST", "PUT"):
            body = b"q" * r.choice([0, 1, 100, 16000, 70000])
            if r.random() < 0.3:
                chunks = b"%x\r\n%s\r\n" % (len(body), body) if body else b""
                return head.encode() + b"transfer-encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n"
            head += "content-length: %d\r\n" % len(body)
        data = head.encode() + b"\r\n" + body
        if r.random() < 0.15:
            cut = r.randrange(1, len(data))
            return [data[:cut], data[cut:]]
        return data

    req = (request(0), request(1)) if r.random() < 0.15 else request(0)
    return BASE + options, req


def _record(kind, data):
    return bytes([1, kind, 0, 1]) + len(data).to_bytes(2, "big") + b"\0\0" + data


def one(seed, number):
    config, request = case(seed, number)
    path = "%s/random-%d.cfg" % (D, number)
    with open(path, "w") as f:
        f.write(config)
    seen = []
    for which in ("ref", "ours"):
        name = "%s-%d" % (which, number)
        BIN[name] = BIN[which]
        answers, app, proxy, fe, ap = run(path, name, [("r", request)], wait=0.3)
        app = norm(app, fe, ap)
        text = [repr(g and norm(g.decode("latin-1"), fe, ap)) for _, g in answers]
        said = [x for x in norm(proxy, fe, ap).splitlines() if "NOTICE" not in x and "WARNING" not in x]
        # Which connection of the application a request takes goes by timing.
        # So does how the application's threads see the end of a connection: what it received and logged of requests
        # is kept, the errors of its own sockets are not.
        app = sorted(x for x in (re.sub(r"^conn \d+ ", "", x) for x in app.splitlines())
                     if not x.startswith(("end ", "err ", "closed-no-keep")))
        # Times, also those with -1 in them, which norm() of run.py leaves.
        said = [re.sub(r" -?\d+/-?\d+/-?\d+/-?\d+/\+?\d+ ", " T ", x) for x in said]
        seen.append((text, app, sorted(said)))
        for suffix in ("cfg", "app.log", "ha.log"):
            os.unlink("%s/%s.%s" % (D, name, suffix))
    os.unlink(path)
    return seen


def main():
    seed, count = int(sys.argv[1]), int(sys.argv[2])
    result = {"cases": list(range(count)), "reached": [], "differ": [], "crashed": []}
    with ThreadPoolExecutor(2) as pool:
        for number, (a, b) in enumerate(pool.map(lambda n: one(seed, n), range(count))):
            # The point: the application of the reference got the request.
            if any(" param " in " " + x for x in a[1]):
                result["reached"].append(number)
            if a != b:
                result["differ"].append(number)
                if len(result["differ"]) <= 3:
                    print("== case", number)
                    for x, y in zip(a, b):
                        if x != y:
                            print("  ref ", repr([v for v in x if v not in y])[:400])
                            print("  ours", repr([v for v in y if v not in x])[:400])
    print(count, "cases,", len(result["differ"]), "differ")
    print("SAMPLE " + json.dumps(result))


if __name__ == "__main__":
    main()
