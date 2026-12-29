# Random request and response heads: short and long names, values and targets (past what a text keeps in place), Host
# against absolute targets, Connection and Upgrade lists, hardening, rules which edit values, trailers, split input.
# SEED=n CASES_N=400 exchange.py cases_heads_random.py
import os
import random

R = random.Random(int(os.environ.get("SEED", "1")))
WORDS = [b"a", b"gzip", b"keep-alive", b"close", b"upgrade", b"Mozilla/5.0 (X11; Linux x86_64)", b"text/html,application/xml",
         b"x" * 29, b"y" * 30, b"z" * 31, b"w" * 90, b"", b"1", b"foo"]
NAMES = [b"X-A", b"x-b", b"Accept", b"User-Agent", b"Cookie", b"X-Forwarded-For", b"Referer", b"Cache-Control",
         b"X-Very-Long-Header-Name-Which-Is-Not-Kept-In-Place", b"Access-Control-Allow-Credentials-Long",
         b"x_under_score", b"X-" + b"n" * 28, b"X-" + b"N" * 29]


def value():
    sep = R.choice([b", ", b",", b" ", b"; "])
    v = sep.join(R.choice(WORDS) for _ in range(R.choice([1, 1, 1, 2, 3, 6])))
    return R.choice([b"", b" ", b"  "]) + v + R.choice([b"", b"", b" ", b"\t"])


def fields(request):
    out = []
    for _ in range(R.randrange(0, 7)):
        out.append(R.choice(NAMES) + b":" + value())
    for _ in range(R.choice([0, 0, 1, 2])):
        out.append(R.choice([b"Connection", b"connection"]) + b": " + b", ".join(
            R.choice([b"upgrade", b"Upgrade", b"keep-alive", b"close", b"x-some-rather-long-token-name-here", b"te", b"foo"])
            for _ in range(R.randrange(1, 5))))
    if R.random() < 0.2:
        out.append(b"Upgrade: " + R.choice([b"websocket", b"foo/2, bar", b"h2c" + b"q" * 40]))
        # without one each proxy makes up a key of its own
        out.append(b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
    return out


HOSTS = [b"a", b"a.example", b"a.example:80", b"A.Example:443", b"very-long-host-name-of-some.department.example.org",
         b"very-long-host-name-of-some.department.example.org:80", b"b.example"]


def request():
    method = R.choice([b"GET"] * 6 + [b"POST", b"CONNECT", b"OPTIONS", b"HEAD"])
    path = R.choice([b"/", b"/p?q=1", b"/" + b"d/" * 30, b"/a/../b%2f" + b"c" * R.randrange(0, 60)])
    host = R.choice(HOSTS)
    if method == b"CONNECT":
        target = R.choice(HOSTS)
        if b":" not in target:
            target += b":80"
    elif R.random() < 0.35:
        target = R.choice([b"http://", b"https://", b"HTTP://"]) + R.choice(HOSTS) + path
    else:
        target = path
    lines = fields(True)
    if R.random() < 0.8:
        lines.insert(R.randrange(len(lines) + 1), b"Host: " + (host if R.random() < 0.6 or method != b"CONNECT" else target))
    if R.random() < 0.08:
        lines.append(b"Host: " + host)
    if R.random() < 0.05:
        lines.append(b"X-Fold: one\r\n " + R.choice(WORDS))
    body = b""
    if method == b"POST":
        if R.random() < 0.5:
            trailers = b"".join(R.choice(NAMES) + b": " + value().strip() + b"\r\n" for _ in range(R.randrange(0, 4)))
            lines.append(b"Transfer-Encoding: chunked")
            body = b"3\r\nabc\r\n0\r\n" + trailers + b"\r\n"
        else:
            lines.append(b"Content-Length: 3")
            body = b"abc"
    head = method + b" " + target + b" HTTP/1." + R.choice([b"1"] * 8 + [b"0"]) + b"\r\n"
    return head + b"".join(x + b"\r\n" for x in lines) + b"\r\n" + body


def response():
    status = R.choice([200] * 8 + [204, 304, 101, 404])
    reason = R.choice([b"OK", b"Fine", b"A reason which is longer than thirty bytes for sure", b""])
    lines = fields(False)
    if R.random() < 0.3:
        lines.append(b"Date: Tue, 29 Dec 2026 01:00:00 GMT")
    body = b""
    if status in (200, 404):
        if R.random() < 0.3:
            lines.append(b"Transfer-Encoding: chunked")
            trailers = b"".join(R.choice(NAMES) + b": " + value().strip() + b"\r\n" for _ in range(R.randrange(0, 4)))
            body = b"3\r\nabc\r\n0\r\n" + trailers + b"\r\n"
        else:
            lines.append(b"Content-Length: 3")
            body = b"abc"
    return b"HTTP/1.1 %d %s\r\n" % (status, reason) + b"".join(x + b"\r\n" for x in lines) + b"\r\n" + body


RULES = [
    b"", b"", b"",
    b"    http-request add-header x-added %[req.hdr(user-agent)]\n    http-request set-header x-b %[req.fhdr(accept)]-suffix\n",
    b"    http-request replace-value cookie ^(.*)$ \\1-r\n    http-request del-header x-a\n",
    b"    http-request replace-header user-agent (.*) new-\\1\n    http-request set-path /p%[path]\n",
    b"    http-response replace-value cache-control (.*) \\1-r\n    http-response set-header x-was %[res.hdr(x-b)]\n",
    b"    http-request set-var(txn.h) req.hdr(x-very-long-header-name-which-is-not-kept-in-place)\n"
    b"    http-response set-header x-kept %[var(txn.h)]\n    http-request del-header x- -m beg\n",
    b"    http-request set-header host %[req.hdr(x-a)]\n",
    b"    http-request normalize-uri path-merge-slashes\n    http-request set-uri http://%[req.hdr(host)]%[path]\n",
]
OPTS = [b"", b"", b"", b"", b"    option accept-invalid-http-request\n    option accept-invalid-http-response\n",
        b"    option http-keep-alive\n    option forwardfor\n", b"    option h1-case-adjust-bogus-server\n"]

CONFIG = """
global
    nbthread 1
    expose-experimental-directives
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""
CASES = []
for n in range(int(os.environ.get("CASES_N", "300"))):
    sent = request()
    if R.random() < 0.3:
        cut = sorted(R.sample(range(1, len(sent)), min(R.choice([1, 2, 3]), len(sent) - 1)))
        parts = [sent[a:b] for a, b in zip([0] + cut, cut + [len(sent)])]
        send = [x for p in parts for x in (p, 0.02)]
    else:
        send = sent
    CASES.append({"name": "r%d" % n, "send": send, "serve": [REQ, response()], "wait": 0.3,
                  "config": (R.choice(RULES) + R.choice(OPTS)).decode()})
