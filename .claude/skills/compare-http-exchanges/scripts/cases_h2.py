from h2frames import *

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    option httplog
    timeout client 1s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""

RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-a: b\r\n\r\nok"
ACKS = settings(ack=True)
W = ("wait", 0.3)
HI = [("wait", 0.15), ACKS]
GET = headers(1)
POST = headers(1, method="POST", es=False)
BIG = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"x" * 100000
CHUNK = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-t\r\n\r\n3\r\nabc\r\n0\r\nx-t: v\r\n\r\n"


def c(name, steps, serve=None, **kw):
    case = {"name": name, "client": steps}
    if serve is not None:
        case["serve"] = serve
    case.update(kw)
    return case


CASES = [
    c("get", [("wait", 0.2), ACKS, GET, W], [REQ, RESP]),
    c("get-at-once", [ACKS + GET], [REQ, RESP]),
    c("post", HI + [POST, data(1, b"hello", es=True), W], [REQ, RESP]),
    c("post-cl", HI + [headers(1, method="POST", es=False, extra=[("content-length", "5")]), 0.1, data(1, b"he"), 0.1, data(1, b"llo", es=True), W], [REQ, RESP]),
    c("post-padded", HI + [POST, frame(DATA, ES | PADDED, 1, b"\x03abc\0\0\0"), W], [REQ, RESP]),
    c("ping", HI + [ping(), W]),
    c("goaway", HI + [goaway(), W]),
    c("bad-preface", [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"], preface=False),
    c("bad-first", [PREFACE + ping()], preface=False),
    c("idle-timeout", [("wait", 1.5)]),
    c("idle-after", [ACKS, GET, ("wait", 1.5)], [REQ, RESP]),
    c("post-stall", HI + [POST, ("wait", 1.5)], [REQ, 3.0]),
    c("post-stall-some", HI + [POST, data(1, b"ab"), ("wait", 1.5)], [REQ, 3.0]),
    c("server-stall", HI + [GET, ("wait", 2.5)], [REQ, 3.0]),
    c("rst-wait", HI + [GET, 0.2, rst(1), W], [REQ, 1.0, RESP]),
    c("rst-upload", HI + [POST, data(1, b"ab"), 0.2, rst(1), W], [REQ, 1.0, RESP]),
    c("close-wait", HI + [GET, 0.2, "CLOSE"], [REQ, 1.0, RESP], after=0.5),
    c("shut-wait", HI + [GET, 0.2, "SHUT", ("wait", 1.5)], [REQ, 0.5, RESP]),
    c("reset-wait", HI + [GET, 0.2, "RESET"], [REQ, 1.0, RESP], after=0.5),
    c("window0", [PREFACE + settings((4, 0)), ("wait", 0.1), ACKS, GET, ("wait", 1.5)], [REQ, RESP], preface=False),
    c("big", [ACKS, GET, W], [REQ, BIG]),
    c("big-wu", [ACKS, GET, W, wu(1, 30000), W, wu(0, 100000), W, wu(1, 100000), W], [REQ, BIG]),
    c("chunked-trailers", HI + [GET, W], [REQ, CHUNK]),
    c("close-delim", HI + [GET, W], [REQ, b"HTTP/1.1 200 OK\r\n\r\nabc", 0.1, b"def", CLOSE]),
    c("head", HI + [headers(1, method="HEAD"), W], [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"]),
    c("204", HI + [GET, W], [REQ, b"HTTP/1.1 204 No\r\n\r\n"]),
    c("304", HI + [GET, W], [REQ, b"HTTP/1.1 304 No\r\nContent-Length: 4\r\n\r\n"]),
    c("continue", HI + [headers(1, method="POST", es=False, extra=[("expect", "100-continue")]), W, data(1, b"x", es=True), W], [REQ, b"HTTP/1.1 100 Continue\r\n\r\n", RESP]),
    c("server-closes", HI + [GET, W], [REQ, CLOSE]),
    c("junk", HI + [GET, W], [REQ, b"junk\r\n\r\n"]),
    c("partial-resp", HI + [GET, W], [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", CLOSE]),
    c("two", HI + [headers(1, path="/a") + headers(3, path="/b"), W], [REQ, RESP, REQ, RESP]),
]
