# Large header blocks, trailers, windows, settings, compression, limits.
from h2frames import *

exec(open(__file__.replace("_more", "")).read().split("CASES = [")[0])


def big(n, value=b"v"):
    return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + b"".join(
        b"x-h%d: %s\r\n" % (i, value * 100) for i in range(n)) + b"\r\n"


def cont(sid, blk, size, es=True):
    parts = [blk[i:i + size] for i in range(0, len(blk), size)]
    out = frame(HEADERS, (ES if es else 0) | (EH if len(parts) == 1 else 0), sid, parts[0])
    for k, part in enumerate(parts[1:], 1):
        out += frame(CONT, EH if k == len(parts) - 1 else 0, sid, part)
    return out


HI = [("wait", 0.15), ACKS]
P = headers(1, method="POST", es=False)
CASES = [
    c("request-continuation", HI + [cont(1, block(extra=[("x-a", "a" * 3000), ("x-b", "b" * 3000)]), 500), W], [REQ, RESP]),
    c("response-continuation", [PREFACE + settings((4, 100000)), ("wait", 0.15), ACKS, GET, W], [REQ, big(130, b"w")], preface=False),
    c("response-big-head", HI + [GET, W], [REQ, big(90)]),
    c("response-too-many-headers", HI + [GET, W], [REQ, big(110)]),
    c("table-size", [PREFACE + settings((1, 0)), ("wait", 0.15), ACKS, GET, W, headers(3), W], [REQ, RESP, REQ, RESP], preface=False),
    c("table-size-trailers", [PREFACE + settings((1, 8192)), ("wait", 0.15), ACKS, GET, W, headers(3), W], [REQ, CHUNK, REQ, RESP], preface=False),
    c("request-trailers", HI + [P, data(1, b"abc"), 0.2, headers(1, field("x-t", " v "), es=True), W], [REQ, RESP]),
    c("request-trailers-at-once", HI + [P + data(1, b"abc") + headers(1, field("x-t", "v")), W], [REQ, RESP]),
    c("request-empty-trailers", HI + [P, data(1, b"abc"), 0.2, frame(HEADERS, ES | EH, 1, b""), W], [REQ, RESP]),
    c("window-small", [PREFACE + settings((4, 3)), ("wait", 0.15), ACKS, GET, W, wu(1, 4), W, settings((4, 20)), W], [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n" + b"abcdefghijklmnopqrstuvwxyz0123"], preface=False),
    c("window-shrunk", [PREFACE + settings((4, 10)), ("wait", 0.15), ACKS, GET, W, settings((4, 0)), wu(1, 5), W, wu(1, 30), W], [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n" + b"abcdefghijklmnopqrstuvwxyz0123"], preface=False),
    c("max-frame", [PREFACE + settings((4, 1000000), (5, 30000)) + wu(0, 1000000), ("wait", 0.15), ACKS, GET, W], [REQ, BIG], preface=False),
    c("interim-102", HI + [GET, W], [REQ, b"HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early\r\nlink: </a>\r\n\r\n" + RESP]),
    c("101-without-upgrade", HI + [GET, W], [REQ, b"HTTP/1.1 101 Switching\r\n\r\n"]),
    c("connection-headers", HI + [GET, W], [REQ, b"HTTP/1.1 200 OK\r\nConnection: x-y\r\nx-y: 1\r\nKeep-Alive: 5\r\nUpgrade: h2c\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"]),
    c("te-trailers", HI + [headers(1, extra=[("te", "trailers")]), W], [REQ, RESP]),
    c("cookies", HI + [headers(1, extra=[("cookie", "a=1"), ("x", "y"), ("cookie", "b=2")]), W], [REQ, RESP]),
    c("absolute-path", HI + [headers(1, path="/a//b?x=1#"), W], [REQ, RESP]),
    c("options-star", HI + [headers(1, method="OPTIONS", path="*"), W], [REQ, RESP]),
    c("lower-method", HI + [headers(1, method="get"), W], [REQ, RESP]),
    c("max-concurrent", HI + [b"".join(headers(2 * i + 1) for i in range(103)), ("wait", 0.8)], [REQ, RESP] * 200, quiet=0.6, unordered=True),
]
