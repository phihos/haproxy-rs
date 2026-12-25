# A 101 at each stage of a request, and interim responses of an HTTP/1 server
# with every kind of length field (exchange.py). The server's steps pause, so
# that the answer comes where the case says.
UP = b"HTTP/1.1 101 Switching\r\nUpgrade: foo\r\nConnection: upgrade\r\n\r\n"
ASK = b"Host: a\r\nUpgrade: foo\r\nConnection: Upgrade\r\n"
CL = b"POST / HTTP/1.1\r\n" + ASK + b"Content-Length: 10\r\n\r\n"
CHUNKED = b"POST / HTTP/1.1\r\n" + ASK + b"Transfer-Encoding: chunked\r\n\r\n"
NOW = [0.2, UP + b"srv"]
WHOLE = [REQ, UP + b"srv"]

CASES = [
    {"name": "cl-none-sent", "send": [CL, 0.4, b"0123456789tunnel"], "serve": NOW},
    {"name": "cl-half-sent", "send": [CL + b"01234", 0.4, b"56789tunnel"], "serve": NOW},
    {"name": "cl-last-byte", "send": [CL + b"012345678", 0.4, b"9tunnel"], "serve": NOW},
    {"name": "cl-whole-one-write", "send": [CL + b"0123456789", 0.4, b"tunnel"], "serve": WHOLE},
    {"name": "cl-whole-two-writes", "send": [CL, 0.1, b"0123456789", 0.3, b"tunnel"], "serve": WHOLE},
    {"name": "cl-whole-early-reply", "send": [CL + b"0123456789", 0.4, b"tunnel"], "serve": NOW},
    {"name": "cl0", "send": [CL.replace(b"10", b"0"), 0.4, b"tunnel"], "serve": WHOLE},
    {"name": "cl0-at-once", "send": [CL.replace(b"10", b"0"), 0.4, b"tunnel"], "serve": NOW},
    {"name": "get", "send": [b"GET / HTTP/1.1\r\n" + ASK + b"\r\n", 0.4, b"tunnel"], "serve": NOW},
    {"name": "chunked-none", "send": [CHUNKED, 0.4, b"3\r\nabc\r\n0\r\n\r\n"], "serve": NOW},
    {"name": "chunked-part", "send": [CHUNKED + b"3\r\nabc\r\n", 0.4, b"0\r\n\r\ntunnel"], "serve": NOW},
    {"name": "chunked-no-end", "send": [CHUNKED + b"3\r\nabc\r\n0\r\n", 0.4, b"\r\ntunnel"], "serve": NOW},
    {"name": "chunked-whole", "send": [CHUNKED + b"3\r\nabc\r\n0\r\n\r\n", 0.4, b"tunnel"], "serve": WHOLE},
    {"name": "chunked-trailers", "send": [CHUNKED + b"3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n", 0.4, b"tunnel"], "serve": WHOLE},
    {"name": "100-then-101-early", "send": [CL, 0.4, b"0123456789"], "serve": [0.2, b"HTTP/1.1 100 Continue\r\n\r\n", 0.1, UP]},
    {"name": "cl-wait-for-body", "send": [CL + b"01234", 0.4, b"56789", 0.3, b"tunnel"], "serve": WHOLE,
     "config": "    option http-buffer-request\n"},
]

for name, fields in [("cl0", b"Content-Length: 0\r\n"), ("cl5", b"Content-Length: 5\r\n"),
                     ("cl-differ", b"Content-Length: 0\r\nContent-Length: 1\r\n"),
                     ("cl-junk", b"Content-Length: x\r\n"), ("te", b"Transfer-Encoding: chunked\r\n"),
                     ("te-junk", b"Transfer-Encoding: gzip\r\n")]:
    for status in (100, 103):
        interim = b"HTTP/1.1 %d X\r\n" % status + fields + b"\r\n"
        for f, final in [("cl2", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
                         ("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
                         ("close", b"HTTP/1.1 200 OK\r\n\r\nok")]:
            CASES.append({"name": f"interim-{status}-{name}-{f}", "send": b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                          "serve": [REQ, interim, final, CLOSE]})
            CASES.append({"name": f"interim-{status}-{name}-{f}-split", "send": b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                          "serve": [REQ, interim, 0.1, final, CLOSE]})
