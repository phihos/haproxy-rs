from h2backend import *

POST = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"


LONG = [[GET, ("wait", 1.5)]]
TIMED = [[GET, ("wait", 2.6)]]


def c(name, serve=None, **kw):
    case = {"name": name}
    if serve is not None:
        case["serve"] = serve
    case.update(kw)
    return case


CASES = [
    c("get"),
    c("post", clients=[[POST]]),
    c("post-server-waits", [[REQ, ("read", DATA), both(r(), d())]], clients=[[POST]]),
    c("no-settings", [[REQ, 0.3, settings(), both(r(), d())]], settings=None),
    c("limit1", settings=((3, 1),), clients=[[GET]]),
    c("cl", [[REQ, both(r(200, [("content-length", "2")]), d())]]),
    c("head", [[REQ, r(200, [("content-length", "20")], es=True)]], clients=[[b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"]]),
    c("es-headers", [[REQ, r(200, es=True)]]),
    c("204", [[REQ, r(204, es=True)]]),
    c("304", [[REQ, r(304, [("content-length", "4")], es=True)]]),
    c("100", [[REQ, r(100), ("read", DATA), both(r(), d())]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", ("wait", 0.3), b"hello"]]),
    c("103", [[REQ, r(103, [("link", "x")]), both(r(), d())]]),
    c("101", [[REQ, r(101), d()]]),
    c("trailers", [[REQ, r(), 0.2, d(es=False), 0.2, trailers()]]),
    c("trailers-h10", [[REQ, r(), 0.2, d(es=False), 0.2, trailers()]], clients=[[b"GET / HTTP/1.0\r\n\r\n"]]),
    c("rst-before", [[REQ, rs(8)]]),
    c("rst-refused", [[REQ, rs(7)]]),
    c("rst-after-head", [[REQ, r(), 0.2, d(es=False), 0.2, rs(2)]]),
    c("goaway-before", [[REQ, ga(-2)]], clients=LONG),
    c("goaway-0-close", [[REQ, ga(-2), 0.2, CLOSE]], clients=LONG),
    c("goaway-then-answer", [[REQ, ga(-2), 0.2, both(r(), d())]], clients=LONG),
    c("goaway-below", [[REQ, REQ, ga(-2), 0.3, both(r(i=0), d(i=0))]], clients=[[GET, ("wait", 1.5)], [GET, ("wait", 1.5)]], config="    http-reuse always\n"),
    c("goaway-below-retry", [[REQ, REQ, ga(-2), 0.3, both(r(i=0), d(i=0))], OK], clients=[[GET, ("wait", 1.5)], [GET, ("wait", 1.5)]], config="    http-reuse always\n    retry-on conn-failure empty-response\n"),
    c("goaway-idle", [[REQ, both(r(), d()), 0.1, ga(0), 1.0], OK], clients=[[GET, ("wait", 0.5), GET]]),
    c("close-idle", [[REQ, both(r(), d()), 0.1, CLOSE], OK], clients=[[GET, ("wait", 0.5), GET]]),
    c("rst-reused", [[REQ, both(r(), d()), REQ, rs(7)], OK], clients=[[GET, ("wait", 0.3), GET]]),
    c("rst-reused-retry", [[REQ, both(r(), d()), REQ, rs(7)], OK], clients=[[GET, ("wait", 0.3), GET]], config="    retry-on conn-failure empty-response\n"),
    c("rst-reused-h2", [[REQ, both(r(), d()), REQ, rs(7)], OK], h2=True, clients=[[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1), ("wait", 0.3), headers(3)]]),
    c("close-reused", [[REQ, both(r(), d()), REQ, CLOSE], OK], clients=[[GET, ("wait", 0.3), GET]]),
    c("rst-retry", [[REQ, rs(7)], OK], config="    retry-on all-retryable-errors\n"),
    c("junk-retry", [[REQ, d()], OK], config="    retry-on junk-response\n"),
    c("status-retry", [[REQ, both(r(503), d())], OK], config="    retry-on 503\n"),
    c("goaway-incl", [[REQ, ga(0), 0.1, both(r(), d())]]),
    c("goaway-conn-error", [[REQ, ga(0, 2), 0.1, both(r(), d())]]),
    c("close-before", [[REQ, CLOSE]]),
    c("close-after-head", [[REQ, r(), CLOSE]]),
    c("reset-before", [[REQ, RESET]], clients=LONG),
    c("close-at-once", [[CLOSE]]),
    c("junk", [[b"HTTP/1.1 200 OK\r\n\r\n"]], settings=None),
    c("junk-after", [[REQ, frame(DATA, 0, 0, b"x")]]),
    c("data-first", [[REQ, d()]]),
    c("cl-short", [[REQ, r(200, [("content-length", "5")]), d()]]),
    c("cl-long", [[REQ, r(200, [("content-length", "1")]), d()]]),
    c("bad-status", [[REQ, frame(HEADERS, EH, 1, field(":status", "abc"))]]),
    c("conn-header", [[REQ, r(200, [("connection", "close")]), d()]]),
    c("upper-header", [[REQ, r(200, [("X-A", "b")]), d()]]),
    c("push", [[REQ, frame(5, EH, 1, b"\0\0\0\2" + resp_block())]]),
    c("idle-headers", [[REQ, frame(HEADERS, EH, 3, resp_block())]]),
    c("cont", [[REQ, both(lambda s: frame(HEADERS, 0, s[-1], resp_block()), lambda s: frame(CONT, EH, s[-1], field("x-c", "1"))), d()]]),
    c("cont-other", [[REQ, both(lambda s: frame(HEADERS, 0, s[-1], resp_block()), data(1, b"x"))]]),
    c("timeout", [[REQ, 3.0]], clients=TIMED),
    c("timeout-body", [[REQ, r(), 3.0]], clients=TIMED),
    c("padded", [[REQ, r(), lambda s: frame(DATA, ES | PADDED, s[-1], b"\x03abc\0\0\0")]]),
    c("ping", [[REQ, ping(), both(r(), d())]]),
    c("big", [[REQ, r(), 0.2, d(b"x" * 8000, es=False), 0.2, d(b"y" * 8000, es=False), 0.2, d(b"z" * 100, es=True)]]),
    c("two-keepalive", [[REQ, r(), d(), REQ, both(r(), d())]], clients=[[GET, ("wait", 0.3), GET]]),
    c("two-clients-seq", [[REQ, r(), d(), REQ, both(r(), d())]], clients=[[GET], [GET]], gap=0.8),
    c("two-clients-seq-always", [[REQ, r(), d(), REQ, both(r(), d())]], clients=[[GET], [GET]], gap=0.8, config="    http-reuse always\n"),
    c("two-clients-overlap", [[REQ, REQ, both(r(i=1), d(i=1)), 0.2, both(r(i=0), d(i=0))]], clients=[[GET], [GET]], config="    http-reuse always\n"),
    c("absolute", clients=[[b"GET http://u@host.x:8/a?b HTTP/1.1\r\nHost: a\r\n\r\n"]]),
    c("options-star", clients=[[b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"]]),
    c("headers", clients=[[b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, x-y\r\nX-Y: 1\r\nTE: trailers, gzip\r\nTe: gzip\r\nKeep-Alive: 1\r\nTransfer-Encoding: chunked\r\nCookie: a=1; b=2\r\n\r\n0\r\n\r\n"]]),
    c("chunked-up", [[REQ, ("read", DATA), both(r(), d())]], clients=[[b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", 0.1, b"0\r\nx-t: 1\r\n\r\n"]]),
    c("connect", [[REQ, r(200), ("read", DATA), d(b"pong", es=False), ("read", DATA), d(b"", es=True)]], clients=[[b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n", ("wait", 0.3), b"ping", ("wait", 0.3), "SHUT"]]),
    c("connect-refused", [[REQ, both(r(403), d())]], clients=[[b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n"]]),
    c("websocket", [[REQ, r(200), ("read", DATA), d(b"pong", es=False), 0.5]], settings=((8, 1),), clients=[[b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", ("wait", 0.3), b"ping"]]),
    c("websocket-no-8441", clients=[[b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"]]),
    c("client-abort", [[REQ, 1.0, both(r(), d())]], clients=[[GET, 0.3, "CLOSE"]], after=1.0),
    c("h2-get", h2=True),
    c("h2-two", [[REQ, r(), d(), REQ, both(r(), d())]], h2=True, clients=[[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1), ("wait", 0.3), headers(3)]]),
    c("h2-trailers", [[REQ, ("read", HEADERS), r(), 0.2, d(es=False), 0.2, trailers()]], h2=True, clients=[[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1, method="POST", es=False), 0.1, data(1, b"hi"), headers(1, blk=field("x-up", "1"), es=True)]]),
    c("h2-rst", [[REQ, rs(2)]], h2=True),
    c("h2-rst-cancel", [[REQ, rs(8)]], h2=True),
    c("h2-client-rst", [[REQ, ("read", RST), both(r(), d())]], h2=True, clients=[[PREFACE + settings(), ("wait", 0.2), settings(ack=True), headers(1), 0.3, rst(1)]]),
    c("split", [[REQ, ("split", both(r(103, [("a", "b")]), r(200, [("x-y", "z" * 40)]), d(b"abc", es=False), trailers()))]]),
    c("split-padded", [[REQ, ("split", both(r(), lambda s: frame(DATA, ES | PADDED, s[-1], b"\x04abcd\0\0\0\0")))]]),
    c("upload-stall", [[REQ, 4.0]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n" + b"x" * 200000, ("wait", 2.6)]]),
    c("upload-stall-head", [[REQ, both(r(), d()), 4.0]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n" + b"x" * 200000, ("wait", 2.6)]]),
    c("upload-big", [[REQ, ("read", DATA), lambda s: wu(s[-1], 1 << 20), lambda s: wu(0, 1 << 20), 1.0, both(r(), d())]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n" + b"x" * 200000, ("wait", 2.0)]]),
    c("early-answer", [[REQ, both(r(413), d()), 1.0]], clients=[[b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n" + b"x" * 1000, ("wait", 2.6)]]),
    c("server-half-close", [[REQ, both(r(), d(es=False)), CLOSE]]),
    # Interim responses which arrive together and fill more than a buffer.
    c("103x3x6000", [[REQ, both(*[r(103, [("x", "y" * 6000)])] * 3, r(), d())]]),
    c("103x40x1000", [[REQ, both(*[r(103, [("x", "y" * 1000)])] * 40, r(), d())]]),
    c("103x3000", [[REQ, both(*[r(103)] * 3000, r(), d())]], clients=[[GET, ("wait", 1.5)]]),
    c("103-trailers", [[REQ, both(r(103), r(103), r(), d(es=False), trailers())]]),
    # What is held back must still arrive when the server closes behind it.
    c("trailers-then-close", [[REQ, both(r(), d(es=False), trailers()), CLOSE]]),
    c("103-then-close", [[REQ, both(*[r(103)] * 50, r(), d()), CLOSE]]),
    c("h2-trailers-then-close", [[REQ, both(r(), d(es=False), trailers()), CLOSE]], h2=True),
]
