# Invalid frames and frames in odd states.
from h2frames import *

exec(open(__file__.replace("_frames", "")).read().split("CASES = [")[0])

HI = [("wait", 0.15), ACKS]
GET = headers(1)
OPEN = headers(1, method="POST", es=False)


def e(name, *frames_, serve=None, **kw):
    case = {"name": name, "client": HI + list(frames_) + [("wait", 0.3), ping(b"ALIVE???"), ("wait", 0.3)]}
    case["serve"] = serve or [REQ, 0.2, RESP, REQ, RESP]
    case.update(kw)
    return case


def raw(name, *frames_):
    return {"name": name, "preface": False, "client": [PREFACE] + list(frames_) + [("wait", 0.3)]}


CASES = [
    raw("first-is-ack", settings(ack=True)),
    raw("first-headers", GET),
    raw("first-too-large", b"\x7f\xff\xff\x04\x00\0\0\0\0"),
    raw("first-on-stream", frame(SETTINGS, 0, 1)),
    raw("settings-len5", frame(SETTINGS, 0, 0, b"12345")),
    raw("settings-window-neg", settings((4, 1 << 31))),
    raw("settings-mfs-small", settings((5, 100))),
    raw("settings-mfs-big", settings((5, 1 << 24))),
    raw("settings-push", settings((2, 2))),
    raw("settings-unknown", settings((99, 5)), ping()),
    e("settings-ack-len", frame(SETTINGS, ACK, 0, b"123456")),
    e("settings-on-stream", frame(SETTINGS, 0, 3)),
    e("settings-twice", settings(), settings((4, 100))),
    e("data-idle", data(1, b"x")),
    e("data-zero", data(0, b"x")),
    e("headers-even", headers(2)),
    e("headers-zero", headers(0)),
    e("headers-lower", headers(5), 0.6, headers(3)),
    e("headers-again-closed", headers(1), 0.6, headers(1)),
    e("headers-on-halfclosed", OPEN.replace(b"\x04", b"\x04"), headers(1, method="POST"), serve=[REQ, 1.0, RESP]),
    e("data-on-halfclosed", GET, data(1, b"x"), serve=[REQ, 1.0, RESP]),
    e("data-after-response", GET, 0.6, data(1, b"x")),
    e("data-after-rst", OPEN, 0.1, rst(1), 0.1, data(1, b"x"), serve=[REQ, 1.0, RESP]),
    e("headers-after-rst", OPEN, 0.1, rst(1), 0.1, headers(1, b""), serve=[REQ, 1.0, RESP]),
    e("trailers-without-es", OPEN, data(1, b"x"), headers(1, field("a", "b"), es=False), serve=[REQ, 1.0, RESP]),
    e("rst-idle", rst(1)),
    e("rst-closed", GET, 0.6, rst(1)),
    e("rst-zero", rst(0)),
    e("rst-len", frame(RST, 0, 1, b"123")),
    e("wu-idle", wu(1, 1)),
    e("wu-zero-conn", wu(0, 0)),
    e("wu-zero-stream", OPEN, wu(1, 0), serve=[REQ, 1.0, RESP]),
    e("wu-overflow-conn", wu(0, 0x7fffffff)),
    e("wu-overflow-stream", OPEN, wu(1, 0x7fffffff), serve=[REQ, 1.0, RESP]),
    e("wu-len", frame(WU, 0, 0, b"123")),
    e("ping-len", frame(PING, 0, 0, b"123")),
    e("ping-stream", frame(PING, 0, 1, b"12345678")),
    e("ping-ack", ping(ack=True)),
    e("goaway-short", frame(GOAWAY, 0, 0, b"1234")),
    e("goaway-stream", frame(GOAWAY, 0, 1, b"12345678")),
    e("priority", frame(PRIORITY, 0, 1, struct.pack(">IB", 0, 5))),
    e("priority-self", frame(PRIORITY, 0, 3, struct.pack(">IB", 3, 5))),
    e("priority-len", frame(PRIORITY, 0, 3, b"1234")),
    e("push", frame(PUSH, EH, 1, struct.pack(">I", 2))),
    e("unknown-type", frame(99, 0, 0, b"abc")),
    e("unknown-big", frame(99, 0, 0, b"a" * 16384)),
    e("too-large", frame(99, 0, 0, b"a" * 16385)),
    e("data-too-large", OPEN, data(1, b"a" * 16385), serve=[REQ, 1.0, RESP]),
    e("continuation-alone", frame(CONT, EH, 1, b"")),
    e("continuation", frame(HEADERS, ES, 1, block()[:5]), frame(CONT, 0, 1, block()[5:9]), frame(CONT, EH, 1, block()[9:])),
    e("continuation-other", frame(HEADERS, ES, 1, block()[:5]), frame(CONT, EH, 3, block()[5:])),
    e("continuation-interleaved", frame(HEADERS, ES, 1, block()[:5]), ping(), frame(CONT, EH, 1, block()[5:])),
    e("continuation-many", frame(HEADERS, ES, 1, block()[:5]), *[frame(CONT, 0, 1, b"")] * 50, frame(CONT, EH, 1, block()[5:])),
    e("padded-headers", frame(HEADERS, ES | EH | PADDED, 1, b"\x02" + block() + b"\0\0")),
    e("padded-bad", frame(HEADERS, ES | EH | PADDED, 1, b"\xff" + block())),
    e("priority-headers", frame(HEADERS, ES | EH | PRIO, 1, struct.pack(">IB", 0, 3) + block())),
    e("priority-headers-self", frame(HEADERS, ES | EH | PRIO, 1, struct.pack(">IB", 1, 3) + block())),
    e("headers-empty", frame(HEADERS, ES | EH, 1, b"")),
    e("bad-hpack", frame(HEADERS, ES | EH, 1, b"\xff\xff\xff\x7f")),
    e("no-method", headers(1, method=None)),
    e("no-path", headers(1, path=None)),
    e("no-authority", headers(1, authority=None)),
    e("upper", headers(1, extra=[("X-A", "1")])),
    e("connection-field", headers(1, extra=[("connection", "close")])),
    e("te-bad", headers(1, extra=[("te", "gzip")])),
    e("status-in-request", headers(1, extra=[(":status", "200")])),
    e("cl-mismatch-es", headers(1, method="POST", extra=[("content-length", "3")])),
    e("cl-mismatch-data", headers(1, method="POST", es=False, extra=[("content-length", "3")]), data(1, b"abcd", es=True), serve=[REQ, 1.0, RESP]),
    e("cl-short-data", headers(1, method="POST", es=False, extra=[("content-length", "3")]), data(1, b"a", es=True), serve=[REQ, 1.0, RESP]),
    e("cl-bad", headers(1, extra=[("content-length", "a")])),
    e("big-header", headers(1, extra=[("x", "a" * 16000)])),
    e("too-big-header", frame(HEADERS, ES, 1, block(extra=[("x", "a" * 16000)])[:16000]), frame(CONT, EH, 1, block(extra=[("x", "a" * 16000)])[16000:])),
    # a request line which cannot be is a 400, not a reset
    e("path-del", headers(1, path="/\x7f")),
    e("method-space", headers(1, method="G T")),
    e("method-empty", headers(1, method="")),
    e("scheme-empty", headers(1, scheme="")),
    e("scheme-bad", headers(1, scheme="://x")),
    e("bad-line-post", headers(1, method="G T", es=False)),
    e("goaway-then-headers", goaway(), GET),
    e("after-error", data(9, b"x"), GET),
]
