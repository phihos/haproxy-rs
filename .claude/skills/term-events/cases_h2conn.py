# Events of an HTTP/2 client's connection while a stream of it waits or is
# being answered: JOBS=4 python3 -B .claude/skills/compare-http-exchanges/scripts/h2frames.py \
#   .claude/skills/term-events/cases_h2conn.py
from h2frames import *  # noqa: F401,F403

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
    tune.h2.max-concurrent-streams 4
defaults
    mode http
    log global
    log-format "%ST %tsc te=%[term_events]"
    error-log-format "err %[fc_err_name] te=%[term_events]"
    timeout client 1s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
BIG = b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n" + b"x" * 300000
PART = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"
HI = [("wait", 0.15), settings(ack=True)]
GET = headers(1)
P = headers(1, method="POST", es=False)
S = [REQ, 0.8, RESP]


def c(n, *steps, serve=S, **kw):
    return dict(name=n, client=HI + list(steps) + [("wait", 1.6)], serve=serve, **kw)


CASES = []
# What the client does while the response is awaited, and while it comes.
EVENTS = {
    "goaway": [goaway()],
    "goaway-code": [goaway(0, 11)],
    "goaway-close": [goaway(), 0.1, "CLOSE"],
    "rst": [rst(1)],
    "rst-0": [rst(1, 0)],
    "close": ["CLOSE"],
    "shut": ["SHUT"],
    "reset": ["RESET"],
    "data-idle": [data(9, b"x")],
    "even-headers": [headers(2)],
    "frame-size": [frame(PING, 0, 0, b"123")],
    "too-big": [frame(DATA, 0, 1, b"x" * 20000)],
    "hpack": [frame(HEADERS, EH | ES, 3, b"\xff\xff\xff\xff\xff")],
    "wu-zero": [wu(0, 0)],
    "wu-zero-stream": [wu(1, 0)],
    "wu-overflow": [wu(0, 0x7fffffff)],
    "settings-bad": [frame(SETTINGS, 0, 0, b"123")],
    "ping-stream": [frame(PING, 0, 1, b"12345678")],
    "push": [frame(5, 4, 1, b"\0\0\0\2")],
    "continuation": [frame(CONT, EH, 1, b"")],
    "data-after-es": [data(1, b"x")],
    "headers-again": [headers(1)],
    "second-stream-bad": [headers(3, block(path="/x", extra=[("connection", "close")]))],
    "idle": [],
}
for name, steps in EVENTS.items():
    CASES.append(c(name + " waiting", GET, 0.2, *steps))
    CASES.append(c(name + " answering", GET, 0.3, *steps, serve=[REQ, PART, 0.8, b"defghi"]))
    CASES.append(c(name + " upload", P + data(1, b"a"), 0.2, *steps))

# Timeouts and a client which does not take what it is sent.
for name, end in (("", []), (" then close", ["CLOSE"]), (" then reset", ["RESET"]), (" then rst", [rst(1)])):
    CASES.append(c("window zero" + name, settings((4, 0)), GET, 1.3, *end, serve=[REQ, RESP]))
    CASES.append(c("window small" + name, settings((4, 100)), GET, 1.3, *end, serve=[REQ, BIG]))
    CASES.append(c("slow server" + name, GET, 2.3, *end, serve=[REQ, 3.0]))
    CASES.append(c("stalled upload" + name, P + data(1, b"a"), 2.3, *end, serve=[REQ, 3.0]))
    CASES.append(c("stalled response" + name, GET, 2.6, *end, serve=[REQ, PART, 3.0]))
