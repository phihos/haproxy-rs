from h2frames import *
exec(open(__file__.replace("/tmp/cases_h2_abort.py", "")or "x").read()) if False else None
CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s %Th/%Ti/%TR/%Tw"
    timeout client 1s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
ACKS = settings(ack=True)
HI = [("wait", 0.15), ACKS]
GET = headers(1)
P = headers(1, method="POST", es=False)
S = [REQ, 0.5, RESP]
def c(n, *steps, serve=S, **kw):
    return dict(name=n, client=HI + list(steps) + [("wait", 0.8)], serve=serve, **kw)
CASES = [
    c("get-rst", GET + rst(1)),
    c("get-rst-later", GET, 0.1, rst(1)),
    c("post-rst", P + rst(1)),
    c("post-data-rst", P + data(1, b"a") + rst(1)),
    c("post-rst-later", P, 0.1, rst(1)),
    c("post-done-rst", P + data(1, b"a", es=True) + rst(1)),
    c("post-done-rst-later", P, data(1, b"a", es=True), 0.1, rst(1)),
    c("get-goaway-close", GET + goaway(), 0.1, "CLOSE"),
    c("get-close", GET, "CLOSE"),
    c("get-rst-code0", GET, 0.1, rst(1, 0)),
    c("get-connerr", GET, 0.1, data(9, b"x")),
    c("post-connerr", P, 0.1, data(9, b"x")),
    c("get-eof", GET, 0.1, "SHUT"),
    c("post-eof", P, 0.1, "SHUT"),
    c("post-eof-data", P, data(1, b"a"), 0.1, "SHUT"),
    c("resp-rst", GET, 0.7, rst(1), serve=[REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 1.0, b"def"]),
    c("resp-close", GET, 0.7, "CLOSE", serve=[REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 1.0, b"def"]),
    # A DATA frame in pieces after its stream was answered: refused with each.
    c("late-data-pieces", P, 0.4, data(1, b"x" * 12)[:9], 0.1, data(1, b"x" * 12)[9:12], 0.1,
      data(1, b"x" * 12)[12:], serve=[REQ, RESP]),
]
