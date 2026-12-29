# The ends of cases_named.py with HTTP/2 servers:
#   python3 -B .claude/skills/compare-http-exchanges/scripts/h2backend.py .claude/skills/term-events/cases_named_h2.py
from h2backend import *  # noqa: F401,F403

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B te=%[term_events]"
    timeout client 1500ms
    timeout server 1s
    timeout connect 500ms
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1} proto h2
    http-response deny if { res.hdr(x-deny) -m found }
    http-response return status 201 content-type text/plain string hi if { res.hdr(x-return) -m found }
"""

CONNECT = b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n"
POST = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"
DENY = (("x-deny", "1"), ("content-length", "2"))


def case(name, serve, client=GET, config="", values=()):
    return {"name": name, "serve": [serve] if not isinstance(serve[0], list) else serve,
            "clients": [client if isinstance(client, list) else [client]],
            "config": config, "settings": values, "after": 0.3}


CASES = [
    case("tunnel server first", [REQ, r(200), 0.2, d(b"bye", es=True), 2.0], [CONNECT, ("wait", 2.5)]),
    case("tunnel server first at once", [REQ, both(r(200), d(b"bye", es=True)), 2.0], [CONNECT, ("wait", 2.5)]),
    case("tunnel es rst8", [REQ, r(200), 0.2, d(b"", es=True), 0.1, rs(8), 2.0], [CONNECT, ("wait", 2.5)]),
    case("tunnel es rst0", [REQ, r(200), 0.2, both(d(b"", es=True), rs(0)), 2.0], [CONNECT, ("wait", 2.5)]),
    case("deny one read", [REQ, both(r(200, DENY), d(b"ok")), 2.0]),
    case("deny split", [REQ, r(200, DENY), 0.2, d(b"ok"), 2.0]),
    case("deny headers only", [REQ, r(200, (("x-deny", "1"),), es=True), 2.0]),
    case("return one read", [REQ, both(r(200, (("x-return", "1"),)), d(b"ok")), 2.0]),
    case("return split", [REQ, r(200, (("x-return", "1"),)), 0.2, d(b"ok"), 2.0]),
    case("response one read", [REQ, both(r(200), d(b"ok")), 2.0]),
    case("response two reads", [REQ, r(200), 0.2, d(b"ok"), 2.0]),
    case("response three reads", [REQ, r(200), 0.2, d(b"ok", es=False), 0.2, d(b"ok"), 2.0]),
    case("response closes", [REQ, both(r(200), d(b"ok")), CLOSE]),
    case("response cut", [REQ, r(200), d(b"ok", es=False), 0.2, CLOSE]),
    case("short trailers", [REQ, r(200), d(b"ok", es=False), trailers(), 2.0]),
    case("server closes during upload", [REQ, 0.2, CLOSE], [POST + b"abc", 0.4, b"def", ("wait", 2.0)]),
    case("server resets during upload", [REQ, 0.2, RESET], [POST + b"abc", 0.4, b"def", ("wait", 2.0)]),
    case("server answers during upload", [REQ, 0.2, both(r(200), d(b"ok")), 2.0], [POST + b"abc", 0.6, b"defghij", ("wait", 1.5)]),
    case("server answers and closes during upload", [REQ, 0.2, both(r(200), d(b"ok")), CLOSE], [POST + b"abc", 0.6, b"def", ("wait", 1.5)]),
    case("client shuts in body", [REQ, 2.0], [POST + b"abc", 0.2, "SHUT", ("wait", 2.0)]),
    case("client shuts in body server answers", [REQ, 0.5, both(r(200), d(b"ok")), 2.0], [POST + b"abc", 0.2, "SHUT", ("wait", 2.0)]),
    case("client resets in body", [REQ, 2.0], [POST + b"abc", 0.2, "RESET"]),
    case("retry rst", [[REQ, rs(7), 2.0], [REQ, both(r(200), d(b"ok")), 2.0]], config="    retry-on 503\n"),
    case("retry empty", [[REQ, CLOSE], [REQ, both(r(200), d(b"ok")), 2.0]], config="    retry-on empty-response\n"),
    case("retry then timeout", [[REQ, CLOSE], [REQ, 2.0]], [GET, ("wait", 2.5)], config="    retry-on empty-response\n    retries 1\n"),
    case("retry timeout timeout", [[REQ, 2.0], [REQ, 2.0]], [GET, ("wait", 2.5)], config="    retry-on response-timeout\n    retries 1\n"),
    case("retry timeout ok", [[REQ, 2.0], [REQ, both(r(200), d(b"ok")), 2.0]], [GET, ("wait", 2.5)], config="    retry-on response-timeout\n    retries 1\n"),
    case("retry goaway", [[REQ, ga(-2), CLOSE], [REQ, both(r(200), d(b"ok")), 2.0]]),
]
