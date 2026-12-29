# The ends which C tells apart and ends.py does not reach: run with
#   LOG=1 python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py .claude/skills/term-events/cases_named.py
# (HTTP/1 servers) and h2backend.py cases_named_h2.py (HTTP/2 servers).
from exchange import *  # noqa: F401,F403
from exchange import REQ, CLOSE, SHUT, OK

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
    server s1 127.0.0.1:{s1}
    http-response deny if { res.hdr(x-deny) -m found }
    http-response return status 201 content-type text/plain string hi if { res.hdr(x-return) -m found }
"""

GET = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
CONNECT = b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n"
UPGRADE = b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: foo\r\nConnection: Upgrade\r\n\r\n"
HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"
SWITCH = b"HTTP/1.1 101 Switching\r\nUpgrade: foo\r\nConnection: Upgrade\r\n\r\n"
POST = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"
CHUNKED = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"


def case(name, send, serve, config="", wait=2.5):
    # One list of steps for every connection, or one for each.
    serve = serve[0] if len(serve) == 1 else serve
    return {"name": name, "send": send, "serve": serve, "config": config, "wait": wait}


CASES = [
    case("tunnel server first", CONNECT, [[REQ, HEAD.replace(b"6", b"0"), 0.2, b"bye", CLOSE]]),
    case("upgrade server first", UPGRADE, [[REQ, SWITCH, 0.2, b"bye", CLOSE]]),
    case("upgrade server first at once", UPGRADE, [[REQ, SWITCH + b"bye", CLOSE]]),
    case("upgrade client first", [UPGRADE, 0.3, b"ping", SHUT], [[REQ, SWITCH, 1.0]]),
    case("upgrade server reset", UPGRADE, [[REQ, SWITCH, 0.2, "RESET"]]),
    case("deny one read", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-deny: 1\r\nContent-Length: 2\r\n\r\nok"]]),
    case("deny split", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-deny: 1\r\nContent-Length: 2\r\n\r\n", 0.2, b"ok"]]),
    case("deny no body", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-deny: 1\r\nContent-Length: 0\r\n\r\n"]]),
    case("deny part body", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-deny: 1\r\nContent-Length: 6\r\n\r\nok", 0.3, b"more"]]),
    case("deny chunked", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-deny: 1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"]]),
    case("return one read", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-return: 1\r\nContent-Length: 2\r\n\r\nok"]]),
    case("return split", GET, [[REQ, b"HTTP/1.1 200 OK\r\nx-return: 1\r\nContent-Length: 2\r\n\r\n", 0.2, b"ok"]]),
    case("response two reads", GET, [[REQ, HEAD, 0.2, b"abcdef", 0.3]]),
    case("response three reads", GET, [[REQ, HEAD + b"ab", 0.2, b"cd", 0.2, b"ef", 0.3]]),
    case("response two reads closes", GET, [[REQ, HEAD + b"ab", 0.2, b"cdef", CLOSE]]),
    case("response one read closes", GET, [[REQ, HEAD + b"abcdef", CLOSE]]),
    case("response nolen", GET, [[REQ, b"HTTP/1.1 200 OK\r\n\r\nab", 0.2, b"cd", CLOSE]]),
    case("response cut", GET, [[REQ, HEAD + b"ab", 0.2, CLOSE]]),
    case("response chunked", GET, [[REQ, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"]]),
    case("response chunked split", GET, [[REQ, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n", 0.2, b"0\r\n\r\n", 0.3]]),
    case("response chunked closes", GET, [[REQ, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", CLOSE]]),
    case("server closes during upload", [POST, b"abc", 0.4, b"def", 0.3], [[0.2, CLOSE]]),
    case("server closes during upload read", [POST + b"abc", 0.4, b"def", 0.3], [[0.2, "RESET"]]),
    case("server reads and closes during upload", [POST + b"abc", 0.6, b"def"], [["read", CLOSE]]),
    case("server answers and closes during upload", [POST + b"abc", 0.6, b"def"], [[0.2, OK, CLOSE]]),
    case("server answers during upload", [POST + b"abc", 0.6, b"defghij"], [[0.2, OK, 1.0]]),
    case("client shuts in body", [POST + b"abc", 0.2, SHUT], [[2.0]]),
    case("client shuts in body server answers", [POST + b"abc", 0.2, SHUT], [[0.5, OK, 1.0]]),
    case("client shuts in body server closes", [POST + b"abc", 0.2, SHUT], [[0.5, CLOSE]]),
    case("client shuts at once in body", [POST + b"abc", SHUT], [[2.0]]),
    case("client resets in body", [POST + b"abc", 0.2, "RESET"], [[1.0]]),
    case("chunked body", [CHUNKED, b"3\r\nabc\r\n0\r\n\r\n"], [[REQ, OK, 0.3]]),
    case("chunked body split", [CHUNKED, 0.1, b"3\r\nabc\r\n", 0.1, b"0\r\n\r\n"], [[REQ, OK, 0.3]]),
    case("chunked body bad", [CHUNKED, b"3\r\nabc\r\n", 0.1, b"zz\r\n"], [[2.0]]),
    case("chunked body bad at once", [CHUNKED + b"zz\r\n"], [[2.0]]),
    case("chunked body shut", [CHUNKED, b"3\r\nabc\r\n", 0.2, SHUT], [[2.0]]),
    case("body refused", [POST + b"abc", 0.2, b"defghij"], [[2.0]], "    http-request deny\n"),
    case("body refused whole", [POST + b"abcdefghij"], [[2.0]], "    http-request deny\n"),
    case("chunked body refused", [CHUNKED + b"3\r\nabc\r\n", 0.2, b"0\r\n\r\n"], [[2.0]], "    http-request deny\n"),
    case("retry empty-response", GET, [[REQ, CLOSE], [REQ, OK, 0.3]], "    retry-on empty-response\n"),
    case("retry then timeout", GET, [[REQ, CLOSE], [REQ, 2.0]], "    retry-on empty-response\n    retries 1\n"),
    case("retry timeout timeout", GET, [[REQ, 2.0], [REQ, 2.0]], "    retry-on response-timeout\n    retries 1\n"),
    case("retry timeout ok", GET, [[REQ, 2.0], [REQ, OK, 0.3]], "    retry-on response-timeout\n    retries 1\n"),
    case("retry junk ok", GET, [[REQ, b"junk\r\n\r\n", 0.3], [REQ, OK, 0.3]], "    retry-on junk-response\n"),
    case("retry 503 ok", GET, [[REQ, b"HTTP/1.1 503 x\r\nContent-Length: 0\r\n\r\n", 0.3], [REQ, OK, 0.3]], "    retry-on 503\n"),
]
