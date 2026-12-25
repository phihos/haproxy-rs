from h2backend import *
CONFIG = """
global
    log stdout format raw daemon
defaults
    mode http
    log global
    timeout client 2s
    timeout server 2s
    timeout connect 1s
    timeout check 1s
listen li
    bind 127.0.0.1:{fe}
    option log-health-checks
"""
W = [[("wait", 1.0)]]
def c(name, serve, cfg="", opts="check-proto h2", **kw):
    case = {"name": name, "serve": serve, "clients": W, "config": cfg + "    server s1 127.0.0.1:{s1} check inter 600 " + opts + "\n"}
    case.update(kw)
    return case
CASES = [
    c("default", [[REQ, both(r(), d())]]),
    c("httpchk", [[REQ, both(r(), d())]], "    option httpchk GET /health\n"),
    c("headers-only", [[REQ, r(es=True)]], "    option httpchk\n"),
    c("503", [[REQ, both(r(503), d())]], "    option httpchk\n"),
    c("expect-string", [[REQ, r(), d(b"hello", es=False), 0.1, d(b"world")]], "    option httpchk\n    http-check expect string loworl\n"),
    c("send-body", [[REQ, both(r(), d())]], "    option httpchk\n    http-check send meth POST uri /x ver HTTP/2 hdr host h.x body abc\n"),
    c("rst", [[REQ, rs(8)]], "    option httpchk\n"),
    c("close", [[REQ, CLOSE]], "    option httpchk\n"),
    c("junk", [[b"HTTP/1.1 200 OK\r\n\r\n"]], "    option httpchk\n", settings=None),
    c("silent", [[REQ, 2.0]], "    option httpchk\n"),
    c("proto", [[REQ, both(r(), d())]], "    option httpchk\n", opts="proto h2"),
    c("goaway", [[REQ, ga(-2), 0.2]], "    option httpchk\n"),
    c("two-rules", [[REQ, both(r(), d())]], "    option httpchk\n    http-check connect\n    http-check send meth GET uri /a\n    http-check expect status 200\n    http-check connect\n    http-check send meth GET uri /b\n    http-check expect status 200\n"),
    c("tcpcheck", [[REQ, both(r(), d())]], "    option tcp-check\n    tcp-check connect\n", opts="check-proto h2"),
]
