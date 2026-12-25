# What streams of one connection share: server connections, sess variables.
from h2frames import *
CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s %si"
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
def c(n, config, steps, serve=(REQ, RESP, REQ, RESP, REQ, RESP), **kw):
    return dict(name=n, config="\n" + config, client=HI + list(steps), serve=list(serve), **kw)
TWO = [GET, ("wait", 0.2), headers(3), ("wait", 0.2), headers(5), ("wait", 0.2)]
CASES = [
    c("reuse-never", "    http-reuse never", TWO),
    c("reuse-always", "    http-reuse always", TWO),
    c("reuse-safe", "", TWO),
    c("server-close", "    option http-server-close", TWO),
    c("http-buffer", "    option http-buffer-request\n    http-request set-var(sess.a) path\n    http-response set-header x-a %[var(sess.a)]", [GET, ("wait", 0.2), headers(3, path="/b"), ("wait", 0.3)]),
    c("sess-vars", "    http-request set-var(sess.p) path\n    http-response set-header x-p %[var(sess.p)]", [headers(1, path="/one"), ("wait", 0.2), headers(3, path="/two"), ("wait", 0.3)]),
    c("txn-ids", "    unique-id-format %rt\n    http-response set-header x-rt %rt", TWO),
    c("conn-fetch", "    http-response set-header x-v %[req.ver]\n    http-request set-header x-q %[src]", [GET, ("wait", 0.3)]),
    c("forwardfor", "    option forwardfor\n    http-request set-header x-host %[req.hdr(host)]", [GET, ("wait", 0.3)]),
    c("capture", "    capture request header host len 10\n    capture response header x-a len 10", [GET, ("wait", 0.3)], serve=[REQ, b"HTTP/1.1 200 OK\r\nx-a: q\r\nContent-Length: 0\r\n\r\n"]),
    c("acl-ver", "    http-request deny if !{ req.ver 2.0 }\n    http-request return status 200 string ok content-type text/plain if { path /r }", [headers(1, path="/r"), ("wait", 0.3)]),
    c("set-status", "    http-response set-status 201 reason Made", [GET, ("wait", 0.3)]),
    c("add-header-caps", "    http-response add-header X-Caps Value\n    http-response del-header x-a", [GET, ("wait", 0.3)], serve=[REQ, b"HTTP/1.1 200 OK\r\nX-A: q\r\nContent-Length: 0\r\n\r\n"]),
]
