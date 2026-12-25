# What filters flush, Lua actions which wait, and tunnels with much data.
import zlib

from h2frames import *

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
    lua-load /tmp/h2x/wait.lua
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s"
    timeout client 2s
    timeout server 3s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""
import os
os.makedirs("/tmp/h2x", exist_ok=True)
open("/tmp/h2x/wait.lua", "w").write('core.register_action("nap", { "http-req", "http-res" }, function(txn) core.msleep(300) end, 0)\n')
ACKS = settings(ack=True)
HI = [("wait", 0.15), ACKS]
GET = headers(1)
GZ = headers(1, extra=[("accept-encoding", "gzip")])
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
PIECES = [REQ, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
          0.3, b"5\r\nhello\r\n", 0.3, b"5\r\nworld\r\n", 0.3, b"0\r\n\r\n"]
COMP = "\n    filter compression\n    compression algo gzip\n    compression type text/plain"


def c(n, steps, serve=(REQ, RESP), config="", **kw):
    return dict(name=n, client=HI + steps, serve=list(serve), config=config, **kw)


CASES = [
    c("compressed-pieces", [GZ, ("wait", 1.5)], PIECES, COMP),
    c("lua-wait", [GET, ("wait", 0.8)], config="\n    http-request lua.nap"),
    c("lua-wait-response", [GET, ("wait", 0.8)], config="\n    http-response lua.nap"),
    c("lua-wait-rst", [GET, 0.1, rst(1), ("wait", 0.8)], config="\n    http-request lua.nap"),
    c("lua-wait-post", [headers(1, method="POST", es=False), 0.1, data(1, b"abc", es=True), ("wait", 0.8)], config="\n    http-request lua.nap"),
    c("lua-two", [GET, headers(3), ("wait", 0.8)], [REQ, RESP, REQ, RESP], "\n    http-request lua.nap if { path / }"),
    c("lua-slow-first", [headers(1, path="/slow"), headers(3), ("wait", 0.8)], [REQ, RESP, REQ, RESP], "\n    http-request lua.nap if { path /slow }"),
    c("tunnel-data", [headers(1, blk=field(":method", "CONNECT") + field(":authority", "h:80"), es=False), 0.3]
      + [data(1, bytes([65 + i]) * 1000) for i in range(8)] + [("wait", 0.3), data(1, b"", es=True), ("wait", 1.0)],
      [REQ, b"HTTP/1.1 200 OK\r\n\r\n", 0.2, b"down" * 100, 1.0, CLOSE]),
    c("tunnel-client-ends-first", [headers(1, blk=field(":method", "CONNECT") + field(":authority", "h:80"), es=False), 0.2, data(1, b"x", es=True), ("wait", 1.0)],
      [REQ, b"HTTP/1.1 200 OK\r\n\r\n", 0.5, b"after", 0.2, CLOSE]),
    c("tunnel-rst", [headers(1, blk=field(":method", "CONNECT") + field(":authority", "h:80"), es=False), 0.2, rst(1), ("wait", 1.0)],
      [REQ, b"HTTP/1.1 200 OK\r\n\r\n", 1.0, CLOSE]),
]
