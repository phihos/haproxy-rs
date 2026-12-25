# Lua services answering HTTP/2 streams: with and without a length, waiting,
# reading the body, compressed, abandoned, and against closed windows.
from h2frames import *

import os

os.makedirs("/tmp/h2x", exist_ok=True)
open("/tmp/h2x/services.lua", "w").write(r'''
core.register_service("fixed", "http", function(a)
    a:set_status(200) a:add_header("content-type", "text/plain") a:add_header("content-length", "10")
    a:start_response() a:send("01234") core.msleep(200) a:send("56789")
end)
core.register_service("pieces", "http", function(a)
    a:set_status(201) a:add_header("content-type", "text/plain")
    a:start_response() a:send("hello") core.msleep(200) a:send("world")
end)
core.register_service("echo", "http", function(a)
    local body = a:receive()
    a:set_status(200) a:add_header("content-type", "text/plain") a:add_header("content-length", tostring(#body))
    a:add_header("x-version", a.version) a:add_header("x-method", a.method) a:start_response() a:send(body)
end)
core.register_service("large", "http", function(a)
    a:set_status(200) a:add_header("content-length", "100000") a:start_response()
    for i = 1, 10 do a:send(string.rep("z", 10000)) end
end)
core.register_service("silent", "http", function(a) end)
core.register_service("fails", "http", function(a) error("boom") end)
core.register_service("empty", "http", function(a) a:set_status(204) a:start_response() end)
core.register_service("slow", "http", function(a)
    core.msleep(600) a:set_status(200) a:add_header("content-length", "2") a:start_response() a:send("ok")
end)
core.register_service("tcp", "tcp", function(a) a:send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") end)
''')

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
    tune.lua.bool-sample-conversion normal
    lua-load /tmp/h2x/services.lua
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s"
    timeout client 1s
    timeout server 3s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
"""
ACKS = settings(ack=True)
HI = [("wait", 0.15), ACKS]
GET = headers(1)
P = headers(1, method="POST", es=False)
COMP = "\n    filter compression\n    compression algo gzip\n    compression type text/plain"


def c(name, service, steps, config="", **kw):
    return dict(name=name, any_field_order=True, client=HI + steps, config=config + "\n    http-request use-service lua." + service, **kw)


CASES = [
    c("fixed", "fixed", [GET, ("wait", 0.6)]),
    c("pieces", "pieces", [GET, ("wait", 0.6)]),
    c("pieces-compressed", "pieces", [headers(1, extra=[("accept-encoding", "gzip")]), ("wait", 0.6)], COMP),
    c("head", "fixed", [headers(1, method="HEAD"), ("wait", 0.6)]),
    c("echo", "echo", [P, 0.1, data(1, b"abc"), 0.1, data(1, b"def", es=True), ("wait", 0.4)]),
    c("echo-trailers", "echo", [P, data(1, b"abc"), 0.1, headers(1, field("x", "y")), ("wait", 0.4)]),
    c("echo-stalled", "echo", [P, data(1, b"abc"), ("wait", 1.6)]),
    c("echo-rst", "echo", [P, data(1, b"abc"), 0.2, rst(1), ("wait", 0.4)]),
    c("large", "large", [wu(0, 1000000), wu(1, 1000000) if False else b"", GET, ("wait", 0.4), wu(1, 100000), ("wait", 0.4)]),
    c("large-window-closed", "large", [GET, ("wait", 1.6)]),
    c("silent", "silent", [GET, ("wait", 0.4)]),
    c("fails", "fails", [GET, ("wait", 0.4)]),
    c("empty", "empty", [GET, ("wait", 0.4)]),
    c("unread-body", "slow", [P, ("wait", 1.0)]),
    c("unread-body-done", "fixed", [P, ("wait", 0.6), data(1, b"x", es=True), ("wait", 0.3)]),
    c("slow-rst", "slow", [GET, 0.2, rst(1), ("wait", 0.8)]),
    c("slow-close", "slow", [GET, 0.2, "CLOSE"], after=0.8),
    c("two", "slow", [GET, headers(3), ("wait", 0.9)], unordered=True),
]
