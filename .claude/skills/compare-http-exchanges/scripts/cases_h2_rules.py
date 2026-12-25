from h2frames import *
CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s"
    timeout client 1s
    timeout server 2s
    timeout connect 1s
    errorfile 401 /dev/null
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
ACKS = settings(ack=True)
HI = [("wait", 0.15), ACKS]
GET = headers(1)
P = headers(1, method="POST", es=False)
def c(n, config, *steps, serve=[REQ, RESP], **kw):
    steps = steps or (GET,)
    return dict(name=n, config="\n" + config, client=HI + list(steps) + [("wait", 0.6), ping(b"ALIVE???"), ("wait", 0.3)], serve=serve, **kw)
CASES = [
    c("reject", "    http-request reject"),
    c("reject-post", "    http-request reject", P),
    c("tcp-reject", "    tcp-request content reject"),
    c("deny", "    http-request deny"),
    c("deny-post", "    http-request deny", P),
    c("deny-post-data", "    http-request deny", P, 0.2, data(1, b"abc"), 0.1, data(1, b"d", es=True)),
    c("return", "    http-request return status 200 content-type text/plain string hi"),
    c("return-post", "    http-request return status 200", P),
    c("redirect", "    http-request redirect location /x"),
    c("silent", "    http-request silent-drop"),
    c("tarpit", "    timeout tarpit 300ms\n    http-request tarpit"),
    c("empty-errorfile", "    http-request deny deny_status 401"),
    c("resp-deny", "    http-response deny"),
    c("resp-reject", "    http-response reject") ,
    c("conn-close-resp", "", serve=[REQ, b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", CLOSE]),
    c("httpclose", "    option httpclose"),
    c("503", "    http-request set-dst-port int(1)"),
    c("lua-none", "    http-request wait-for-body time 1s\n    http-request return status 200", P, data(1, b"ab")),
    c("buffer", "    option http-buffer-request", P, data(1, b"ab"), 0.2, data(1, b"cd", es=True)),
    c("deny-status", "    http-request deny deny_status 429"),
    c("many-headers", "    http-response add-header x-a %[str(a),bytes(0)]\n    http-response add-header x-b bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    c("fe-monitor", "    monitor-uri /", ),
    c("stats", "    stats uri /x", headers(1, path="/x")),
    c("connect", "", headers(1, blk=field(":method", "CONNECT") + field(":authority", "h:80"), es=False), 0.2, data(1, b"tunnel-bytes"), serve=[REQ, b"HTTP/1.1 200 OK\r\n\r\n", 0.3, b"back", 0.2, CLOSE]),
    c("connect-refused", "", headers(1, blk=field(":method", "CONNECT") + field(":authority", "h:80"), es=False), serve=[REQ, b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n"]),
    c("ext-connect", "", headers(1, blk=field(":method", "CONNECT") + field(":protocol", "websocket") + field(":scheme", "http") + field(":path", "/ws") + field(":authority", "h") + field("sec-websocket-version", "13"), es=False), 0.3, data(1, b"ping"), serve=[REQ, b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ICX+Yqv66kxgM0FcWaLWlFLwTAI=\r\n\r\n", 0.6, b"pong"]),
]
