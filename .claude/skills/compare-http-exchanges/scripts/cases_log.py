# Log lines of streams and sessions; run with logs.py, see SKILL.md.
G = b"GET /a?q=1 HTTP/1.1\r\nHost: a\r\n\r\n"
ERR = [REQ, b"HTTP/1.1 500 Bad\r\nContent-Length: 0\r\n\r\n"]
CASES = [
 {"name": "get", "send": G},
 {"name": "fetches", "config": '    log-format "%[capture.req.uri] %[txn.status] %[status] %[capture.req.method]"\n', "send": G},
 {"name": "fetches-deny", "config": '    log-format "%[capture.req.uri] %[txn.status]"\n    http-request deny\n', "send": G},
 {"name": "keepalive", "serve": [REQ, OK, REQ, OK], "send": [G, 0.3, G]},
 {"name": "pipelined", "serve": [REQ, OK, REQ, OK], "send": G + G},
 {"name": "http10", "send": b"GET / HTTP/1.0\r\n\r\n"},
 {"name": "post", "send": b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"},
 {"name": "post-chunked", "send": b"POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
 {"name": "body", "serve": [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 16384\r\nX-Y: zzzz\r\n\r\n" + b"b" * 16384], "send": G},
 {"name": "chunked", "serve": [REQ, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"], "send": G},
 {"name": "resp-100", "serve": [REQ, b"HTTP/1.1 100 Continue\r\n\r\n" + OK], "send": G},
 {"name": "status-500", "serve": ERR, "send": G},
 {"name": "refused", "config": "    default_backend d\nbackend d\n    retries 2\n    server x 127.0.0.1:{dead}\n", "send": G},
 {"name": "no-server", "config": "    default_backend d\nbackend d\n", "send": G},
 {"name": "connect-timeout", "config": "    default_backend d\nbackend d\n    retries 1\n    server x 10.255.255.2:81\n", "send": G, "wait": 1.5},
 {"name": "deny", "config": "    http-request deny\n", "send": G},
 {"name": "return", "config": "    http-request return status 200 content-type text/plain string hello\n", "send": G},
 {"name": "resp-deny", "config": "    http-response deny\n", "send": G},
 {"name": "bad-request", "send": b"G(T / HTTP/1.1\r\n\r\n"},
 {"name": "bad-header", "send": b"GET / HTTP/1.1\r\nHo st: a\r\n\r\n"},
 {"name": "nothing-shut", "send": [SHUT]},
 {"name": "nothing-timeout", "send": b"", "wait": 2.5},
 {"name": "partial-shut", "send": [b"GET / HT", SHUT]},
 {"name": "partial-timeout", "send": b"GET / HTTP/1.1\r\n", "wait": 2.5},
 {"name": "partial-reset", "send": [b"GET / HT", 0.1, "RESET"]},
 {"name": "keepalive-idle", "send": G, "wait": 2.5},
 {"name": "resp-none", "serve": [REQ, CLOSE], "send": G},
 {"name": "resp-truncated", "serve": [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", CLOSE], "send": G},
 {"name": "resp-truncated-head", "serve": [REQ, b"HTTP/1.1 200 OK\r\nContent-Le", CLOSE], "send": G},
 {"name": "resp-garbage", "serve": [REQ, b"hello\r\n\r\n"], "send": G},
 {"name": "resp-timeout", "serve": [REQ, 3.0], "send": G, "wait": 2.8},
 {"name": "resp-timeout-body", "serve": [REQ, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", 3.0], "send": G, "wait": 2.8},
 {"name": "upload-timeout", "send": b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhe", "wait": 2.8},
 {"name": "upload-abort", "send": [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhe", 0.1, SHUT]},
 {"name": "bad-chunk", "send": b"POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"},
 {"name": "abort-before-response", "serve": [REQ, 1.0, OK], "send": [G, 0.2, SHUT]},
]

# What is captured, and the unique id, of requests and responses the proxy ends itself.
C = b"GET /a HTTP/1.1\r\nHost: a\r\nX: req-x\r\nCookie: a=1; SID=c1\r\n\r\n"
SC = [REQ, b"HTTP/1.1 200 OK\r\nSet-Cookie: SID=s1\r\nX-R: v\r\nContent-Length: 0\r\n\r\n"]
CAP = ("    capture cookie SID len 9\n    capture request header x len 9\n    capture response header x-r len 3\n"
       "    unique-id-format %rt-%[req.hdr(x)]-%[method]\n    log-format \"%CC %CS %hr %hs %ID %ST %tsc\"\n")
for name, rule, serve in [
        ("plain", "", SC),
        ("deny", "    http-request deny\n", SC),
        ("deny-status", "    http-request deny deny_status 429\n", SC),
        ("tarpit", "    timeout tarpit 100ms\n    http-request tarpit\n", SC),
        ("return", "    http-request return status 200\n", SC),
        ("redirect-rule", "    http-request redirect location /x\n", SC),
        ("redirect-kw", "    redirect location /x\n", SC),
        ("reject", "    http-request reject\n", SC),
        ("silent-drop", "    http-request silent-drop\n", SC),
        ("rule-fails", "    http-request set-header y %[str(a),bytes(0)] if FALSE\n    http-request replace-path (.*) " + "a" * 20000 + "\n", SC),
        ("backend-deny", "    default_backend d\nbackend d\n    http-request deny\n", SC),
        ("auth", "    http-request auth\n", SC),
        ("resp-deny", "    http-response deny\n", SC),
        ("resp-return", "    http-response return status 200\n", SC),
        ("resp-redirect", "    http-response redirect location /x\n", SC),
        ("after-resp", "    http-after-response del-header set-cookie\n    http-response del-header x-r\n", SC),
        ("no-server", "    default_backend d\nbackend d\n", SC),
        ("refused", "    default_backend d\nbackend d\n    retries 0\n    server x 127.0.0.1:{dead}\n", SC),
]:
    CASES.append({"name": "kept-" + name, "config": CAP + rule, "send": C, "serve": serve})

# `declare capture`, `capture` lines and rules share the slots, numbered in order.
MIXED = ("    declare capture request len 4\n    capture request header x len 3\n    declare capture response len 9\n"
         "    capture response header x-r len 3\n    http-request capture req.hdr(host) len 7\n"
         "    http-request capture str(second) id 0\n    http-response capture res.hdr(x-r) id 0\n"
         "    log-format \"%hr %hs %hrl %hsl %[capture.req.hdr(1)] %[capture.res.hdr(1)] %[capture.req.hdr(2)]\"\n")
for name, rule in [("", ""), ("-deny", "    http-request deny\n"), ("-resp-deny", "    http-response deny\n")]:
    CASES.append({"name": "mixed-slots" + name, "config": MIXED + rule, "send": C, "serve": SC})
CASES.append({"name": "rule-capture-only", "config": "    http-request capture req.hdr(host) len 7\n    log-format \"%hr %r\"\n", "send": C, "serve": SC})
CASES.append({"name": "captures-bad-request", "config": CAP, "send": b"G( / HTTP/1.1\r\n\r\n"})
# a declared slot does not delay a log which only needs the request
CASES.append({"name": "declare-logs-early", "config": "    declare capture request len 4\n    log-format \"%r\"\n", "send": C, "serve": SC})
# the body which `wait-for-body` holds counts as received
P = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"
for name, rule in [("", ""), ("-deny", "    http-request deny\n")]:
    CASES.append({"name": "wait-for-body" + name, "send": [P + b"hel", 0.2, b"loworld"],
                  "config": "    http-request wait-for-body time 1s\n" + rule + "    log-format \"%U %B %ST TR=%TR Tw=%Tw\"\n"})
CASES.append({"name": "expect-wait", "config": "    http-request wait-for-body time 1s\n    log-format \"%U %ST\"\n",
              "send": [b"POST /p HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", 0.2, b"hi"]})
# `%TR` is there once request processing ends, a deny or a redirect; rules which fail or drop leave it unset.
F = "    log-format \"TR=%TR Tw=%Tw %ST %U %ts\"\n"
D = [b"GET /a HTTP/1.1\r\n", 0.15, b"Host: a\r\n\r\n"]
for name, rule in [("plain", ""), ("deny", "http-request deny"), ("tarpit", "timeout tarpit 200ms\n    http-request tarpit"),
        ("return", "http-request return status 200"), ("redirect-rule", "http-request redirect location /x"),
        ("redirect-kw", "redirect location /x"), ("auth", "http-request auth"), ("reject", "http-request reject"),
        ("silent-drop", "http-request silent-drop"), ("rule-fails", "http-request replace-path (.*) " + "a" * 20000),
        ("pause", "http-request pause 200ms"), ("pause-deny", "http-request pause 200ms\n    http-request deny"),
        ("wait-timeout", "http-request wait-for-body time 200ms"), ("no-server", "default_backend d\nbackend d")]:
    CASES.append({"name": "TR-" + name, "config": F + "    " + rule + "\n", "send": D, "serve": [REQ, OK], "wait": 0.6})
CASES.append({"name": "TR-wait-timeout-body", "config": F + "    http-request wait-for-body time 200ms\n", "send": b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab", "wait": 0.8})
CASES.append({"name": "TR-wait-abort", "config": F + "    http-request wait-for-body time 2s\n", "send": [b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab", 0.2, SHUT]})
# a client which leaves while its request is held
for name, rule, send in [("pause", "http-request pause 1s", b"GET /p HTTP/1.1\r\nHost: a\r\n\r\n"),
        ("tarpit", "timeout tarpit 1s\n    http-request tarpit", b"GET /p HTTP/1.1\r\nHost: a\r\n\r\n")]:
    CASES.append({"name": "leaves-" + name, "config": "    " + rule + "\n    log-format \"TR=%TR Tw=%Tw Ta=%Ta %ST %ts\"\n",
                  "send": [send, 0.2, SHUT], "wait": 1.5})
# `mode tcp` streams and the headers a connection starts with.
T = "    mode tcp\n    option tcplog\n"
PRX = b"PROXY TCP4 10.1.2.3 10.4.5.6 1111 2222\r\n"
BACK = "    default_backend d\nbackend d\n    mode tcp\n"


def tcp(name, config="", send=G, **more):
    CASES.append(dict(name="tcp-" + name, config=T + config, send=send, **more))


tcp("get")
tcp("shut", send=[G, SHUT])
tcp("server-close", serve=[REQ, OK, CLOSE])
tcp("nothing", send=[SHUT], serve=[CLOSE])
tcp("nothing-null", "    option dontlognull\n", send=[SHUT], serve=[CLOSE])
tcp("client-reset", send=[G, 0.2, "RESET"], serve=[REQ, 1.0])
tcp("server-reset", serve=[REQ, 0.1, CLOSE], send=[G, b"more"])
tcp("client-timeout", "    timeout client 300ms\n    timeout server 5s\n", serve=[REQ], wait=1.0)
tcp("server-timeout", "    timeout client 5s\n    timeout server 300ms\n", serve=[REQ], wait=1.0)
tcp("refused", "    retries 2\n" + BACK + "    server x 127.0.0.1:{dead}\n", wait=3.0)
tcp("connect-timeout", "    retries 0\n" + BACK + "    server x 10.255.255.2:81\n", wait=1.5)
tcp("no-server", BACK)
tcp("content-reject", "    tcp-request content reject\n")
tcp("content-reject-wait", "    tcp-request inspect-delay 200ms\n    tcp-request content reject if WAIT_END\n", wait=0.6)
tcp("content-timeout", "    timeout client 300ms\n    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 999 }\n", wait=1.0)
tcp("content-shut", "    tcp-request inspect-delay 2s\n    tcp-request content reject if { req.len ge 999 }\n", send=[G, SHUT])
tcp("content-reset", "    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 999 }\n", send=[G, 0.1, "RESET"])
tcp("resp-reject", "    tcp-response inspect-delay 500ms\n    tcp-response content reject if { res.len gt 0 }\n")
tcp("connection-reject", "    tcp-request connection reject\n")
tcp("session-reject", "    tcp-request session reject\n")
tcp("vars", "    log-format \"%ci %fi %f %b %s %U %B %ts %Tw/%Tc/%Tt %[req.len] %[res.len]\"\n")
tcp("early", "    log-format \"%ci %b %s %Tc %ST\"\n", send=[G], wait=0.6)
tcp("logasap", "    option logasap\n", wait=0.6)
tcp("capture", "    tcp-request inspect-delay 1s\n    tcp-request content capture req.hdr(host) len 10\n")
tcp("bytes", serve=[REQ, b"x" * 100000, CLOSE])
tcp("upgrade", "    tcp-request inspect-delay 1s\n    tcp-request content switch-mode http if HTTP\n    log-format \"%ST %B %U %r %ts\"\n")
tcp("to-http-backend", "    option httplog\n    default_backend h\nbackend h\n    mode http\n    server x 127.0.0.1:{s1}\n")
for name, send in [("garbage", [b"GET / HTTP/1.1\r\n\r\n"]), ("truncated", [b"PROXY TCP4 1.2"]), ("empty", [SHUT]),
                   ("bad", [b"PROXY TCP4 x\r\n"]), ("timeout", b""), ("good", [PRX + G])]:
    CASES.append({"name": "proxy-" + name, "config": T + "    tcp-request connection expect-proxy layer4\n    timeout client-hs 300ms\n", "send": send, "wait": 0.8})
# Rules which run before there is a stream use up no number, and an upgraded stream keeps its own.
tcp("numbers-rules", "    log-format \"%rt\"\n    tcp-request connection accept\n    tcp-request session accept\n")
tcp("numbers-upgrade", "    tcp-request inspect-delay 1s\n    tcp-request content switch-mode http if HTTP\n    default_backend h\n    log-format \"%rt %ST\"\nbackend h\n    mode http\n    server x 127.0.0.1:{s1}\n", serve=[REQ, OK, REQ, OK], send=[G, 0.3, G])
# A session rule which refuses after a header: the connection was not a session yet (`session_kill_embryonic`).
for name, extra in [("", ""), ("-null", "    option dontlognull\n"), ("-format", "    error-log-format \"E %ci %ft %ts\"\n")]:
    CASES.append({"name": "tcp-session-reject-handshake" + name, "config": T + extra + "    tcp-request connection expect-proxy layer4\n    tcp-request session reject\n", "send": PRX + G})
tcp("session-drop-handshake", "    tcp-request connection expect-proxy layer4\n    tcp-request session silent-drop\n", send=PRX + G)
CASES.append({"name": "http-session-reject-handshake", "config": "    tcp-request connection expect-proxy layer4\n    tcp-request session reject\n", "send": PRX + G})
# `%ST` once an HTTP fetch has looked at the bytes of a TCP stream.
ST = "    log-format \"%ST %ts\"\n    tcp-request inspect-delay 1s\n"
for name, rule, send in [
        ("fetch", "tcp-request content accept if { req.hdr(host) -m found }", G), ("proto", "tcp-request content accept if HTTP", G),
        ("fetch-reject", "tcp-request content reject if { path -m found }", G), ("not-http", "tcp-request content accept if { req.hdr(host) -m found }", b"hello\r\n\r\n"),
        ("partial", "tcp-request content accept if { req.hdr(host) -m found }", [b"GET /a", 0.1, SHUT]), ("meth", "tcp-request content accept if METH_GET", G),
        ("payload", "tcp-request content accept if { req.len gt 0 }", G), ("use-backend", "use_backend d if { req.hdr(host) -m found }\nbackend d\n    mode tcp\n    server x 127.0.0.1:{s1}", G)]:
    tcp("status-" + name, ST + "    " + rule + "\n", send=send, wait=0.5)
CASES.append({"name": "tcp-proxy-bad-format", "config": T + "    error-log-format \"E %ci %ft %ts\"\n    tcp-request connection expect-proxy layer4\n", "send": b"GET / HTTP/1.1\r\n\r\n"})
