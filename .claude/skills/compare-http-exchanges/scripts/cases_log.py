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
