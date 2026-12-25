# `set-timeout`: each changes what the running stream waits for; run with
# logs.py, whose masked times keep the order of magnitude out, so give each
# case a custom format and a wait on either side of the limit.
G = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
P = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab"
F = '    log-format "%ST %tsc %[cur_client_timeout]/%[cur_server_timeout]/%[cur_connect_timeout]/%[cur_queue_timeout]/%[cur_tunnel_timeout]/%[cur_tarpit_timeout]"\n'
CASES = []


def case(name, lines, send=G, **kw):
    CASES.append(dict(name=name, config=F + "".join("    %s\n" % l for l in lines), send=send, **kw))


late = [b"req", 0.8, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]
late = ["req", 0.8, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]
slow_body = ["req", b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab", 0.8, b"cd"]
case("none", [])
case("server-short", ["http-request set-timeout server 300ms"], serve=late, wait=1.2)
case("server-long", ["timeout server 300ms", "http-request set-timeout server 2s"], serve=late, wait=1.2)
case("server-expr", ["http-request set-timeout server int(300)"], serve=late, wait=1.2)
case("server-expr-none", ["http-request set-timeout server req.hdr(none)"], serve=late, wait=1.2)
case("server-response", ["http-response set-timeout server 300ms"], serve=slow_body, wait=1.2)
case("server-response-long", ["timeout server 300ms", "http-response set-timeout server 2s"], serve=slow_body, wait=1.2)
case("client-short", ["http-request set-timeout client 300ms"], P, wait=1.2)
case("client-long", ["timeout client 300ms", "http-request set-timeout client 1s"], [P, 0.6, b"cdefghij"], wait=1.2)
case("client-wait", ["http-request set-timeout client 300ms", "http-request wait-for-body time 2s"], P, wait=1.2)
case("client-body-response", ["http-response set-timeout client 300ms"], P, serve=late, wait=1.2)
case("connect", ["default_backend d", "backend d", "http-request set-timeout connect 100ms", "retries 1", "server x 10.255.255.2:81"], wait=1.5)
case("connect-front-lost", ["http-request set-timeout connect 100ms", "default_backend d", "backend d", "retries 0", "timeout connect 700ms", "server x 10.255.255.2:81"], wait=1.5)
case("queue", ["default_backend d", "backend d", "http-request set-timeout queue 200ms", "server x {s1}", ])
case("queue-full", ["default_backend d", "backend d", "http-request set-timeout queue 200ms", "server x 127.0.0.1:{s1} maxconn 1", "timeout queue 2s"],
     [G], wait=1.5)
CASES.pop(-2)
case("tarpit", ["http-request set-timeout tarpit 600ms", "http-request tarpit"], wait=1.5)
case("tarpit-expr", ["timeout tarpit 2s", "http-request set-timeout tarpit int(200)", "http-request tarpit"], wait=1)
TUN = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n"
up = ["req", b"HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n", 1.0, b"late"]
case("tunnel-short", ["http-request set-timeout tunnel 300ms"], TUN, serve=up, wait=1.5)
case("tunnel-long", ["timeout tunnel 300ms", "http-request set-timeout tunnel 3s"], TUN, serve=up, wait=1.5)
case("tunnel-response", ["http-response set-timeout tunnel 300ms"], TUN, serve=up, wait=1.5)
case("other-backend", ["http-request set-timeout server 3s", "http-request set-timeout client 3s", "http-request set-timeout tunnel 3s", "http-request set-timeout queue 3s", "http-request set-timeout tarpit 3s", "http-request set-timeout connect 3s", "default_backend d", "backend d", "server x 127.0.0.1:{s1}"])
# A value past 31 bits has expired before the wait.
quick = ["req", OK] if False else ["req", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]
for value in ("int(-1)", "int(99999999999)", "int(2147483648)", "int(4294967296)"):
    for kind in ("client", "server", "connect", "queue", "tunnel", "tarpit"):
        rules = ["http-request set-timeout %s %s" % (kind, value)]
        if kind == "tarpit":
            rules.append("http-request tarpit")
        send, serve = (P, quick) if kind == "client" else (TUN, up) if kind == "tunnel" else (G, late)
        case("%s-%s" % (value, kind), rules, send, serve=serve, wait=1.5)
case("return", ["http-request set-timeout server 3s", "http-request return status 200"])
case("deny", ["http-request deny"])
