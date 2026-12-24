# tcp-request and tcp-response content rules in HTTP mode; see SKILL.md.
CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""
G = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-a: 1\r\n\r\nok"
SV = [("until", b"\r\n\r\n"), OK]
CASES = []
def case(name, config, client=[G], server=SV, **more):
    CASES.append(dict(name=name, config=config, client=client, server=server, **more))
case("req-reject", "    tcp-request content reject", wait=3.0)
case("req-reject-delay", "    tcp-request inspect-delay 500ms\n    tcp-request content reject if WAIT_END", wait=3.0)
case("req-accept-delay", "    tcp-request inspect-delay 500ms\n    tcp-request content accept if WAIT_END", wait=3.0)
case("req-hdr", "    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.hdr(host) a }")
case("req-nohdr", "    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.hdr(x-b) -m found }", wait=3.0)
case("req-len", "    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.len gt 0 }")
case("req-client-shut", "    tcp-request inspect-delay 1s\n    tcp-request content accept if WAIT_END", client=[G, SHUT], wait=3.0)
case("req-client-reset", "    tcp-request inspect-delay 1s\n    tcp-request content accept if WAIT_END", client=[G, 0.3, RST], wait=3.0)
case("req-client-timeout", "    timeout client 500ms\n    tcp-request inspect-delay 3s\n    tcp-request content accept if WAIT_END", wait=4.0)
case("req-client-timeout-reject", "    timeout client 500ms\n    tcp-request inspect-delay 3s\n    tcp-request content reject if WAIT_END", wait=4.0)
case("req-body", "    tcp-request inspect-delay 1s\n    tcp-request content accept if { req.body_len ge 6 }\n    tcp-request content reject", client=[b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 6\r\n\r\nabc", 0.3, b"def"], server=[("until", b"abcdef"), OK], wait=3.0)
case("req-set-var", "    tcp-request content set-var(txn.x) str(y)\n    http-request set-header x-v %[var(txn.x)]", server=[("until", b"x-v: y\r\n\r\n"), OK])
case("conn-reject", "    tcp-request connection reject")
case("be-req-reject", "    use_backend b\nbackend b\n    server s 127.0.0.1:{s1}\n    tcp-request content reject", wait=3.0)
R = "    tcp-response inspect-delay 500ms\n"
case("resp-reject-hdr", R + "    tcp-response content reject if { res.hdr(x-a) -m found }", wait=3.0)
case("resp-reject-status", R + "    tcp-response content reject if { status 200 }", wait=3.0)
case("resp-accept-hdr", R + "    tcp-response content accept if { res.hdr(x-a) -m found }", wait=3.0)
case("resp-nohdr", R + "    tcp-response content reject if { res.hdr(x-b) -m found }", wait=3.0)
case("resp-wait-end", R + "    tcp-response content accept if WAIT_END", wait=3.0)
case("resp-wait-end-reject", R + "    tcp-response content reject if WAIT_END", wait=3.0)
case("resp-len", R + "    tcp-response content accept if { res.len ge 100000 }", wait=3.0)
case("resp-uncond", R + "    tcp-response content reject", wait=3.0)
case("resp-nodelay-status", "    tcp-response content reject if { status 200 }", wait=3.0)
case("resp-nodelay-reject", "    tcp-response content reject", wait=3.0)
case("resp-nodelay-empty", "    tcp-response content reject unless { res.len gt 0 }", wait=3.0)
case("resp-close", R + "    tcp-response content close if { res.len ge 1 }", wait=3.0)
case("resp-close-nodelay", "    tcp-response content close", wait=3.0)
case("resp-setvar", "    tcp-response content set-var(txn.r) str(z)\n    http-response set-header x-r %[var(txn.r)]", wait=3.0)
case("resp-slow", R + "    tcp-response content accept if { res.len ge 1 }", server=[("until", b"\r\n\r\n"), 1.0, OK], wait=3.0)
