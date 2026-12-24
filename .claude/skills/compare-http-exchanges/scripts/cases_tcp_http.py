# HTTP fetches and ACLs on the bytes of a mode tcp request; see SKILL.md.
G = b"GET /x HTTP/1.1\r\nhost: a\r\n\r\n"
SV = [("until", b"\r\n\r\n"), b"ok", CLOSE]
D = "    tcp-request inspect-delay 500ms\n"
CASES = []
def case(name, rules, client=[G], **more):
    CASES.append(dict(name=name, config=D + rules, client=client, server=SV, **more))
case("meth-after-http", "    tcp-request content reject if HTTP METH_GET")
case("meth-split", "    tcp-request content reject if HTTP METH_GET", [G[:5], 0.1, G[5:]])
case("path", "    tcp-request content reject if { path /x }")
case("path-no", "    tcp-request content reject if { path /y }")
case("ver", "    tcp-request content reject if { req.ver 1.1 }")
case("hdr", "    tcp-request content reject if { req.hdr(host) a }")
case("hdr-split", "    tcp-request content reject if { req.hdr(host) a }", [G[:20], 0.1, G[20:]])
case("http-split-accept", "    tcp-request content accept if HTTP\n    tcp-request content reject", [G[:20], 0.1, G[20:]])
case("http-partial", "    tcp-request content accept if HTTP\n    tcp-request content reject", [G[:20], b"\r\n\r\n"])
case("http-never", "    tcp-request content accept if HTTP\n    tcp-request content reject", [b"hello\r\n\r\n"])
case("not-http", "    tcp-request content reject unless HTTP", [b"\x00\x01\x02"])
case("body-len", "    tcp-request content reject if { req.body_len gt 0 }", [b"POST / HTTP/1.1\r\ncontent-length: 3\r\n\r\nabc\r\n\r\n"])
case("http09", "    tcp-request content reject if HTTP", [b"GET /\r\n\r\n"])
case("use-backend-host", "    tcp-request content accept if HTTP\n    use_backend b if { req.hdr(host) a }\nbackend b\n    server s 127.0.0.1:{dead}")
case("use-backend-host-nocontent", "    use_backend b if { req.hdr(host) a }\nbackend b\n    server s 127.0.0.1:{dead}")
case("capture", "    tcp-request content capture req.hdr(host) len 10\n    tcp-request content reject if { capture.req.hdr(0) a }")
