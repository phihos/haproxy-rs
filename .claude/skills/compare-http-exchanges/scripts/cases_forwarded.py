# `option forwarded` (RFC 7239) on its own and after what the client sent.
def get(path=b"/", *h, host=b"a"):
    return b"GET " + path + b" HTTP/1.1\r\n" + (b"Host: " + host + b"\r\n" if host is not None else b"") + b"".join(x + b"\r\n" for x in h) + b"\r\n"
def rule(*lines):
    return "".join("    %s\n" % l for l in lines)
CASES = []
def case(name, config, send=get(), **kw):
    CASES.append(dict(name=name, config=config, send=send, **kw))
SRC = "http-request set-src hdr(x-s)"
def fwd(args, *more):
    return rule("option forwarded " + args, *more)
for n, a in [("default", ""), ("proto", "proto"), ("host", "host"), ("by", "by"), ("by-port", "by by_port"),
             ("for", "for"), ("for-port", "for for_port"), ("all", "proto host by by_port for for_port")]:
    case("fields-" + n, fwd(a))
    case("fields-v6-" + n, fwd(a, SRC, "http-request set-dst hdr(x-s)"), get(b"/", b"X-S: 2001:db8::1:2"))
# what the client sends
SENT = [b"for=1.2.3.4", b"for=unknown", b"for=_hidden", b"For=1.2.3.4", b"for=\"1.2.3.4:80\"", b"for=1.2.3.4:80",
        b"for=\"[2001:db8::1]\"", b"for=\"[2001:db8::1]:_p.p\"", b"for=[::1]", b"proto=http;for=1.1.1.1;by=_a;host=x",
        b"proto=https", b"proto=\"http\"", b"proto=ftp", b"host=a.example:80", b"host=\"a.example:80\"", b"host=a-b",
        b"host=\"[::1]:8\"", b"secret=1", b"for=1.1.1.1;for=2.2.2.2", b"for=1.1.1.1; by=2.2.2.2", b"for=1.1.1.1;",
        b"for=1.1.1.1, for=2.2.2.2", b"for=1.1.1.1, junk", b"junk, for=1.1.1.1", b"", b" ", b",", b"for=1.1.1.1,",
        b"for=\"1.1.1.1", b"for=\"1,2\"", b"for=\"_a,b\"", b"for=256.1.1.1", b"for=01.1.1.1", b"for=\"1.1.1.1:0\"",
        b"for=\"1.1.1.1:65535\"", b"for=\"1.1.1.1:65536\"", b"for=1.1.1.1;by=1.1.1.1;host=a;proto=http;junk",
        b"by=unknownx", b"for=u", b"for=1.1.1.1 ", b"for=" + b"1" * 40]
for i, v in enumerate(SENT):
    case("sent-%d" % i, fwd("for"), get(b"/", b"Forwarded: " + v))
    case("sent-two-%d" % i, fwd("for"), get(b"/", b"Forwarded: for=9.9.9.9", b"X-Q: 1", b"forwarded: " + v))
case("sent-long", fwd("for"), get(b"/", b"Forwarded: " + b", ".join([b"for=10.1.2.3"] * 1100)))
# hosts
for n, h in [("plain", b"a.b"), ("port", b"a:80"), ("v6", b"[::1]:80"), ("hyphen", b"a-b"), ("list", b"a, b"),
             ("empty", b""), ("none", None), ("under", b"a_b"), ("noport", b"a:")]:
    case("host-" + n, fwd("host"), get(b"/", host=h))
# expressions
VALUES = [b"a1", b"_a", b"unknown", b"user", b"1.2.3.4", b"[::1]", b"::1", b"1.2.3.4:5", b"80", b"0", b"65536", b"a b", b"", b"x.y-z_", b"a;b", b"u"]
EXPR = fwd("host-expr req.hdr(x-v) by-expr req.hdr(x-v) by_port-expr req.hdr(x-v) for-expr req.hdr(x-v) for_port-expr req.hdr(x-v)")
for i, v in enumerate(VALUES):
    case("expr-%d" % i, EXPR, get(b"/", b"X-V: " + v))
for n, e in [("int", "int(80)"), ("ip4", "ipv4(10.0.0.1)"), ("ip6", "ipv6(2001:db8::5)"), ("bool", "bool(1)"), ("src", "src"),
             ("bin", "str(ab),sha1"), ("none", "req.hdr(x-none)"), ("meth", "method")]:
    case("type-" + n, fwd("for-expr %s by-expr %s by_port-expr %s for_port-expr %s host-expr %s" % ((e,) * 5)))
case("be-wins", rule("use_backend be", "option forwardfor") + "backend be\n" + rule("server s1 127.0.0.1:{s1}", "option forwarded"))
case("fe-ignored", rule("use_backend be", "option forwarded") + "backend be\n" + rule("server s1 127.0.0.1:{s1}"))
case("order", rule("option forwarded", "option forwardfor", "option originalto", "http-send-name-header x-srv"))
case("rule-added", fwd("for", "http-request set-header forwarded for=7.7.7.7"))
case("restrict", fwd("for", "option http-restrict-req-hdr-names delete"), get(b"/", b"For_warded: 1"))
