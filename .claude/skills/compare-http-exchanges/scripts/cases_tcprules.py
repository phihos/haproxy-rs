# tcp-request and tcp-response rules on live data: inspect-delay, splits and
# timings; see SKILL.md.
ECHO = [("until", b"!"), b"ok", CLOSE]
ACC = "    tcp-request inspect-delay 600ms\n    tcp-request content accept if { req.payload(0,3) -m str abc }\n    tcp-request content reject"
LEN = "    tcp-request inspect-delay 600ms\n    tcp-request content accept if { req.len ge 6 }\n    tcp-request content reject if WAIT_END"


def case(name, config, client, server=ECHO, **more):
    CASES.append(dict(name=name, config=config, client=client, server=server, **more))


CASES = []
for name, send in {
    "whole": [b"abcdef!"],
    "split": [b"a", 0.1, b"b", 0.1, b"c!"],
    "bad": [b"xbcdef!"],
    "bad-split": [b"x", 0.2, b"bc!"],
    "short-then-nothing": [b"ab"],
    "short-then-shut": [b"ab", SHUT],
    "short-then-reset": [b"ab", 0.2, RST],
    "shut-nothing": [SHUT],
    "nothing": [],
    "late": [1.0, b"abc!"],
    "just-in-time": [0.3, b"abc!"],
    "match-then-shut": [b"abc!", SHUT],
}.items():
    case("accept-reject-" + name, ACC, send, wait=2.0)
    case("len-waitend-" + name, LEN, send, wait=2.0)

W = "    tcp-request inspect-delay 500ms\n    tcp-request content accept if WAIT_END"
case("wait-end", W, [b"abc!"])
case("wait-end-shut", W, [b"abc!", SHUT])
case("wait-end-nothing", W, [], [b"hello", CLOSE], wait=2.0)
case("delay-only", "    tcp-request inspect-delay 500ms", [b"abc!"])
case("no-delay-reject-later", "    tcp-request content reject if { req.len gt 0 }", [0.2, b"abc!"])
case("no-delay-accept-empty", "    tcp-request content reject unless { req.len eq 0 }", [0.2, b"abc!"])
case("delay-content-reject", "    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.len gt 2 }", [b"a", 0.1, b"bc!"])
case("payload-beyond", "    tcp-request inspect-delay 300ms\n    tcp-request content reject if { req.payload(20000,1) -m found }", [b"abc!"], wait=2.0)
case("payload-all", "    tcp-request inspect-delay 400ms\n    tcp-request content reject if { req.payload(0,0) -m sub zz }", [b"a", 0.1, b"zz!"])
case("payload-all-wait", "    tcp-request inspect-delay 400ms\n    tcp-request content reject if { req.payload(0,0) -m sub zz }", [b"abc!"])
case("payload-lv", "    tcp-request inspect-delay 400ms\n    tcp-request content accept if { req.payload_lv(0,1) -m str hey }\n    tcp-request content reject", [b"\x03h", 0.1, b"ey!"])
case("client-timeout-first", "    timeout client 300ms\n    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 6 }\n    tcp-request content reject if WAIT_END", [b"ab"], wait=3.0)
case("client-timeout-first-accepting", "    timeout client 300ms\n    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 6 }", [b"ab"], wait=3.0)
case("buffer-full", "    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 20000 }\n    tcp-request content reject if WAIT_END", [b"a" * 30000 + b"!"], wait=3.0)
case("buffer-full-accept", "    tcp-request inspect-delay 2s\n    tcp-request content reject if { req.len ge 20000 }\n    tcp-request content accept if { req.len ge 15000 }", [b"a" * 30000 + b"!"], wait=3.0)
case("buffer-limit", "    tcp-request inspect-delay 2s\n    tcp-request content accept if { req.len ge 15360 }\n    tcp-request content reject", [b"a" * 30000 + b"!"], wait=3.0)
case("set-var-rerun", "    tcp-request inspect-delay 400ms\n    tcp-request content set-var(txn.l) req.len\n    tcp-request content set-var(sess.a) str(x)\n    tcp-request content reject if { var(txn.l) -m int 3 } { var(sess.a) -m str x }\n    tcp-request content accept if WAIT_END", [b"abc", 0.1, b"!"])
case("set-var-rerun-2", "    tcp-request inspect-delay 400ms\n    tcp-request content set-var(txn.l) req.len\n    tcp-request content accept if { var(txn.l) -m int 4 }\n    tcp-request content reject if WAIT_END", [b"abc", 0.1, b"!"])
case("unless", "    tcp-request inspect-delay 400ms\n    tcp-request content reject unless { req.payload(0,2) -m str hi }", [b"h", 0.1, b"i!"])

# connection and session rules, which see no data.
case("connection-reject", "    tcp-request connection reject", [b"abc!"])
case("connection-reject-idle", "    tcp-request connection reject", [])
case("connection-accept-then-reject", "    tcp-request connection accept\n    tcp-request connection reject", [b"abc!"])
case("connection-cond", "    tcp-request connection reject if { src 10.0.0.0/8 }\n    tcp-request connection reject if { dst_port 1 }", [b"abc!"])
# (With data on the way, whether a session rule closes with a reset is a race.)
case("session-reject-idle", "    tcp-request session reject", [])
case("session-var", "    tcp-request session set-var(sess.x) str(y)\n    tcp-request content reject if { var(sess.x) -m str y }", [b"abc!"])
case("set-src", "    tcp-request connection set-src ipv4(1.2.3.4)\n    tcp-request content reject if { src 1.2.3.4 }", [b"abc!"])
case("set-dst-port", "    tcp-request session set-dst-port int(77)\n    tcp-request content reject if { dst_port 77 }", [b"abc!"])

# response rules
RS = [("until", b"!"), b"re", 0.2, b"sponse", 0.2, CLOSE]
R = "    tcp-response inspect-delay 600ms\n"
case("resp-accept", R + "    tcp-response content accept if { res.len ge 8 }\n    tcp-response content reject if WAIT_END", [b"a!"], RS)
case("resp-reject", R + "    tcp-response content reject if { res.payload(0,2) -m str re }", [b"a!"], RS)
case("resp-reject-end", R + "    tcp-response content accept if { res.len ge 20 }\n    tcp-response content reject", [b"a!"], RS)
case("resp-close", R + "    tcp-response content close if { res.len ge 2 }", [b"a!"], RS)
case("resp-close-wait", R + "    tcp-response content close if { res.len ge 8 }", [b"a!"], RS)
case("resp-no-delay", "    tcp-response content reject if { res.len gt 0 }", [b"a!"], RS)
case("resp-no-delay-empty", "    tcp-response content reject unless { res.len gt 0 }", [b"a!"], RS)
case("resp-silent", R + "    tcp-response content accept if { res.len ge 8 }\n    tcp-response content reject", [b"a!"], [("until", b"!"), 1.5])
case("resp-hold", R + "    tcp-response content accept if WAIT_END", [b"a!"], [("until", b"!"), b"first", 0.2, b"second", SHUT])
case("resp-server-timeout", "    timeout server 300ms\n    tcp-response inspect-delay 2s\n    tcp-response content accept if { res.len ge 8 }", [b"a!"], [("until", b"!"), b"abc", 2.5], wait=3.0)
case("resp-server-timeout-reject", "    timeout server 300ms\n    tcp-response inspect-delay 2s\n    tcp-response content reject if WAIT_END", [b"a!"], [("until", b"!"), b"abc", 2.5], wait=3.0)
case("resp-client-reset", R + "    tcp-response content accept if { res.len ge 8 }", [b"a!", 0.2, RST], [("until", b"!"), 0.5, b"abc"])
case("resp-client-shut", R + "    tcp-response content accept if { res.len ge 8 }", [b"a!", SHUT], [("until", b"!"), 0.2, b"abcdefghij", CLOSE])

# backends and switching
BE = "    use_backend b if { req.payload(0,1) -m str b }\nbackend b\n"
case("be-content", "    tcp-request inspect-delay 500ms\n    tcp-request content accept if { req.len ge 1 }\n" + BE + "    server s2 127.0.0.1:{s1}\n    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.payload(1,1) -m str r }\n    tcp-request content accept if { req.len ge 3 }", [b"b", 0.1, b"r!"])
case("be-content-ok", "    tcp-request inspect-delay 500ms\n    tcp-request content accept if { req.len ge 1 }\n" + BE + "    server s2 127.0.0.1:{s1}\n    tcp-request inspect-delay 500ms\n    tcp-request content reject if { req.payload(1,1) -m str r }\n    tcp-request content accept if { req.len ge 3 }", [b"b", 0.1, b"x!"])
case("be-server-none", "    tcp-request inspect-delay 500ms\n    tcp-request content accept if { req.len ge 1 }\n" + BE, [b"b!"])
