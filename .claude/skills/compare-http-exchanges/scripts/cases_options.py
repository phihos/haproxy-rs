# The `option` lines which change requests and responses: forwardfor, originalto,
# http-restrict-req-hdr-names, http-send-name-header, checkcache.
def get(path=b"/", *h, m=b"GET", v=b"1.1", body=b""):
    return m + b" " + path + b" HTTP/" + v + b"\r\nHost: a\r\n" + b"".join(x + b"\r\n" for x in h) + b"\r\n" + body
def rule(*lines):
    return "".join("    %s\n" % l for l in lines)
CASES = []
def case(name, config, send=get(), **kw):
    CASES.append(dict(name=name, config=config, send=send, **kw))

LONG = b"X-Forwarded-For: " + b", ".join([b"10.1.2.3"] * 1500)
SENT = {
    "none": [], "one": [b"X-Forwarded-For: 1.2.3.4"],
    "several": [b"X-Forwarded-For: 1.2.3.4", b"X-Other: q", b"x-forwarded-for: 5.6.7.8"],
    "commas": [b"X-Forwarded-For: 1.2.3.4, 5.6.7.8,,  9.9.9.9 , "], "only-commas": [b"X-Forwarded-For: ,,,"],
    "empty": [b"X-Forwarded-For:"], "blank": [b"X-Forwarded-For:    "], "odd-case": [b"x-FORWARDED-for: 1.2.3.4"],
    "long": [LONG], "quoted": [b"X-Forwarded-For: \"a,b\""], "space-name": [b"X-Forwarded-For : 1.2.3.4"],
    "underscore": [b"X_Forwarded_For: 1.2.3.4"], "connection": [b"Connection: x-forwarded-for", b"X-Forwarded-For: 1.2.3.4"],
    "original": [b"X-Original-To: 1.1.1.1", b"x-original-to: 2.2.2.2"],
}
OPTS = {
    "plain": ["option forwardfor"], "if-none": ["option forwardfor if-none"],
    "named": ["option forwardfor header X-Client if-none"], "upper": ["option forwardfor header X-FORWARDED-FOR"],
    "except-hit": ["option forwardfor except 127.0.0.0/8"], "except-miss": ["option forwardfor except 10.0.0.0/8"],
    "except-v6": ["option forwardfor except ::1"], "except-all": ["option forwardfor except 0.0.0.0/0"],
    "except-v6all": ["option forwardfor except ::/0"],
    "both": ["option forwardfor", "option originalto"], "origto": ["option originalto"],
    "origto-except": ["option originalto except 127.0.0.1", "option forwardfor"],
    "origto-named": ["option originalto header X-Forwarded-For", "option forwardfor if-none"],
}
for o, lines in OPTS.items():
    for s, headers in SENT.items():
        if o not in ("plain", "if-none", "named", "both") and s not in ("none", "one", "empty", "several"):
            continue
        case("ff-%s-%s" % (o, s), rule(*lines), get(b"/", *headers))
SOURCES = ["10.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "::", "2001:DB8::1:0:0:1", "::ffff:10.1.2.3", "::1.2.3.4",
           "fe80::1", "1:0:0:2::3", "2001:db8:0:0:0:0:2:1"]
for i, a in enumerate(SOURCES):
    for n, e in [("none", ""), ("v4", "except 10.0.0.0/8"), ("v6", "except 2001:db8::/32"), ("mapped", "except ::ffff:0:0/96")]:
        case("src-%d-%s" % (i, n), rule("http-request set-src hdr(x-s)", "http-request set-dst hdr(x-s)",
             "option forwardfor " + e, "option originalto " + e), get(b"/", b"X-S: " + a.encode()))
# frontend and backend each with their own
def split(fe, be):
    return rule("use_backend be") + rule(*fe) + "backend be\n" + rule("server s1 127.0.0.1:{s1}", *be)
for n, fe, be in [
    ("fe-only", ["option forwardfor header X-F"], []),
    ("be-only", [], ["option forwardfor header X-B"]),
    ("be-name-wins", ["option forwardfor header X-F"], ["option forwardfor header X-B"]),
    ("fe-ifnone", ["option forwardfor if-none"], ["option forwardfor"]),
    ("be-ifnone", ["option forwardfor"], ["option forwardfor if-none"]),
    ("both-ifnone", ["option forwardfor if-none"], ["option forwardfor if-none"]),
    ("fe-except", ["option forwardfor except 127.0.0.1"], ["option forwardfor"]),
    ("be-except", ["option forwardfor"], ["option forwardfor except 127.0.0.1", "option originalto"]),
    ("fe-only-ifnone", ["option forwardfor if-none"], []),
    ("orig", ["option originalto header X-F"], ["option originalto"]),
]:
    for s in ("none", "one", "empty"):
        case("split-%s-%s" % (n, s), split(fe, be), get(b"/", *SENT[s]))
case("ff-keepalive", rule("option forwardfor", "http-request set-src hdr(x-s)"),
     [get(b"/1", b"X-S: 1.1.1.1"), 0.1, get(b"/2", b"X-S: 2.2.2.2"), 0.1, get(b"/3")],
     serve=[REQ, OK, REQ, OK, REQ, OK])
case("ff-port", rule("option forwardfor", "http-request set-src-port int(0)"))
case("ff-rules-order", rule("option forwardfor", "http-request set-header x-forwarded-for first",
     "http-request add-header x-after %[req.fhdr(x-forwarded-for,-1)]"))
case("ff-sees-none", rule("option forwardfor"), get(b"/"), serve=[REQ, OK])
case("ff-upgrade", rule("option forwardfor", "option originalto", "http-send-name-header x-srv"),
     get(b"/", b"Connection: Upgrade", b"Upgrade: websocket"),
     serve=[REQ, b"HTTP/1.1 101 Switching\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n"])
case("ff-upgrade-ws", rule("option forwardfor", "http-send-name-header x-srv"),
     get(b"/", b"Connection: Upgrade", b"Upgrade: foo"),
     serve=[REQ, b"HTTP/1.1 101 Switching\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n", b"hi"])
case("ff-connect", rule("option forwardfor", "http-send-name-header x-srv"), b"CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n")
case("ff-10", rule("option forwardfor", "http-send-name-header x-srv"), get(b"/", v=b"1.0"))
case("ff-close", rule("option forwardfor", "option httpclose", "http-send-name-header x-srv"))
case("ff-expect", rule("option forwardfor", "http-send-name-header x-srv"),
     [get(b"/", b"Expect: 100-continue", b"Content-Length: 4", m=b"POST"), 0.1, b"abcd"])
case("ff-chunked", rule("option forwardfor", "http-send-name-header x-srv"),
     [get(b"/", b"Transfer-Encoding: chunked", m=b"POST"), 0.1, b"3\r\nabc\r\n", 0.1, b"0\r\nx-srv: fake\r\nX-Forwarded-For: 6\r\n\r\n"])
case("ff-buffer-request", rule("option forwardfor", "option http-buffer-request", "http-send-name-header x-srv"),
     [get(b"/", b"Content-Length: 4", m=b"POST"), 0.1, b"abcd"])

# the server's name
NAME = rule("http-send-name-header X-Srv")
for n, h in [("none", []), ("sent", [b"X-Srv: evil"]), ("sent-twice", [b"x-SRV: a", b"X-Q: 1", b"X-SRV: b,c"]), ("sent-empty", [b"X-Srv:"])]:
    case("name-" + n, NAME, get(b"/", *h))
case("name-ff-same", rule("http-send-name-header x-forwarded-for", "option forwardfor"), get(b"/", *SENT["one"]))
case("name-rule-same", rule("http-send-name-header x-srv", "http-request set-header x-srv rule"))
case("name-te", rule("http-send-name-header te"), get(b"/", b"TE: trailers"))
case("name-upgrade", rule("http-send-name-header upgrade"), get(b"/", b"Connection: upgrade", b"Upgrade: h2c"))
case("name-conn-close", rule("http-send-name-header x-srv", "option http-server-close"), get(b"/", b"Connection: close"))
case("name-cl0", rule("http-send-name-header x-srv", "http-request del-header content-length"),
     get(b"/", b"Content-Length: 4", m=b"POST", body=b"abcd"))
case("name-case", "    http-send-name-header x-srv\n    option h1-case-adjust-bogus-server\nglobal\n    h1-case-adjust x-srv X-SrV\n")
case("name-keepalive", NAME, [get(b"/1"), 0.1, get(b"/2")], serve=[REQ, OK, REQ, OK])
case("name-fe-only", rule("use_backend be", "http-send-name-header x-fe") + "backend be\n" + rule("server s1 127.0.0.1:{s1}"))
FAIL = [REQ, CLOSE]
case("name-retry", rule("http-send-name-header x-srv", "option forwardfor", "retry-on all-retryable-errors", "retries 2",
     "server s2 127.0.0.1:{s1}", "balance first"), serve=[REQ, b"HTTP/1.1 503 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", CLOSE])
# Without a `balance` line the server is drawn at random, so this one differs in
# some runs: rerun it. (Round robin itself always starts at the first server of
# the accepting thread group: group n starts at server n.)
case("name-redispatch", rule("http-send-name-header x-srv", "option forwardfor", "retry-on all-retryable-errors", "retries 3",
     "option redispatch 1", "server s2 127.0.0.1:{s1}"), serve=[REQ, b"HTTP/1.1 503 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", CLOSE], wait=3)

# header names with other characters
ODD = [b"X_A: 1", b"X-B: 2", b"x.c: 3", b"X_A: 4", b"a!#$%&'*+^`|~: 5", b"x9: 6", b"_: 7"]
for mode in ["delete", "reject", "preserve"]:
    case("restrict-" + mode, rule("option http-restrict-req-hdr-names " + mode), get(b"/", *ODD))
    case("restrict-none-" + mode, rule("option http-restrict-req-hdr-names " + mode), get(b"/", b"X-B: 2"))
    case("restrict-rule-" + mode, rule("option http-restrict-req-hdr-names " + mode, "http-request set-header x_rule 1"))
    case("restrict-be-" + mode, split([], ["option http-restrict-req-hdr-names " + mode, "http-request set-header x_be 1"]), get(b"/", b"X_A: 1"))
    case("restrict-fe-" + mode, split(["option http-restrict-req-hdr-names " + mode], ["http-request set-header x_be 1"]), get(b"/", b"X_A: 1"))
case("restrict-ff", rule("option http-restrict-req-hdr-names delete", "option forwardfor header X_Client"), get(b"/", b"X_Client: 1"))
case("restrict-ff-ifnone", rule("option http-restrict-req-hdr-names delete", "option forwardfor if-none header X_Client"), get(b"/", b"X_Client: 1"))
case("restrict-redirect", rule("option http-restrict-req-hdr-names reject", "redirect location /x"), get(b"/", b"X_A: 1"))
case("restrict-return", rule("option http-restrict-req-hdr-names reject", "http-request return status 200"), get(b"/", b"X_A: 1"))
case("restrict-trailer", rule("option http-restrict-req-hdr-names delete"),
     [get(b"/", b"Transfer-Encoding: chunked", m=b"POST"), 0.1, b"0\r\nX_T: 1\r\n\r\n"])

# cookies a cache could store
def answer(status, *h):
    return [REQ, b"HTTP/1.1 " + status + b"\r\n" + b"".join(x + b"\r\n" for x in h) + b"Content-Length: 2\r\n\r\nok"]
CC = rule("option checkcache", "http-after-response set-header x-after %[status]")
COOKIE = b"Set-Cookie: a=1"
FRESH = b"Cache-Control: max-age=60"
for n, h in [
    ("plain", []), ("max-age", [FRESH]), ("etag", [b"ETag: x"]), ("etag-empty", [b"ETag:"]), ("modified", [b"Last-Modified: x"]),
    ("expires", [b"Expires: x"]), ("public", [b"Cache-Control: public"]), ("public-fresh", [b"Cache-Control: public", FRESH]),
    ("private", [FRESH, b"Cache-Control: private"]), ("private-field", [FRESH, b"Cache-Control: private=\"set-cookie\""]),
    ("list", [b"Cache-Control: max-age=60, no-store"]), ("no-cache", [FRESH, b"Cache-Control: NO-CACHE"]),
    ("no-cache-field", [FRESH, b"Cache-Control: no-cache=\"x\""]), ("no-cache-cookie", [FRESH, b"Cache-Control: no-cache=\"set-cookie\""]),
    ("s-maxage0", [FRESH, b"Cache-Control: s-maxage=0"]), ("s-maxage", [b"Cache-Control: s-maxage=5, max-age=0"]),
    ("s-maxage-bare", [b"Cache-Control: s-maxage"]), ("max-age0", [b"Cache-Control: max-age=0", b"ETag: x"]),
    ("public-private", [b"Cache-Control: private, public", FRESH]), ("pragma", [FRESH, b"Pragma: no-cache"]),
    ("pragma-list", [FRESH, b"Pragma: a, no-cache"]), ("pragma-second", [FRESH, b"Pragma: a", b"Pragma: no-cache"]),
    ("set-cookie2", [FRESH]), ("max-agex", [b"Cache-Control: max-agex"]), ("quoted", [b"Cache-Control: a=\"x,no-store\"", FRESH]),
]:
    cookie = b"Set-Cookie2: a=1" if n == "set-cookie2" else COOKIE
    case("cache-" + n, CC, serve=answer(b"200 OK", cookie, *h))
    case("cache-403-" + n, CC, serve=answer(b"403 No", cookie, *h))
for status in [b"201 C", b"203 A", b"204 N", b"206 P", b"300 M", b"301 M", b"302 F", b"304 N", b"404 N", b"405 M", b"410 G", b"414 U", b"500 E", b"501 N"]:
    case("cache-status-" + status[:3].decode(), CC, serve=[REQ, b"HTTP/1.1 " + status + b"\r\n" + COOKIE + b"\r\n" + FRESH + b"\r\nContent-Length: 0\r\n\r\n"])
for m in [b"HEAD", b"OPTIONS", b"POST", b"PUT", b"DELETE", b"TRACE", b"FOO"]:
    case("cache-method-" + m.decode(), CC, get(b"/", m=m), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-set-method", rule("option checkcache", "http-request set-method POST"), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-from-post", rule("option checkcache", "http-request set-method GET"), get(b"/", m=b"POST"), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-set-status", rule("option checkcache", "http-response set-status 403"), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-set-status-200", rule("option checkcache", "http-response set-status 200"), serve=answer(b"403 No", COOKIE, FRESH))
case("cache-rule-cookie", rule("option checkcache", "http-response add-header set-cookie b=2"), serve=answer(b"200 OK", FRESH))
case("cache-rule-del", rule("option checkcache", "http-response del-header set-cookie"), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-after-add", rule("option checkcache", "http-after-response add-header set-cookie b=2"), serve=answer(b"200 OK", FRESH))
case("cache-interim", CC, serve=[REQ, b"HTTP/1.1 103 Early\r\n" + COOKIE + b"\r\n\r\nHTTP/1.1 200 OK\r\n" + FRESH + b"\r\nContent-Length: 0\r\n\r\n"])
case("cache-local", rule("option checkcache", "http-request return status 200 hdr set-cookie a=1 hdr cache-control public"))
case("cache-fe-only", split(["option forwardfor"], ["option checkcache"]), serve=answer(b"200 OK", COOKIE, FRESH))
case("cache-keepalive", CC, [get(), 0.2, get()], serve=answer(b"200 OK", COOKIE, FRESH) + answer(b"200 OK"))
# compressed exchanges
GZ = rule("option forwardfor", "option checkcache", "http-send-name-header x-srv", "filter compression", "compression algo gzip", "compression type text/plain")
for n, extra in [("plain", []), ("cookie", [b"Set-Cookie: a=1", b"Cache-Control: max-age=1"])]:
    case("compress-" + n, GZ, get(b"/", b"Accept-Encoding: gzip"), serve=answer(b"200 OK", b"Content-Type: text/plain", *extra))
case("compress-req", rule("option forwardfor", "http-send-name-header x-srv", "filter compression", "compression direction request",
     "compression algo-req gzip", "compression type-req text/plain"),
     get(b"/", b"Content-Type: text/plain", b"Content-Length: 4", m=b"POST", body=b"abcd"), wait=1)
