# http-request, http-response and http-after-response actions; see SKILL.md.
G = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
def get(path, *h, m=b"GET", v=b"1.1", body=b""):
    return m + b" " + path + b" HTTP/" + v + b"\r\n" + (b"Host: a\r\n" if not any(x.lower().startswith(b"host:") for x in h) else b"") + b"".join(x + b"\r\n" for x in h) + b"\r\n" + body
def rule(*lines):
    return "".join("    %s\n" % l for l in lines)
def resp(head, body=b""):
    return [REQ, head + b"\r\n" + body]
CASES = []
def case(name, config, send=G, **kw):
    CASES.append(dict(name=name, config=config, send=send, **kw))
P = get(b"/p?x=1&y=2")
for n, p in [("plain", b"/p?x=1"), ("star", b"*"), ("abs", b"http://h/p/q?x=1"), ("abs-nopath", b"http://h"), ("noq", b"/p")]:
    m = b"OPTIONS" if p == b"*" else b"GET"
    r = get(p, b"Host: h", m=m)
    case("set-path-" + n, rule("http-request set-path /z%[path]"), r)
    case("set-pathq-" + n, rule("http-request set-pathq /z?n=2"), r)
    case("set-query-" + n, rule("http-request set-query a=%[path]"), r)
    case("set-query-empty-" + n, rule("http-request set-query %[req.hdr(none)]"), r)
    case("set-uri-" + n, rule("http-request set-uri http://other:81/u?v"), r)
    case("replace-path-" + n, rule(r"http-request replace-path (.*) /pre\1"), r)
    case("replace-pathq-" + n, rule(r"http-request replace-pathq ^/(.*) /pre/\1"), r)
    case("replace-uri-" + n, rule(r"http-request replace-uri (.*) \1!"), r)
case("set-uri-rel", rule("http-request set-uri rel"), P)
case("set-path-empty", rule("http-request set-path %[req.hdr(none)]"), P)
case("replace-header-multi", rule(r"http-request replace-header x-a (.)(.*) \2\1"), get(b"/", b"X-A: ab, cd", b"x-a:   ef  ", b"X-A: ", b"X-B: q"))
case("replace-value-multi", rule(r"http-request replace-value x-a (.)(.*) \2\1"), get(b"/", b"X-A: ab, cd ,, \"e,f\"", b"x-a:   ef  "))
case("replace-value-empty", rule(r"http-request replace-value x-a b.* %[req.hdr(none)]"), get(b"/", b"X-A: ab, bcd , e"), )
case("replace-header-host", rule(r"http-request replace-header host (.*) x\1"), get(b"http://h/p", b"Host: h"))
case("replace-resp", rule(r"http-response replace-header set-cookie ([^;]*) \1x", r"http-response replace-value x-l a b"), serve=resp(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; p=/\r\nSet-Cookie: b=2\r\nX-L: a, a,c\r\nContent-Length: 0\r\n"))
for code in [200, 204, 304, 302, 101, 599]:
    case("set-status-%d" % code, rule("http-response set-status %d" % code), serve=resp(b"HTTP/1.1 200 Fine\r\nContent-Length: 2\r\n", b"ok"))
case("set-status-reason", rule("http-response set-status 418 reason \"I am a pot\""), serve=resp(b"HTTP/1.1 200 Fine\r\nContent-Length: 2\r\n", b"ok"))
for n, r in [("loc", "location /to"), ("loc-code", "location /to code 308"), ("prefix", "prefix /pre"), ("prefix-slash", "prefix / drop-query"), ("scheme", "scheme https code 301"), ("scheme-slash", "scheme https append-slash drop-query"), ("keepq", "location /to keep-query"), ("keepq-q", "location /to?a keep-query"), ("keepq-amp", "location /to? keep-query"), ("cookie", "location /to set-cookie k=v"), ("clear", "location /to clear-cookie k="), ("cookiefmt", "location /to set-cookie-fmt k=%[path] code 303"), ("ignore-empty", "location %[req.hdr(none)] ignore-empty"), ("empty", "location %[req.hdr(none)]"), ("append", "prefix /pre append-slash"), ("code307", "location %[path] code 307")]:
    case("redirect-" + n, rule("http-request redirect " + r), P)
    case("redirect-kw-" + n, rule("redirect " + r), P)
case("redirect-head", rule("redirect location /x"), get(b"/", m=b"HEAD"))
case("redirect-10", rule("redirect location /x"), get(b"/", b"Connection: keep-alive", v=b"1.0"))
case("redirect-post", rule("redirect location /x"), get(b"/", b"Content-Length: 4", m=b"POST", body=b"abcd"))
case("redirect-post-slow", rule("redirect location /x"), [get(b"/", b"Content-Length: 4", m=b"POST", body=b"ab"), 0.1, b"cd", 0.1, G])
case("redirect-resp", rule("http-response redirect location /moved code 301 keep-query"), P)
case("redirect-resp-cond", rule("http-response redirect location /moved if { status 200 }"), P)
case("auth", rule("http-request auth realm \"a b\""), G)
case("auth-default", rule("http-request auth"), G)
case("reject", rule("http-request reject"), G)
case("deny-after", rule("http-request deny deny_status 429", "http-after-response set-header x-s %[status]"), G)
case("tarpit", rule("timeout tarpit 200ms", "http-request tarpit deny_status 429"), G, wait=1)
case("tarpit-connect-timeout", rule("http-request tarpit"), G, wait=1.2)
case("pause", rule("http-request pause 200"), G, wait=1)
case("pause-res", rule("http-response pause 200ms"), G, wait=1)
case("pause-expr", rule("http-request pause int(200)", "http-request pause req.hdr(none)"), G, wait=1)
case("pause-pipelined", rule("http-request pause 200"), G + G, serve=[REQ, OK, REQ, OK], wait=1)
AR = rule("http-after-response set-header x-st %[status]", "http-after-response del-header server", "http-after-response set-status 202 if { status 200 }")
case("ar-server", AR, serve=resp(b"HTTP/1.1 200 OK\r\nServer: s\r\nContent-Length: 2\r\n", b"ok"))
case("ar-interim", AR, serve=[REQ, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])
case("ar-deny", AR + rule("http-request deny"), G)
case("ar-return", AR + rule("http-request return status 200 content-type text/plain string hello"), G)
case("ar-redirect", AR + rule("redirect location /x"), G)
case("ar-503", AR + rule("server dead 127.0.0.1:{dead} backup", "http-request set-path /") , G, serve=[REQ, CLOSE])
case("ar-allow", rule("http-after-response allow", "http-after-response set-header x-no 1"), G)
case("ar-vars", rule("http-request set-var(req.a) str(q)", "http-request set-var(txn.b) str(t)", "http-response set-header x-req-res %[var(req.a),length]", "http-after-response set-header x-a %[var(req.a)]", "http-after-response set-header x-b %[var(txn.b)]"), G)
case("ar-vars-deny", rule("http-request set-var(req.a) str(q)", "http-request set-var(txn.b) str(t)", "http-request deny", "http-after-response set-header x-a %[var(req.a)]", "http-after-response set-header x-b %[var(txn.b)]"), G)
case("rewrite-fail-req", rule("http-request set-header x-b %[req.hdr(x)]%[req.hdr(x)]%[req.hdr(x)]"), get(b"/", b"X: " + b"a" * 6000))
case("rewrite-fail-req-lax", rule("http-request strict-mode off", "http-request set-header x-b %[req.hdr(x)]%[req.hdr(x)]%[req.hdr(x)]", "http-request set-header x-c 1"), get(b"/", b"X: " + b"a" * 6000))
case("rewrite-fail-res", rule("http-response set-header x-b %[res.hdr(x)]%[res.hdr(x)]%[res.hdr(x)]"), serve=resp(b"HTTP/1.1 200 OK\r\nX: " + b"a" * 6000 + b"\r\nContent-Length: 0\r\n"))
case("rewrite-fail-ar", rule("http-after-response set-header x-b %[res.hdr(x)]%[res.hdr(x)]%[res.hdr(x)]"), serve=resp(b"HTTP/1.1 200 OK\r\nX: " + b"a" * 6000 + b"\r\nContent-Length: 0\r\n"))
case("rewrite-fail-ar-500", rule("http-after-response set-header x-b %[str(" + "a" * 900 + ")]" + "%[str(" + "a" * 900 + ")]" * 20), G)
case("rewrite-fail-ar-deny", rule("http-request deny", "http-after-response set-header x-b %[str(" + "a" * 900 + ")]" + "%[str(" + "a" * 900 + ")]" * 20), G)
case("rewrite-fail-ar-lax", rule("http-after-response strict-mode off", "http-after-response set-header x-b %[str(" + "a" * 900 + ")]" + "%[str(" + "a" * 900 + ")]" * 20, "http-after-response set-header x-c 1"), G)
case("set-path-too-long", rule("http-request set-path /%[req.hdr(x)]%[req.hdr(x)]%[req.hdr(x)]"), get(b"/", b"X: " + b"a" * 6000))
case("redirect-too-long", rule("http-request redirect location /%[req.hdr(x)]%[req.hdr(x)]%[req.hdr(x)]"), get(b"/", b"X: " + b"a" * 6000))
for n in ["path-merge-slashes", "path-strip-dot", "path-strip-dotdot", "path-strip-dotdot full", "query-sort-by-name", "percent-to-uppercase", "percent-to-uppercase strict", "percent-decode-unreserved", "percent-decode-unreserved strict", "fragment-strip", "fragment-encode"]:
    for i, p in enumerate([b"//a//./b/../../../c/..?b=2&a=1&&a=0#f%2f%41%7e%zz", b"/a/%2e%2E/./.?", b"/%4", b"http://h//x/../y?z#q", b"/../..", b"/a/b/.."]):
        case("normalize-%s-%d" % (n.replace(" ", "-"), i), rule("http-request normalize-uri " + n), get(p, b"Host: h"))
case("hint", rule("http-request early-hint link </a>", "http-request early-hint link </b> if { path / }", "http-request early-hint x %[path]", "http-request early-hint y 1"), G)
case("hint-deny", rule("http-request early-hint link </a>", "http-request deny"), G)
case("wfb-cl", rule("http-request wait-for-body time 1s", "http-request set-header x-len %[req.body_len]"), [get(b"/", b"Content-Length: 6", m=b"POST"), 0.1, b"abc", 0.1, b"def"], wait=1.2)
case("wfb-chunked", rule("http-request wait-for-body time 1s", "http-request set-header x-body %[req.body]"), [get(b"/", b"Transfer-Encoding: chunked", m=b"POST"), 0.1, b"3\r\nabc\r\n", 0.1, b"2\r\nde\r\n0\r\nX-T: 1\r\n\r\n"], wait=1.2)
case("wfb-atleast", rule("http-request wait-for-body time 1s at-least 3", "http-request set-header x-len %[req.body_len]"), [get(b"/", b"Content-Length: 6", m=b"POST"), 0.1, b"abc", 0.3, b"def"], wait=1.2)
case("wfb-expired", rule("http-request wait-for-body time 200ms"), get(b"/", b"Content-Length: 6", m=b"POST", body=b"ab"), wait=1.2)
case("wfb-nofail", rule("http-request wait-for-body time 200ms no-fail", "http-request set-header x-len %[req.body_len]"), [get(b"/", b"Content-Length: 6", m=b"POST", body=b"ab"), 0.5, b"cdef"], wait=1.2)
case("wfb-client-timeout", rule("timeout client 300ms", "http-request wait-for-body time 5s"), get(b"/", b"Content-Length: 6", m=b"POST", body=b"ab"), wait=1.5)
case("wfb-notime", rule("timeout client 300ms", "http-request wait-for-body time 0"), get(b"/", b"Content-Length: 6", m=b"POST", body=b"ab"), wait=1.5)
case("wfb-bad-chunk", rule("http-request wait-for-body time 1s"), [get(b"/", b"Transfer-Encoding: chunked", m=b"POST"), 0.1, b"zz\r\n"], wait=1.2)
case("wfb-expect", rule("http-request wait-for-body time 1s"), [get(b"/", b"Content-Length: 2", b"Expect: 100-continue", m=b"POST"), 0.2, b"ab"], wait=1.2)
case("wfb-get", rule("http-request wait-for-body time 1s"), G)
for size, extra in [(3000, b""), (3100, b""), (20000, b"")]:
    case("wfb-full-%d" % size, rule("http-request wait-for-body time 1s", "http-request set-header x-len %[req.body_len]"), get(b"/", b"Content-Length: %d" % size, m=b"POST", body=b"a" * size), wait=1.2)
CL = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"
case("wfb-res", rule("http-response wait-for-body time 1s", "http-response set-header x-len %[res.body_len]"), serve=[REQ, CL + b"abc", 0.1, b"def"], wait=1.2)
case("wfb-res-expired", rule("http-response wait-for-body time 200ms"), serve=[REQ, CL + b"abc", 1.0], wait=1.2)
case("wfb-res-nofail", rule("http-response wait-for-body time 200ms no-fail", "http-response set-header x-len %[res.body_len]"), serve=[REQ, CL + b"abc", 0.4, b"def"], wait=1.2)
case("wfb-res-close", rule("http-response wait-for-body time 1s", "http-response set-header x-len %[res.body_len]"), serve=[REQ, CL + b"abc", CLOSE], wait=1.2)
case("wfb-res-closedelim", rule("http-response wait-for-body time 1s", "http-response set-header x-len %[res.body_len]"), serve=[REQ, b"HTTP/1.1 200 OK\r\n\r\nabc", 0.1, b"def", CLOSE], wait=1.2)
case("wfb-res-server-timeout", rule("timeout server 300ms", "http-response wait-for-body time 5s"), serve=[REQ, CL + b"abc", 2.0], wait=1.2)
case("wfb-res-head", rule("http-response wait-for-body time 1s"), get(b"/", m=b"HEAD"), serve=[REQ, CL])
case("sdrop-ttl", rule("http-request silent-drop rst-ttl 1"), G)
case("sdrop", rule("http-request silent-drop"), G)
case("strict-on", rule("http-request strict-mode off", "http-request strict-mode on", "http-request set-header x-b %[req.hdr(x)]%[req.hdr(x)]%[req.hdr(x)]"), get(b"/", b"X: " + b"a" * 6000))
case("kept-server-conn-closed", "", [G, 0.4, G], serve=[REQ, OK, 0.1, CLOSE])
case("kept-server-conn-dies", "", [G, 0.4, G], serve=[REQ, OK, REQ, CLOSE])
case("kept-server-conn-close-header", "", [G, 0.3, G], serve=[REQ, b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", 0.5, CLOSE])
CONFIG = """
global
    nbthread 1
    expose-experimental-directives
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""
