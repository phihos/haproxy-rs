# The compression filter: what is compressed and what is left alone, the header
# changes, and the bytes. Small pieces sent with pauses, so that both proxies
# flush at the same places.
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
GZ = "    compression algo gzip\n"
BODY = b"Hello, hello, hello compression. " * 8


def req(extra=b"", method=b"GET", accept=b"gzip", version=b"1.1"):
    head = method + b" / HTTP/" + version + b"\r\nHost: a\r\n"
    if accept is not None:
        head += b"Accept-Encoding: " + accept + b"\r\n"
    return head + extra + b"\r\n"


def resp(extra=b"", body=BODY, status=b"200 OK", ctype=b"text/plain", length=True, version=b"1.1"):
    head = b"HTTP/" + version + b" " + status + b"\r\n"
    if ctype is not None:
        head += b"Content-Type: " + ctype + b"\r\n"
    if length:
        head += b"Content-Length: %d\r\n" % len(body)
    return head + extra + b"\r\n" + body


def chunk(data):
    return b"%x\r\n%s\r\n" % (len(data), data)


def case(name, response, request=None, config=GZ, **kw):
    out = {"name": name, "serve": [REQ, response] if isinstance(response, bytes) else [REQ] + response,
           "send": req() if request is None else request, "config": config}
    out.update(kw)
    return out


CHUNKED = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"

CASES = []
for algo in ("gzip", "deflate", "raw-deflate", "identity"):
    cfg = "    compression algo %s\n" % algo
    accept = b"deflate" if "deflate" in algo else algo.encode()
    CASES.append(case("cl-" + algo, resp(), req(accept=accept), cfg))
    CASES.append(case("chunked-" + algo, CHUNKED + chunk(BODY) + b"0\r\n\r\n", req(accept=accept), cfg))
    CASES.append(case("pieces-" + algo, [CHUNKED + chunk(b"abcabcabc"), 0.1, chunk(BODY[:100]), 0.1,
                      chunk(b"x"), 0.1, b"0\r\n\r\n"], req(accept=accept), cfg))
    CASES.append(case("cl-pieces-" + algo, [resp(body=b"", length=False, extra=b"Content-Length: 30\r\n"),
                      0.1, b"0123456789", 0.1, b"0123456789", 0.1, b"0123456789"], req(accept=accept), cfg))

for name, accept in [("none", None), ("empty", b""), ("other", b"br"), ("star", b"*"), ("q0", b"gzip;q=0"),
                     ("q", b"deflate;q=0.5, gzip;q=0.8"), ("q-first", b"deflate;q=0.8, gzip;q=0.8"),
                     ("q-space", b"gzip ; q=0.1 , deflate ;  level=1;q=0.2"), ("case", b"GZip"),
                     ("prefix", b"gzipx, deflat"), ("q-bad", b"gzip;q=abc"), ("q-big", b"deflate;q=1.5, gzip;q=1"),
                     ("two-headers", b"br\r\nAccept-Encoding: gzip")]:
    CASES.append(case("accept-" + name, resp(), req(accept=accept), "    compression algo gzip deflate\n"))
    CASES.append(case("accept-identity-" + name, resp(), req(accept=accept), "    compression algo identity gzip\n"))
CASES.append(case("accept-order", resp(), req(accept=b"*"), "    compression algo gzip\n    compression algo deflate\n"))

for name, agent in [("moz4", b"Mozilla/4.0"), ("msie5", b"Mozilla/4.0 (compatible; MSIE 5.5; Windows NT)"),
                    ("msie6", b"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT)"),
                    ("msie6sv1", b"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)"),
                    ("msie7", b"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT)"), ("moz5", b"Mozilla/5.0"),
                    ("moz4short", b"Mozilla/4")]:
    CASES.append(case("agent-" + name, resp(), req(b"User-Agent: " + agent + b"\r\n")))

for status in [b"201 Created", b"202 Accepted", b"203 Non-Authoritative", b"204 No Content", b"206 Partial Content",
               b"301 Moved", b"304 Not Modified", b"400 Bad", b"500 Oops"]:
    body = b"" if status[:3] in (b"204", b"304") else BODY
    CASES.append(case("status-" + status[:3].decode(), resp(status=status, body=body)))
CASES.append(case("range", resp(status=b"206 Partial Content", extra=b"Content-Range: bytes 0-9/100\r\n", body=b"0123456789"),
                  req(b"Range: bytes=0-9\r\n")))
CASES.append(case("head", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n", req(method=b"HEAD")))
CASES.append(case("http10-client", resp(), req(version=b"1.0")))
CASES.append(case("http10-server", resp(version=b"1.0")))
CASES.append(case("close-delim", [resp(length=False), CLOSE]))
CASES.append(case("empty-cl", resp(body=b"")))
CASES.append(case("empty-chunked", CHUNKED + b"0\r\n\r\n"))
CASES.append(case("empty-chunked-later", [CHUNKED, 0.1, b"0\r\n\r\n"]))
CASES.append(case("trailers", CHUNKED + chunk(BODY) + b"0\r\nX-A: b\r\nX-B: c\r\n\r\n"))
CASES.append(case("trailers-later", [CHUNKED + chunk(BODY), 0.1, b"0\r\nX-A: b\r\n\r\n"]))
for name, extra in [("encoded", b"Content-Encoding: br\r\n"), ("identity-encoded", b"Content-Encoding: identity\r\n"),
                    ("no-transform", b"Cache-Control: no-transform\r\n"),
                    ("no-transform-list", b"Cache-Control: max-age=1, No-Transform \r\n"),
                    ("cache-other", b"Cache-Control: no-transform=1\r\n"),
                    ("etag-strong", b'ETag: "abc"\r\n'), ("etag-weak", b'ETag: W/"abc"\r\n'),
                    ("etag-bad", b"ETag: abc\r\n"), ("etag-lower-w", b'ETag: w/"abc"\r\n'),
                    ("etag-two", b'ETag: "a"\r\nETag: "b"\r\n'), ("etag-comma", b'ETag: "a,b"\r\n'),
                    ("vary", b"Vary: Cookie\r\n"), ("vary-ae", b"Vary: accept-encoding\r\n"),
                    ("vary-list", b"Vary: Cookie, Accept-Encoding, X\r\n"), ("vary-two", b"Vary: a\r\nVary: b, c\r\nX: y\r\n"),
                    ("vary-empty", b"Vary:\r\n"), ("vary-star", b"Vary: *\r\n"),
                    ("te-gzip", b"Connection: keep-alive\r\n"), ("cl-twice", b"Content-Length: %d\r\n" % len(BODY))]:
    CASES.append(case("resp-" + name, resp(extra=extra)))
for name, ctype in [("none", None), ("html", b"text/html; charset=x"), ("upper", b"TEXT/HTML"), ("json", b"application/json"),
                    ("multipart", b"multipart/mixed"), ("event", b"text/event-stream"), ("empty", b"")]:
    CASES.append(case("type-" + name, resp(ctype=ctype)))
    CASES.append(case("typelist-" + name, resp(ctype=ctype), config=GZ + "    compression type text/html application/\n"))
EVENTS = [CHUNKED.replace(b"text/plain", b"text/event-stream")]
for i in range(8):
    EVENTS += [chunk(b'data: {"id": %d, "name": "item-%d", "state": "ready"}\n\n' % (i, i * 7)), 0.05]
EVENTS += [b"0\r\n\r\n"]
CASES.append(case("events", EVENTS))
CASES.append(case("events-ring-off", EVENTS, config=GZ + "global\n    tune.comp.res.ring off\n"))
CASES.append(case("events-level9", EVENTS, config=GZ + "global\n    tune.comp.maxlevel 9\n"))
for level in (2, 3, 9):
    CASES.append(case("level-%d" % level, resp(body=BODY * 30), config=GZ + "global\n    tune.comp.maxlevel %d\n" % level))
    CASES.append(case("level-bin-%d" % level, resp(body=bytes(range(256)) * 8, ctype=b"application/x"),
                      config=GZ + "global\n    tune.comp.maxlevel %d\n" % level))

for name, size in [("below", 99), ("at", 100), ("above", 101)]:
    cfg = GZ + "    compression minsize-res 100\n"
    CASES.append(case("minsize-" + name, resp(body=b"a" * size), config=cfg))
    CASES.append(case("minsize-chunked-" + name, CHUNKED + chunk(b"a" * size) + b"0\r\n\r\n", config=cfg))
    CASES.append(case("minsize-chunked-slow-" + name, [CHUNKED + chunk(b"a" * size), 0.1, b"0\r\n\r\n"], config=cfg))

CASES.append(case("keepalive-three", [resp(), REQ, resp(body=b"short"), REQ, resp(status=b"404 No", body=b"no")],
                  [req(), 0.2, req(), 0.2, req()]))
CASES.append(case("pipelined", [resp(), REQ, resp()], req() + req()))
CASES.append(case("offload", resp(), config=GZ + "    compression offload\n"))
CASES.append(case("offload-unmatched", resp(), req(accept=b"br"), GZ + "    compression offload\n"))
CASES.append(case("direction-request-only", resp(), config=GZ + "    compression direction request\n"))
CASES.append(case("direction-response", resp(), config="    compression direction response\n" + GZ))
CASES.append(case("frontend-backend", resp(), config="""    compression algo deflate
    default_backend be
backend be
    compression algo gzip
    server s1 127.0.0.1:{s1}
""", request=req(accept=b"gzip, deflate")))
CASES.append(case("rules", resp(), config=GZ + """    http-response set-header X-Comp %[res.comp]/%[res.comp_algo] if { res.comp }
    http-response set-header Y %[res.comp]
    http-after-response set-header Z %[res.comp]/%[res.comp_algo]
"""))
CASES.append(case("rules-off", resp(status=b"404 No"), config=GZ + "    http-response set-header Y %[res.comp]/%[res.comp_algo]\n"))
CASES.append(case("rule-adds-encoding", resp(), config=GZ + "    http-response set-header Content-Encoding x\n"))
CASES.append(case("rule-deny", resp(), config=GZ + "    http-response deny\n"))
CASES.append(case("rule-status", resp(), config=GZ + "    http-response set-status 404\n"))
CASES.append(case("errorfile", [CLOSE], config=GZ + "    compression type text/html\n"))
CASES.append(case("return", resp(), config=GZ + "    http-request return status 200 content-type text/plain string aaaaaaaaaaaaaaaaaaaaaaaaaa\n"))
CASES.append(case("wait-for-body", [resp(body=b"", length=False, extra=b"Content-Length: 20\r\n"), 0.1, b"0123456789", 0.1, b"0123456789"],
                  config=GZ + "    http-response wait-for-body time 1s\n"))
CASES.append(case("resp-truncated", [resp(body=BODY)[:-50], 0.1, CLOSE]))
CASES.append(case("resp-truncated-chunked", [CHUNKED + chunk(BODY), 0.1, CLOSE]))
CASES.append(case("resp-bad-chunk", [CHUNKED + chunk(BODY), 0.1, b"zz\r\n"]))
CASES.append(case("interim", b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + resp()))

# Requests.
RQ = "    compression algo-req gzip\n"
POST = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\n"
for name, cfg in [("gzip", RQ), ("deflate", "    compression algo-req deflate\n"), ("raw", "    compression algo-req raw-deflate\n"),
                  ("identity", "    compression algo-req identity\n")]:
    CASES.append(case("req-cl-" + name, resp(), POST + b"Content-Length: %d\r\n\r\n" % len(BODY) + BODY, cfg))
    CASES.append(case("req-chunked-" + name, resp(), POST + b"Transfer-Encoding: chunked\r\n\r\n" + chunk(BODY) + b"0\r\n\r\n", cfg))
    CASES.append(case("req-pieces-" + name, resp(), [POST + b"Transfer-Encoding: chunked\r\n\r\n" + chunk(b"abcabc"), 0.1,
                      chunk(BODY), 0.1, b"0\r\nX-T: 1\r\n\r\n"], cfg))
    CASES.append(case("req-cl-pieces-" + name, resp(), [POST + b"Content-Length: 30\r\n\r\n0123456789", 0.1, b"0123456789", 0.1, b"0123456789"], cfg))
CASES.append(case("req-get", resp(), req(), RQ))
CASES.append(case("req-get-type", resp(), req(b"Content-Type: text/plain\r\n"), RQ))
CASES.append(case("req-head", resp(body=b""), req(method=b"HEAD"), RQ))
CASES.append(case("req-http10", resp(), b"POST / HTTP/1.0\r\nContent-Length: 3\r\n\r\nabc", RQ))
CASES.append(case("req-empty", resp(), POST + b"Content-Length: 0\r\n\r\n", RQ))
CASES.append(case("req-encoded", resp(), POST + b"Content-Encoding: br\r\nContent-Length: 3\r\n\r\nabc", RQ))
CASES.append(case("req-types", resp(), POST + b"Content-Length: 3\r\n\r\nabc", RQ + "    compression type-req application/\n"))
CASES.append(case("req-types-none", resp(), b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc", RQ + "    compression type-req text/\n"))
CASES.append(case("req-types-res-list", resp(), POST + b"Content-Length: 3\r\n\r\nabc", RQ + "    compression type application/\n"))
CASES.append(case("req-minsize", resp(), POST + b"Content-Length: 3\r\n\r\nabc", RQ + "    compression minsize-req 10\n"))
CASES.append(case("req-minsize-chunked", resp(), [POST + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", 0.1, b"0\r\n\r\n"], RQ + "    compression minsize-req 10\n"))
CASES.append(case("req-etag-vary", resp(), POST + b'ETag: "x"\r\nVary: a\r\nContent-Length: 3\r\n\r\nabc', RQ))
CASES.append(case("req-both", resp(), POST + b"Accept-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY, GZ + RQ))
CASES.append(case("req-wait-body", resp(), [POST + b"Content-Length: 20\r\n\r\n0123456789", 0.1, b"0123456789"],
                  RQ + "    http-request wait-for-body time 1s\n"))
CASES.append(case("req-fe-be", resp(), POST + b"Content-Length: 3\r\n\r\nabc", """    compression algo-req gzip
    default_backend be
backend be
    compression algo-req deflate
    server s1 127.0.0.1:{s1}
"""))
CASES.append(case("req-early-response", [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"], [POST + b"Content-Length: 30\r\n\r\n0123456789", 0.3, b"01234567890123456789"], RQ))

CASES.append(case("legacy-filter", resp(), config="    filter compression\n" + GZ))
CASES.append(case("legacy-comp-res", resp(), config=GZ + "    filter comp-res\n"))
CASES.append(case("instance", resp(), config="    compression algo gzip\n    filter-config http-comp-res enabled\n"))
CASES.append(case("disabled", resp(), config="    compression algo gzip\n    filter-disable http-comp-res\n"))
CASES.append(case("downgrade", resp(), config=GZ + "global\n    filter-api downgrade-to-legacy\n"))
CASES.append(case("in-defaults", resp(), config="""    server s2 127.0.0.1:{dead} disabled
defaults d
    mode http
    compression algo gzip
listen other from d
    bind 127.0.0.1:{dead}
"""))
CASES.append(case("rate-limit-0", resp(), config=GZ + "global\n    maxcomprate 1000\n    maxzlibmem 1\n"))

TRAILERS = CHUNKED + chunk(BODY) + b"0\r\nX-A: b\r\n\r\n"
CASES.append(case("drop-response-trailers", TRAILERS, config=GZ + "    option http-drop-response-trailers\n"))
CASES.append(case("drop-request-trailers", resp(), POST + b"Transfer-Encoding: chunked\r\n\r\n" + chunk(BODY) + b"0\r\nX-A: b\r\n\r\n",
                  RQ + "    option http-drop-request-trailers\n"))
CASES.append(case("refused-upgrade-early-data", [0.3, resp()], [req(b"Connection: upgrade\r\nUpgrade: foo\r\n"), 0.1, b"early"]))
CASES.append(case("no-delay", [CHUNKED + chunk(BODY), 0.1, b"0\r\n\r\n"], config=GZ + "    option http-no-delay\n"))
