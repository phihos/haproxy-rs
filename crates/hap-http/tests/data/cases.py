"""The HTTP/1 corpus. Each entry is (name, bytes) for requests and
(name, bytes, request method) for responses."""

CRLF = b"\r\n"


def req(line, *headers, body=b""):
    return CRLF.join([line.encode("latin-1")] + [h.encode("latin-1") for h in headers]) + CRLF + CRLF + body


def chunked(body, *headers, line="POST /c HTTP/1.1"):
    return req(line, "Host: a", "Transfer-Encoding: chunked", *headers, body=body)


REQUESTS = []


def q(name, data):
    REQUESTS.append((name, data))


def target(name, uri, *hosts, method="GET", version="HTTP/1.1"):
    q(name, req(f"{method} {uri} {version}", *[f"Host: {h}" for h in hosts]))


# h1_host_normalization.vtc: absolute form and authority form against Host
for i, (uri, host) in enumerate([
    ("http://toto:poue@hostname:80/c1", "hostname:80"),
    ("http://hostname:8080/c2", "hostname:8080"),
    ("https://hostname:443/c3", "hostname:443"),
    ("https://hostname:80/c4", "hostname:80"),
    ("http://hostname:80/c20", "hostname"),
    ("https://hostname:443/c21", "hostname"),
    ("http://hostname/c22", "hostname:80"),
    ("https://hostname/c23", "hostname:443"),
    ("http://hostname:/c24", "hostname"),
    ("https://hostname:/c25", "hostname"),
    ("http://hostname/c26", "hostname:"),
    ("http://hostname:80/c28", "hostname:"),
    ("https://hostname:/c31", "hostname:443"),
    ("http://hostname", "hostname"),
    ("http://hostname:80", "hostname"),
    ("https://hostname:", "hostname"),
    ("https://hostname:444", "hostname:444"),
    ("http://hostname?a=b", "hostname"),
    ("http://hostname:80?c=d", "hostname:80"),
    ("http://hostname1/", "hostname2"),
    ("http://hostname:80/", "hostname:81"),
    ("http://hostname:8080/", "hostname"),
    ("http://hostname/", "hostname:81"),
    ("http://:", ":80"),
    ("https://:", ":"),
    ("HTTP://HostName:80/x", "hostname"),
    ("ftp://hostname:80/x", "hostname:80"),
    ("urn://hostname", "hostname"),
]):
    target(f"host-abs-{i}", uri, host)
for i, (uri, host) in enumerate([
    ("hostname:80", "hostname:80"),
    ("hostname:80", "hostname"),
    ("hostname:80", "hostname:"),
    ("hostname:443", "hostname:443"),
    ("hostname:443", "hostname:"),
    ("hostname:8443", "hostname:8443"),
    ("hostname", "hostname"),
    ("hostname:", "hostname"),
    ("hostname1:80", "hostname2:80"),
    ("hostname:80", "hostname:443"),
    ("hostname:8080", "hostname"),
    ("/", "hostname"),
    ("user@hostname:80", "hostname:80"),
    ("hostname:80/path", "hostname:80"),
    ("hostname:80?q", "hostname:80"),
    ("http://hostname:80/", "hostname:80"),
    ("[::1]:443", "[::1]"),
    (":80", ":80"),
]):
    target(f"host-connect-{i}", uri, host, method="CONNECT")
target("connect-no-host", "hostname:8080", method="CONNECT")
target("connect-no-host-default", "hostname:443", method="CONNECT")
target("connect-10", "a:1", method="CONNECT", version="HTTP/1.0")
target("abs-no-host", "http://hostname:80/n")
target("abs-no-host-userinfo", "http://u:p@hostname:81/n")
target("abs-no-host-empty", "http:///n")
target("abs-empty-authority-other-scheme", "file:///etc")
target("host-twice-same", "/", "a", "A")
target("host-twice-different", "/", "a", "b")
target("host-twice-port", "http://hostname1/", "hostname1:80", "hostname1")
target("host-empty", "/", "")
for i, host in enumerate(["a b", "a,b", "a/b", "a%41", "u@a", "a#", "a?", "a\\b", "[::1", "::1]", "[::1]x", "a\x80", "[::1]:80", "a_b"]):
    target(f"host-chars-{i}", "/", host)

# h1_request_target_validation.vtc and other request lines
for i, line in enumerate([
    "OPTIONS * HTTP/1.1",
    "GET * HTTP/1.1",
    "OPTIONS ** HTTP/1.1",
    "PRI * HTTP/1.1",
    "FOO * HTTP/1.1",
    "GET a/b HTTP/1.1",
    "GET ?x HTTP/1.1",
    "GET /#frag HTTP/1.1",
    "GET /a\x80b HTTP/1.1",
    "GET /a\x7fb HTTP/1.1",
    "GET /a\x01b HTTP/1.1",
    "GET http://a\x80/ HTTP/1.1",
    "GET http://[a]/ HTTP/1.1",
    "GET http://a,b/ HTTP/1.1",
    "GET  /  HTTP/1.1",
    "GET\t/\tHTTP/1.1",
    "GET / HTTP/1.0",
    "GET / HTTP/1.2",
    "GET / HTTP/2.0",
    "GET / HTTP/0.9",
    "GET / http/1.1",
    "GET / HTTP/11",
    "GET / HTTP/1.1 ",
    "GET / HTTP/1.1 x",
    "GET / RTSP/1.0",
    "GET /",
    "GET / ",
    "GET",
    "POST /",
    "get / HTTP/1.1",
    "Get / HTTP/1.1",
    "G(T / HTTP/1.1",
    " GET / HTTP/1.1",
    "QUERY /q HTTP/1.1",
    "PATCH /q HTTP/1.1",
    "DELETE /q HTTP/1.1",
    "TRACE /q HTTP/1.1",
    "BREW /q HTTP/1.1",
    "CONNECT /x HTTP/1.1",
    "CONNECT http://a/ HTTP/1.1",
]):
    q(f"line-{i}", req(line, "Host: a"))
q("line-leading-crlf", b"\r\n\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")
q("line-leading-cr", b"\rGET / HTTP/1.1\r\n\r\n")
q("line-bare-lf", b"GET / HTTP/1.1\nHost: a\n\n")
q("line-cr-without-lf", b"GET / HTTP/1.1\rHost: a\r\n\r\n")
q("end-cr-without-lf", b"GET / HTTP/1.1\r\n\rX")
q("long-uri", req("GET /" + "a" * 15000 + " HTTP/1.1"))
q("too-long-uri", b"GET /" + b"a" * 17000)
q("too-long-header", b"GET / HTTP/1.1\r\nh: " + b"v" * 17000)
q("headers-over-rewrite", req("GET / HTTP/1.1", "h: " + "v" * 15300))
q("headers-under-rewrite", req("GET / HTTP/1.1", "h: " + "v" * 15200))
q("maxhdr-fits", req("GET / HTTP/1.1", "Host: a", *["x: 1"] * 99))
q("maxhdr-over", req("GET / HTTP/1.1", "Host: a", *["x: 1"] * 100))
q("long-name", req("GET / HTTP/1.1", "n" * 256 + ": 1"))
q("name-255", req("GET / HTTP/1.1", "n" * 255 + ": 1"))

# headers
for name, headers in [
    ("values", ["A:  b  ", "C:\td\t", "E:", "F:   "]),
    ("duplicates", ["X: 1", "x: 2", "X: 1"]),
    ("empty-name", [": v"]),
    ("space-before-colon", ["A : b"]),
    ("no-colon", ["Ab"]),
    ("paren-name", ["a(b: 1"]),
    ("space-name", ["a b: 1"]),
    ("utf8-name", ["a\xe9: 1"]),
    ("underscore", ["x_a: 1", "x-b: 2"]),
    ("x-headers", ["X-Foo: 1", "x-bar: 2", "foo: 3", "xa: 4"]),
    ("ctl-value", ["foo: a\x01b"]),
    ("del-value", ["foo: a\x7fb"]),
    ("tab-obs-value", ["foo: a\tb\xe9c"]),
    ("nul-value", ["foo: a\x00b"]),
    ("cr-value", ["foo: a\rb"]),
    ("fold", ["foo: a\r\n b"]),
    ("fold-first", ["foo:\r\n b"]),
    ("fold-twice", ["foo: a\r\n\tb\r\n  c"]),
    ("fold-empty", ["foo: \r\n \r\nbar: 1"]),
    ("fold-before-first", [" foo: 1"]),
    ("te-header", ["TE: trailers"]),
    ("expect", ["Expect: 100-continue"]),
    ("connection-close", ["Connection: close"]),
    ("connection-keep-alive", ["Connection: keep-alive"]),
    ("connection-list", ["Connection: foo, close ,bar, keep-alive"]),
    ("connection-quoted", ['Connection: "a,close", b']),
    ("upgrade-without-connection", ["Upgrade: foo"]),
    ("connection-without-upgrade", ["Connection: upgrade, x"]),
    ("connection-only-upgrade", ["Connection: upgrade"]),
    ("upgrade", ["Connection: upgrade", "Upgrade: foo, bar"]),
    ("upgrade-h2c", ["Connection: upgrade", "Upgrade: h2c"]),
    ("upgrade-h2c-list", ["Connection: upgrade", "Upgrade: h2, websocket, webtransport, x"]),
    ("websocket-no-key", ["Connection: upgrade", "Upgrade: websocket"]),
    ("websocket-short-key", ["Connection: upgrade", "Upgrade: websocket", "Sec-WebSocket-Key: abc"]),
    ("websocket", ["Connection: Upgrade", "Upgrade: WebSocket", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]),
]:
    q(f"hdr-{name}", req("GET /h HTTP/1.1", "Host: a", *headers))
q("websocket-10", req("GET / HTTP/1.0", "Connection: upgrade", "Upgrade: websocket"))

# framing
for name, headers, body in [
    ("cl", ["Content-Length: 5"], b"hello"),
    ("cl-zero", ["Content-Length: 0"], b""),
    ("cl-leading-zero", ["Content-Length: 05"], b"hello"),
    ("cl-zeros", ["Content-Length: 000"], b""),
    ("cl-list", ["Content-Length: 5, 5"], b"hello"),
    ("cl-twice", ["Content-Length: 5", "content-length: 5"], b"hello"),
    ("cl-differ", ["Content-Length: 5", "Content-Length: 6"], b"hello"),
    ("cl-list-differ", ["Content-Length: 5,6"], b"hello"),
    ("cl-empty", ["Content-Length:"], b""),
    ("cl-comma", ["Content-Length: 5,"], b"hello"),
    ("cl-plus", ["Content-Length: +5"], b"hello"),
    ("cl-negative", ["Content-Length: -1"], b""),
    ("cl-space", ["Content-Length: 5 0"], b"hello"),
    ("cl-overflow", ["Content-Length: 18446744073709551616"], b""),
    ("te-chunked", ["Transfer-Encoding: chunked"], b"0\r\n\r\n"),
    ("te-case", ["Transfer-Encoding: CHUNKED"], b"0\r\n\r\n"),
    ("te-gzip-chunked", ["Transfer-Encoding: gzip, chunked"], b"0\r\n\r\n"),
    ("te-chunked-gzip", ["Transfer-Encoding: chunked, gzip"], b""),
    ("te-gzip", ["Transfer-Encoding: gzip"], b""),
    ("te-twice", ["Transfer-Encoding: chunked", "Transfer-Encoding: chunked"], b""),
    ("te-split", ["Transfer-Encoding: gzip", "Transfer-Encoding: chunked"], b"0\r\n\r\n"),
    ("te-empty", ["Transfer-Encoding:"], b""),
    ("te-trailing-comma", ["Transfer-Encoding: chunked,"], b""),
    ("te-and-cl", ["Content-Length: 3", "Transfer-Encoding: chunked"], b"0\r\n\r\n"),
    ("cl-and-te", ["Transfer-Encoding: chunked", "Content-Length: 3"], b"0\r\n\r\n"),
]:
    q(f"frame-{name}", req("POST /f HTTP/1.1", "Host: a", *headers, body=body))
q("frame-te-10", req("POST / HTTP/1.0", "Transfer-Encoding: chunked", body=b"0\r\n\r\n"))
q("frame-get-body", req("GET /f HTTP/1.1", "Content-Length: 2", body=b"hi"))
q("frame-get-10-body", req("GET /f HTTP/1.0", "Content-Length: 2", body=b"hi"))
q("frame-head-10-chunked", req("HEAD /f HTTP/1.0", "Transfer-Encoding: chunked", body=b"0\r\n\r\n"))
q("frame-options-10-body", req("OPTIONS /f HTTP/1.0", "Content-Length: 2", body=b"hi"))
q("frame-post-10", req("POST /f HTTP/1.0", "Content-Length: 2", body=b"hi"))
q("frame-connect-cl", req("CONNECT a:80 HTTP/1.1", "Content-Length: 2", body=b"hi"))

# h1_chunk_extensions.vtc and other chunks
for i, size in enumerate([
    "5", "5;a", "5;a=b", "5 ;a", "5; a", "5;a ;b", "5;a = b", '5;a="b c"', '5;a="\\"";b',
    "05", "0000000000000000000005", "5;a=b;c=d",
    "5 ", "5;", "5;a ", "5;a=", "5;=b", '5;a="b', "5;a=b c", "5x", "g", "", " 5", "5\t",
    "5;a\x01", '5;a="\x01"', '5;a="\t\xe9"', "fffffffffffff0", "100000000000000000",
]):
    q(f"chunk-size-{i}", chunked(size.encode("latin-1") + b"\r\nhello\r\n0\r\n\r\n"))
for name, body in [
    ("bare-lf-size", b"5\nhello\r\n0\r\n\r\n"),
    ("bare-lf-data", b"5\r\nhello\n0\r\n\r\n"),
    ("short-data", b"5\r\nhell\r\n0\r\n\r\n"),
    ("cr-junk", b"5\r\nhello\r0\r\n\r\n"),
    ("two", b"5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n"),
    ("last-ext", b"0;a=b\r\n\r\n"),
    ("last-zeros", b"000\r\n\r\n"),
    ("large", b"400\r\n" + b"z" * 1024 + b"\r\n0\r\n\r\n"),
    ("trailers", b"3\r\nabc\r\n0\r\nX-T: 1\r\nfoo:  b  \r\n\r\n"),
    ("trailer-fold", b"0\r\nfoo: a\r\n b\r\n\r\n"),
    ("trailer-underscore", b"0\r\nx_a: 1\r\nb: 2\r\n\r\n"),
    ("trailer-ctl", b"0\r\nfoo: a\x01b\r\n\r\n"),
    ("trailer-nul", b"0\r\nfoo: a\x00b\r\n\r\n"),
    ("trailer-bad-name", b"0\r\na(b: 1\r\nc: 2\r\n\r\n"),
    ("trailer-host", b"0\r\nHost: a\r\n\r\n"),
    ("trailer-cl", b"0\r\nContent-Length: 1\r\n\r\n"),
    ("trailer-te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
    ("trailer-te-te", b"0\r\nTE: trailers\r\n\r\n"),
    ("trailer-connection", b"0\r\nConnection: x\r\n\r\n"),
    ("trailer-no-colon", b"0\r\nabc\r\n\r\n"),
    ("trailer-maxhdr", b"0\r\n" + b"a: 1\r\n" * 101 + b"\r\n"),
    ("too-long-ext", b"5;" + b"e" * 17000 + b"\r\nhello\r\n0\r\n\r\n"),
]:
    q(f"chunk-{name}", chunked(body))


RESPONSES = []


def r(name, data, method="GET"):
    RESPONSES.append((name, data, method))


def res(line, *headers, body=b""):
    return req(line, *headers, body=body)


for i, line in enumerate([
    "HTTP/1.1 200 OK",
    "HTTP/1.1 200",
    "HTTP/1.1 200 ",
    "HTTP/1.1  200  Two  words",
    "HTTP/1.1 200 a\x01b\xe9",
    "HTTP/1.0 200 OK",
    "HTTP/2.0 200 OK",
    "HTTP/1.2 200 OK",
    "HTTP/1.1 20 short",
    "HTTP/1.1 2 short",
    "HTTP/1.1 2000 long",
    "HTTP/1.1 700000 longer",
    "HTTP/1.1 099 low",
    "HTTP/1.1 600 high",
    "HTTP/1.1 999 high",
    "HTTP/1.1 2x0 bad",
    "HTTP/1.1 OK",
    "HTTP/1.1",
    "http/1.1 200 OK",
    "HTTP/11 200 OK",
    "RTSP/1.0 200 OK",
    "HTTP/1.1\t200\tOK",
]):
    r(f"status-line-{i}", res(line, "Content-Length: 2", body=b"ok"))
for name, headers, body in [
    ("cl", ["Content-Length: 5"], b"hello"),
    ("close-delimited", [], b"until the end"),
    ("chunked", ["Transfer-Encoding: chunked"], b"5\r\nhello\r\n0\r\n\r\n"),
    ("chunked-trailers", ["Transfer-Encoding: chunked"], b"2\r\nhi\r\n0\r\nx_a: 1\r\nX-B: 2\r\n\r\n"),
    ("chunked-bad-trailer", ["Transfer-Encoding: chunked"], b"0\r\nHost: a\r\n\r\n"),
    ("cl-te", ["Content-Length: 2", "Transfer-Encoding: chunked"], b"2\r\nok\r\n0\r\n\r\n"),
    ("cl-dup", ["Content-Length: 2", "Content-Length: 2"], b"ok"),
    ("cl-differ", ["Content-Length: 2", "Content-Length: 3"], b"ok"),
    ("cl-zero-lead", ["Content-Length: 02"], b"ok"),
    ("cl-bad", ["Content-Length: two"], b"ok"),
    ("te-gzip", ["Transfer-Encoding: gzip"], b"data"),
    ("te-gzip-chunked", ["Transfer-Encoding: gzip, chunked"], b"0\r\n\r\n"),
    ("te-chunked-gzip", ["Transfer-Encoding: chunked, gzip"], b"data"),
    ("te-twice", ["Transfer-Encoding: chunked, chunked"], b"0\r\n\r\n"),
    ("te-empty", ["Transfer-Encoding:", "Content-Length: 2"], b"ok"),
    ("fold", ["foo: a\r\n b", "Content-Length: 0"], b""),
    ("underscore", ["x_a: 1", "X-Foo: 2", "Content-Length: 0"], b""),
    ("ctl", ["foo: a\x01b", "Content-Length: 0"], b""),
    ("nul", ["foo: a\x00b", "Content-Length: 0"], b""),
    ("bad-name", ["a b: 1", "c: 2", "Content-Length: 0"], b""),
    ("empty-name", [": 1", "Content-Length: 0"], b""),
    ("connection-close", ["Connection: close, x", "Content-Length: 2"], b"ok"),
    ("upgrade-without-connection", ["Upgrade: foo", "Content-Length: 0"], b""),
    ("host", ["Host: a b", "Host: c", "Content-Length: 0"], b""),
    ("maxhdr", ["x: 1"] * 101, b""),
    ("big-headers", ["h: " + "v" * 15600], b""),
    ("too-big-headers", ["h: " + "v" * 17000], b""),
]:
    r(f"res-{name}", res("HTTP/1.1 200 OK", *headers, body=body))
r("res-no-end", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n")
r("res-empty", b"")
r("res-chunk-bad", res("HTTP/1.1 200 OK", "Transfer-Encoding: chunked", body=b"x\r\n"))
r("res-204", res("HTTP/1.1 204 No Content"))
r("res-204-cl", res("HTTP/1.1 204 No Content", "Content-Length: 0"))
r("res-204-cl-body", res("HTTP/1.1 204 No Content", "Content-Length: 2", body=b"ok"))
r("res-204-te", res("HTTP/1.1 204 No Content", "Transfer-Encoding: chunked"))
r("res-304-cl", res("HTTP/1.1 304 Not Modified", "Content-Length: 10"))
r("res-304-te", res("HTTP/1.1 304 Not Modified", "Transfer-Encoding: chunked"))
r("res-100", b"HTTP/1.1 100 Continue\r\n\r\n" + res("HTTP/1.1 200 OK", "Content-Length: 2", body=b"ok"))
r("res-103", b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n" + res("HTTP/1.1 200 OK", "Content-Length: 2", body=b"ok"))
r("res-100-cl", b"HTTP/1.1 100 Continue\r\nContent-Length: 3\r\n\r\n" + res("HTTP/1.1 200 OK", "Content-Length: 0"))
r("res-100-bad-next", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 abc\r\n\r\n")
r("res-101-unasked", res("HTTP/1.1 101 Switching Protocols", "Connection: upgrade", "Upgrade: foo"))
r("res-head", res("HTTP/1.1 200 OK", "Content-Length: 100"), "HEAD")
r("res-head-chunked", res("HTTP/1.1 200 OK", "Transfer-Encoding: chunked"), "HEAD")
r("res-connect", res("HTTP/1.1 200 Connection established", "Content-Length: 100", body=b"tunnel"), "CONNECT")
r("res-connect-refused", res("HTTP/1.1 403 Forbidden", "Content-Length: 2", body=b"no"), "CONNECT")
r("res-lf-only", b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok")
r("res-leading-crlf", b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
