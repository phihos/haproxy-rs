# `wait-for-body`: the time, at-least, full buffers and large ones, chunked,
# Expect, both directions. The server sees what the rules counted.
CONFIG = """
global
    nbthread 1
    tune.bufsize.large 64k
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
    log-format "%ST %tsc %U %B %[var(txn.n)]"
    log stdout format raw local0
"""
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
REQUEST = "    http-request wait-for-body {}\n    http-request set-header x-len %[req.body_len]\n    http-request set-header x-size %[req.body_size]\n"
RESPONSE = "    http-response wait-for-body {}\n    http-response set-header x-len %[res.body_len]\n    http-response set-header x-size %[res.body_size]\n"
CASES = []


def post(body, extra=b"", length=None):
    head = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n" % (len(body) if length is None else length)
    return head + extra + b"\r\n" + body


def case(name, config, send, **kw):
    CASES.append(dict(name=name, config=config, send=send, **kw))


head = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"
chunked = b"POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
waits = [("plain", "time 500ms"), ("least", "time 500ms at-least 4"), ("nofail", "time 300ms no-fail"),
         ("large", "time 500ms use-large-buffer"), ("zero", "time 0"), ("least-large", "time 1s at-least 40k use-large-buffer")]
for name, words in waits:
    rule = REQUEST.format(words)
    case(name + "-whole", rule, [head, 0.1, b"01234", 0.1, b"56789"])
    case(name + "-stall", rule, [head, b"012345"], wait=2.5)
    case(name + "-nothing", rule, [head], wait=2.5)
    case(name + "-half", rule, [head, b"01", "shut"])
    case(name + "-chunked", rule, [chunked, b"3\r\nabc\r\n", 0.1, b"4\r\ndefg\r\n", 0.1, b"0\r\n\r\n"])
    case(name + "-trailers", rule, [chunked + b"3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n"])
    case(name + "-split", rule, [bytes([b]) for b in post(b"abcd")])
    for size in (15000, 16000, 17000, 40000, 60000, 70000, 200000):
        body = (b"0123456789abcdef" * (size // 16 + 1))[:size]
        case("%s-%d" % (name, size), rule, [post(body)], wait=1.5)
    case(name + "-big-pieces", rule, [post(b"", length=40000), b"a" * 10000, 0.05, b"b" * 10000, 0.05, b"c" * 20000], wait=1)
rule = REQUEST.format("time 500ms")
case("expect", rule, [post(b"", b"Expect: 100-continue\r\n", 4), 0.2, b"abcd"])
case("expect-sent", rule, [post(b"abcd", b"Expect: 100-continue\r\n")])
case("expect-10", rule, [b"POST /p HTTP/1.0\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n", 0.2, b"abcd"])
case("bodyless", rule, [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"])
case("empty", rule, [post(b"")])
case("connect", rule, [b"CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n"])
case("then-next", rule, [post(b"abcd") + b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n"], serve=["req", OK, "req", OK])

resp = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"
for name, words in waits:
    rule = RESPONSE.format(words)
    get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
    case("res-" + name + "-whole", rule, get, serve=["req", resp + b"0123", 0.1, b"456789"])
    case("res-" + name + "-stall", rule, get, serve=["req", resp + b"0123", 1.5], wait=2.5)
    case("res-" + name + "-close", rule, get, serve=["req", resp + b"0123", 0.1, "close"])
    case("res-" + name + "-chunked", rule, get, serve=["req", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", 0.1, b"0\r\n\r\n"])
    case("res-" + name + "-unsized", rule, get, serve=["req", b"HTTP/1.1 200 OK\r\n\r\nabc", 0.1, b"def", "close"])
    for size in (17000, 60000, 70000):
        body = b"z" * size
        case("res-%s-%d" % (name, size), rule, get, serve=["req", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body], wait=1.5)

# A filter which holds data behind the wait.
GZ = ("    filter compression\n    compression algo gzip\n    compression type text/plain\n")
for name, words in waits:
    rule = GZ + "    http-response wait-for-body {}\n".format(words)
    get = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n"
    for size in (10, 40000, 70000):
        body = b"z" * size
        case("res-gz-%s-%d" % (name, size), rule, get, serve=["req", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % size + body], wait=1.5)
    case("res-gz-" + name + "-slow", rule, get, serve=["req", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\n0123", 0.1, b"456789"], wait=1.5)
