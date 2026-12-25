# Persistence with one server: what each side receives of cookies, and what
# happens without room for a header. Random ones are in cookies.py.
#   exchange.py cases_persistence.py
CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
    balance roundrobin
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1} cookie a
"""


def get(*headers, method=b"GET"):
    return method + b" / HTTP/1.1\r\nHost: h\r\n" + b"".join(h + b"\r\n" for h in headers) + b"Connection: close\r\n\r\n"


def answer(*headers, status=b"200 OK", body=b"ok"):
    return (b"HTTP/1.1 " + status + b"\r\n" + b"".join(h + b"\r\n" for h in headers)
            + b"Content-Length: %d\r\n\r\n" % len(body) + body)


INDIRECT = "    cookie S insert indirect\n"
PREFIX = "    cookie S prefix\n"
REWRITE = "    cookie S rewrite\n"
# A head which leaves `room` bytes less than the buffer allows.
FILL = [b"X-Fill-%d: " % i + b"f" * 1000 for i in range(14)]

CASES = []


def case(name, config, request, response=OK):
    CASES.append({"name": name, "config": config, "send": request, "serve": [REQ, response]})


for n, value in enumerate([b"S=a", b"x=1; S=a; y=2", b"S = a ;x", b"S=a, $Version=1; y", b'S="a;b"; y=1',
                           b"S=a;", b";S=a", b"S", b"=", b";;;", b"S=a; S=b", b'S="\\', b"S=a~x; y=2",
                           b"$Path=/; S=a", b"x; S=a; y", b"S=a; x", b"a=1,S=a ,  b=2"]):
    for mode, config in [("indirect", INDIRECT), ("prefix", PREFIX)]:
        case("%s request %d" % (mode, n), config, get(b"Cookie: " + value))
case("two headers", INDIRECT, get(b"Cookie: S=a", b"X: 1", b"Cookie: k=v; S=a", b"cookie: S=a"))
case("h1.0", INDIRECT, b"GET / HTTP/1.0\r\nCookie: S=a\r\n\r\n")
for n, value in enumerate([b"S=zz", b"S = zz ; Path=/", b"S=zz, S=2", b'S="z;z"; x', b"S", b"S=", b"=zz", b"x=1; S=zz",
                           b"  S =\t zz"]):
    for mode, config in [("rewrite", REWRITE), ("prefix", PREFIX), ("insert", "    cookie S insert\n"),
                         ("preserve", "    cookie S insert preserve\n"), ("indirect", INDIRECT)]:
        case("%s response %d" % (mode, n), config, get(b"Cookie: S=a" if n % 2 else b"X: 1"),
             answer(b"Set-Cookie: " + value))
case("interim", "    cookie S insert\n", get(), b"HTTP/1.1 103 Early Hints\r\nSet-Cookie: S=q\r\n\r\n" + answer())
case("switching", "    cookie S insert\n", get(b"Connection: upgrade", b"Upgrade: x"),
     b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n")
case("post only", "    cookie S insert postonly\n    http-request set-method GET\n", get(method=b"POST"))
case("set-method", "    cookie S insert postonly\n    http-request set-method POST\n", get())
for extra in (15000, 15100, 15200, 15280, 15320):
    fill = [b"X-Fill: " + b"f" * extra]
    case("no room to insert %d" % extra, "    cookie S insert\n", get(), answer(*fill))
    case("no room to prefix %d" % extra, "    cookie S prefix\n    server s2 127.0.0.1:{dead} disabled\n",
         get(), answer(b"Set-Cookie: S=" + b"v" * extra))
    case("no room for private %d" % extra, "    cookie S insert nocache\n", get(),
         answer(b"Cache-Control: public", *fill))
# Rules and persistence may use the room kept for rewriting; a long attribute
# goes past it.
for extra in (13000, 14000, 14500, 15000):
    fill = [b"X-Fill: " + b"f" * extra]
    case("past the reserve %d" % extra, "    cookie S insert attr " + "a" * 2500 + "\n", get(), answer(*fill))
    case("private past the reserve %d" % extra, "    cookie S insert nocache attr " + "a" * 2500 + "\n", get(),
         answer(b"Cache-Control: public", *fill))
case("checkcache", "    option checkcache\n", get(), answer(b"Set-Cookie: x=1", b"Cache-Control: public"))
case("checkcache inserted", "    option checkcache\n    cookie S insert\n", get(), answer(b"Cache-Control: public"))
case("checkcache deleted", "    option checkcache\n    cookie S insert\n", get(),
     answer(b"Set-Cookie: S=1", b"Cache-Control: public"))
case("after response", INDIRECT + "    http-response set-header X-Seen %[res.hdr(set-cookie)]\n", get(),
     answer(b"Set-Cookie: S=1"))
case("rule adds cookie", REWRITE + "    http-response add-header Set-Cookie S=rule\n", get())
case("return keeps cookie", INDIRECT + "    http-request return status 200 hdr X-C %[req.hdr(cookie)]\n",
     get(b"Cookie: S=a; y=1"))
case("rules see it", INDIRECT + "    http-request set-header X-Seen %[req.hdr(cookie)]\n", get(b"Cookie: S=a; y=1"))
case("balance on what is left", INDIRECT + "    http-request set-header X-Seen %[req.cook(S)]\n", get(b"Cookie: S=a"))
