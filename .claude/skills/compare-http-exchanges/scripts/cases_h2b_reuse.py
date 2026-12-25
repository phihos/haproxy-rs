from h2backend import *

# answers requests in any number: held ones after a while
def held(n, pause=0.5):
    steps = []
    for k in range(n):
        steps.append(REQ)
    steps.append(pause)
    for k in range(n):
        steps.append(both(r(i=k), d(i=k)))
    return steps

def q(path, extra=b""):
    return b"GET " + path + b" HTTP/1.1\r\nHost: a\r\n" + extra + b"\r\n"

TWO = [[q(b"/1")], [q(b"/2")], [q(b"/3")]]
SEQ = [[q(b"/1"), ("wait", 0.3), q(b"/2"), ("wait", 0.3), q(b"/3")]]
H2C = PREFACE + settings()
H2T = [[H2C, ("wait", 0.2), settings(ack=True), headers(1, path="/1") + headers(3, path="/2"), ("wait", 1.0), headers(5, path="/3") + headers(7, path="/4")]]
MANY = [REQ, both(r(), d()), REQ, both(r(), d()), REQ, both(r(), d()), REQ, both(r(), d())]

CASES = []
def c(name, serve, clients, cfg="", settings_=(), **kw):
    CASES.append(dict(name=name, serve=serve, clients=clients, config=cfg, settings=settings_, unordered=True, **kw))

for mode in ("never", "safe", "aggressive", "always"):
    m = "    http-reuse %s\n" % mode
    c("seq-h1-" + mode, [MANY], SEQ, m)
    c("clients-seq-" + mode, [MANY], TWO, m, gap=0.4)
    c("clients-both-" + mode, [held(1, 0.5) + MANY[2:]], TWO, m, gap=0.15)
    c("h2-client-" + mode, [MANY], H2T, m, h2=True)
    c("overlap-then-new-" + mode, [[REQ, 0.8, both(r(i=0), d(i=0)), REQ, both(r(), d()), REQ, both(r(), d())], MANY], [[q(b"/1")], [q(b"/2")], [("wait", 1.2), q(b"/3")]], m, gap=0.15)
for n in (0, 1, 2):
    c("max-reuse-%d" % n, [MANY], SEQ, "    http-reuse always\n    default-server max-reuse %d\n    server s3 127.0.0.1:{s1} proto h2 max-reuse %d disabled\n" % (n, n), listen=CONFIG.replace("proto h2", "proto h2 max-reuse %d" % n))
c("limit-1-two", [[REQ, 0.5, both(r(), d()), REQ, both(r(), d())]], TWO, "    http-reuse always\n", ((3, 1),), gap=0.2)
c("limit-0", [[REQ, both(r(), d())]], [[q(b"/1")], [q(b"/2")]], "    http-reuse always\n", ((3, 0),), gap=0.3)
c("pool-max-0", [MANY], SEQ, "", listen=CONFIG.replace("proto h2", "proto h2 pool-max-conn 0"))
c("purge", [MANY], SEQ, "    http-reuse always\n", listen=CONFIG.replace("proto h2", "proto h2 pool-purge-delay 50ms"))
c("conn-name", [MANY], [[q(b"/1", b"x-n: a\r\n")], [q(b"/2", b"x-n: b\r\n")], [q(b"/3", b"x-n: a\r\n")]], "    http-reuse always\n", gap=0.4, listen=CONFIG.replace("proto h2", "proto h2 pool-conn-name hdr(x-n)"))
c("sess-limit", [MANY], [[q(b"/1"), ("wait", 0.3), q(b"/2")]], "    http-reuse never\n    max-session-srv-conns 1\n")
c("h2-never-limit1", [held(1, 0.3) + MANY[2:]], H2T, "    http-reuse never\n", ((3, 1),), h2=True)
