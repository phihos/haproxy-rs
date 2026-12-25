# tune.h2.*: what is announced, the limits and the glitches.
from h2frames import *

RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
ACKS = settings(ack=True)
HI = [("wait", 0.15), ACKS]
BAD = lambda sid: headers(sid, extra=[("X-A", "1")])


def c(name, tune, steps, serve=(REQ, RESP, REQ, RESP, REQ, RESP), **kw):
    listen = """
global
    nbthread 1
    log stdout format raw daemon
    %s
defaults
    mode http
    log global
    log-format "%%ST %%tsc %%B %%U %%b/%%s"
    timeout client 1s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
""" % "\n    ".join(tune.split(";"))
    return dict(name=name, listen=listen, client=HI + steps, serve=list(serve), **kw)


GETS = [headers(1), ("wait", 0.2), headers(3), ("wait", 0.2), headers(5), ("wait", 0.3)]
CASES = [
    c("settings", "tune.h2.header-table-size 8192;tune.h2.max-frame-size 32768;tune.bufsize 32768;tune.h2.fe.initial-window-size 100000;tune.h2.fe.max-concurrent-streams 7", [("wait", 0.3)]),
    c("initial-window-both", "tune.h2.initial-window-size 65535;tune.h2.fe.initial-window-size 0;tune.h2.max-concurrent-streams 0", [("wait", 0.3)]),
    c("bufsize-64k-upload", "tune.bufsize 65536", [headers(1, method="POST", es=False), ("wait", 0.2), data(1, b"x" * 100, es=True), ("wait", 0.5)]),
    c("rxbuf", "tune.h2.fe.rxbuf 8m", [headers(1, method="POST", es=False), ("wait", 0.3)]),
    c("two-receiving", "tune.bufsize 16384", [headers(1, method="POST", es=False), headers(3, method="POST", es=False), ("wait", 0.2), data(1, b"a"), ("wait", 0.2), data(3, b"b"), ("wait", 0.5)]),
    c("over-limit", "tune.h2.fe.max-concurrent-streams 1", [headers(1) + headers(3) + headers(5), ("wait", 0.6)], unordered=True),
    c("total-streams", "tune.h2.fe.max-total-streams 2;tune.h2.fe.max-concurrent-streams 1", GETS),
    c("glitches", "tune.h2.fe.glitches-threshold 4", [BAD(1), BAD(3), BAD(5), ("wait", 0.2), BAD(7), ("wait", 0.5)]),
    # an idle proxy is not as busy as asked for: it says GOAWAY and goes on
    c("glitches-busy-only", "tune.h2.fe.glitches-threshold 4;tune.glitches.kill.cpu-usage 50",
      [BAD(1), BAD(3), BAD(5), ("wait", 0.8), BAD(7), BAD(9), ("wait", 0.5), headers(11), ("wait", 0.3)]),
    c("frames-at-once", "tune.h2.fe.max-frames-at-once 2;tune.h2.fe.max-rst-at-once 1", [ping(b"%08d" % i) for i in range(9)] + [("wait", 0.3)]),
    c("log-none", "tune.h2.log-errors none", [BAD(1), data(9, b"x"), ("wait", 0.3)]),
    c("log-connection", "tune.h2.log-errors connection", [BAD(1), data(9, b"x"), ("wait", 0.3)]),
    c("no-websocket", "h2-workaround-bogus-websocket-clients", [("wait", 0.3)]),
    c("disabled-h2", "tune.h2.fe.enabled off", [("wait", 0.3)]),
]
