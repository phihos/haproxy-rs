"""`shutdown frontend` and a soft stop with an idle HTTP/2 client connection:
when the two GOAWAYs go out. For idle_ping.py."""
from idle_ping import *

def c(name, **kw):
    return dict(name=name, **kw)

SHUT = ("cli", "shutdown frontend li")
USR = "USR1"
CL = "    timeout client 1500ms\n    timeout server 2s\n    timeout connect 1s\n"
WHO = [("sh", SHUT), ("usr", USR)]
CASES = []
for tag, stop in WHO:
    CASES += [
        c(tag+"-fresh", base=CL, script=[(0, hello()), (0.6, stop)], until=4),
        c(tag+"-idle", base=CL, script=[(0, hello()), (0.2, request()), (0.8, stop)], until=4),
        c(tag+"-idle-fin", base=CL, defaults="timeout client-fin 400ms", script=[(0, hello()), (0.2, request()), (0.8, stop)], until=4),
        c(tag+"-ka", base=CL, defaults="timeout http-keep-alive 900ms", script=[(0, hello()), (0.2, request()), (0.8, stop)], until=4),
        c(tag+"-ka-long", base=CL, defaults="timeout http-keep-alive 3s", script=[(0, hello()), (0.2, request()), (0.8, stop)], until=5),
        c(tag+"-ping-after", base=CL, script=[(0, hello()), (0.2, request()), (0.8, stop), (1.4, ping())], until=4),
        c(tag+"-ping-after-fin", base=CL, defaults="timeout client-fin 400ms", script=[(0, hello()), (0.2, request()), (0.8, stop), (1.4, ping())], until=4),
        c(tag+"-req-after", base=CL, script=[(0, hello()), (0.2, request()), (0.8, stop), (1.4, request(3))], until=4),
        c(tag+"-req-twice", base=CL, script=[(0, hello()), (0.8, stop), (1.2, request()), (1.8, request(3)), (2.4, ping())], until=5),
        c(tag+"-open-req", base=CL, script=[(0, hello()), (0.2, request(es=False)), (0.8, stop), (1.4, frame(DATA, ES, 1, b"x"))], until=4),
        c(tag+"-half-frame", base=CL, script=[(0, hello()), (0.2, ping()[:5]), (0.8, stop)], until=4),
        c(tag+"-idleping", bind="idle-ping 500ms", base=CL, script=[(0, hello()), (0.2, request()), (0.4, stop)], until=4),
        c(tag+"-idleping-never", bind="idle-ping 500ms", answer=None, base=CL, script=[(0, hello()), (0.2, request()), (0.4, stop)], until=4),
    ]

CL_ = "    timeout client 1500ms\n    timeout server 2s\n    timeout connect 1s\n"
CASES += [
    c("usr-open-nodata", base=CL_, script=[(0, hello()), (0.2, request(es=False)), (0.8, USR)], until=4),
    c("open-nodata", base=CL_, script=[(0, hello()), (0.6, request(es=False))], until=4),
]
