# HTTP/1 frontends: the preface upgrades, or is refused; and timeouts before it.
from h2frames import *

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s %HV %{+Q}r"
    timeout client 1s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
ACKS = settings(ack=True)
GET = headers(1)


def c(name, *steps, config="", preface=False, serve=(REQ, RESP, REQ, RESP)):
    return dict(name=name, config=config, client=list(steps), serve=list(serve), preface=preface)


CASES = [
    c("upgrade", PREFACE + settings() + ACKS + GET, ("wait", 0.3)),
    c("upgrade-split", PREFACE[:18], 0.1, PREFACE[18:] + settings(), 0.1, GET, ("wait", 0.3)),
    c("upgrade-bytewise", PREFACE[:1], 0.1, PREFACE[1:5], 0.1, PREFACE[5:23], 0.1, PREFACE[23:] + settings() + GET, ("wait", 0.3)),
    c("not-quite", PREFACE[:18] + b"XY\r\n\r\n", ("wait", 0.3)),
    c("second-request", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0.3, PREFACE + settings(), ("wait", 0.5)),
    c("disabled", PREFACE + settings() + GET, ("wait", 0.3), config="\n    option disable-h2-upgrade"),
    c("proto-h1", PREFACE + settings() + GET, ("wait", 0.3)) | {"listen": CONFIG.replace("bind 127.0.0.1:{fe}\n", "bind 127.0.0.1:{fe} proto h1\n")},
    c("partial-timeout", PREFACE[:18], ("wait", 2.0)),
]
CASES += [
    dict(name="preface-nothing", config="", client=[("wait", 2.5)], preface=False, proto=True),
    dict(name="preface-half", config="", client=[PREFACE[:10], ("wait", 2.5)], preface=False, proto=True),
    dict(name="preface-only", config="", client=[PREFACE, ("wait", 2.5)], preface=False, proto=True),
]
for case in CASES:
    if case.pop("proto", False):
        case["listen"] = CONFIG.replace("bind 127.0.0.1:{fe}\n", "bind 127.0.0.1:{fe} proto h2\n")
