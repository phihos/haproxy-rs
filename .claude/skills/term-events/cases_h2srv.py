# What an HTTP/2 server does wrong on its connection, and what `term_events`
# says of it:
#   python3 -B .claude/skills/compare-http-exchanges/scripts/h2backend.py .claude/skills/term-events/cases_h2srv.py
from h2backend import *  # noqa: F401,F403

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc te=%[term_events]"
    timeout client 3s
    timeout server 1s
    timeout connect 500ms
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1} proto h2
"""

POST = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"


def raw(ft, flags, payload, sid=None):
    return lambda sids: frame(ft, flags, sids[-1] if sid is None else sid, payload)


BAD = {
    "data-idle": raw(DATA, 0, b"x", 9),
    "headers-even": raw(HEADERS, EH, b"\x88", 2),
    "frame-size": raw(PING, 0, b"123", 0),
    "too-big": raw(DATA, 0, b"x" * 20000),
    "hpack": raw(HEADERS, EH | ES, b"\xff\xff\xff\xff\xff"),
    "wu-zero": raw(WU, 0, b"\0\0\0\0", 0),
    "wu-zero-stream": raw(WU, 0, b"\0\0\0\0"),
    "wu-overflow": raw(WU, 0, b"\x7f\xff\xff\xff", 0),
    "settings-bad": raw(SETTINGS, 0, b"123", 0),
    "ping-stream": raw(PING, 0, b"12345678", 1),
    "push": raw(5, 4, b"\0\0\0\2"),
    "continuation": raw(CONT, EH, b""),
    "goaway": lambda sids: goaway(sids[-1], 0),
    "goaway-error": lambda sids: goaway(sids[-1], 11),
    "goaway-low": lambda sids: goaway(0, 2),
    "rst-0": raw(RST, 0, b"\0\0\0\0"),
    "rst-1": raw(RST, 0, b"\0\0\0\1"),
    "rst-2": raw(RST, 0, b"\0\0\0\2"),
    "rst-7": raw(RST, 0, b"\0\0\0\7"),
    "rst-8": raw(RST, 0, b"\0\0\0\10"),
    "silent": None,
}


def case(name, serve, client=GET):
    return {"name": name, "serve": [serve], "clients": [client if isinstance(client, list) else [client, ("wait", 2.5)]],
            "settings": (), "after": 0.3}


CASES = []
for name, bad in BAD.items():
    step = [] if bad is None else [bad]
    CASES.append(case(name + " waiting", [REQ, 0.2] + step + [2.0]))
    CASES.append(case(name + " answering", [REQ, r(200), d(b"ab", es=False), 0.2] + step + [2.0]))
    CASES.append(case(name + " upload", [REQ, 0.2] + step + [2.0], [POST + b"abc", ("wait", 2.5)]))
