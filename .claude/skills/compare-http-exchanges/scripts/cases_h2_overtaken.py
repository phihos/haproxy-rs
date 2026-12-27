# Requests which an error, a reset or the client's end overtakes: the body, the trailers and the end in one write or
# in the next, with the server connected to, never answering the connect, refusing, or reached after a `pause`.
# `python3 -B h2frames.py cases_h2_overtaken.py [name-part]`; a name is server.body.trailers.end.gap
import socket

from h2frames import *

# A listener whose backlog is full: a connection to it stays being made.
HOLE = socket.socket()
HOLE.bind(("127.0.0.1", 0))
HOLE.listen(0)
FILLERS = [socket.create_connection(HOLE.getsockname(), timeout=1)]
PORT = HOLE.getsockname()[1]

BASE = """
global
    nbthread 1
defaults
    mode http
    log stdout format raw local0
    option httplog
    timeout client 2s
    timeout server 2s
    timeout connect 300ms
    retries 0
listen li
    bind 127.0.0.1:{fe} proto h2
"""
SERVERS = {
    "up": "    server s1 127.0.0.1:{s1}\n",
    "hole": "    server s1 127.0.0.1:%d\n" % PORT,
    "dead": "    server s1 127.0.0.1:{dead}\n",
    "pause": "    http-request pause 100\n    server s1 127.0.0.1:{s1}\n",
}
ENDS = {
    "none": [], "rst": [rst(1)], "error": [wu(0, 0x7fffffff)], "goaway": [goaway()],
    "shut": ["SHUT"], "reset": ["RESET"], "close": ["CLOSE"],
}


def body_frames(size, trailers):
    if size == 0 and not trailers:
        return [headers(1)]
    out = [headers(1, method="POST", es=False)]
    parts = [b"b" * min(16000, size - at) for at in range(0, size, 16000)]
    for n, part in enumerate(parts):
        out.append(data(1, part, es=n == len(parts) - 1 and not trailers))
    if trailers:
        out.append(headers(1, field("x-t", "v"), es=True))
    return out


def one(server, size, trailers, end, gap):
    front = b"".join(body_frames(size, trailers))
    tail = ENDS[end]
    if gap == "same" and tail and isinstance(tail[0], bytes):
        steps = [front + tail[0]]
    elif gap == "same":
        steps = [front] + tail
    else:
        steps = [front, float(gap)] + tail
    return {"name": "%s.%d.%s.%s.%s" % (server, size, "t" if trailers else "-", end, gap),
            "client": [("wait", 0.15), settings(ack=True)] + steps + [("wait", 0.8)],
            "config": SERVERS[server], "listen": BASE, "serve": [REQ, OK], "after": 0.3}


CASES = [one(server, size, trailers, end, gap)
         for server in SERVERS for size in (0, 5, 8000, 20000, 40000) for trailers in (False, True)
         for end in ENDS for gap in ("same", "0.0", "0.05")
         if not (end == "none" and gap != "same")]
