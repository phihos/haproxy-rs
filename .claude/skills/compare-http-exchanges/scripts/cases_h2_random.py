# Random HTTP/2 clients and HTTP/1 servers for h2frames.py: requests with and without bodies, padding, priorities,
# CONTINUATION, odd fields, small windows, resets and one frame out of place now and then.
# SEED=1 N=50 python3 -B h2frames.py cases_h2_random.py
import os
import random

from h2frames import *

R = random.Random(int(os.environ["SEED"]))
ACKS = settings(ack=True)


def pick(*choices):
    return R.choice(choices)


def chunks(payload):
    cuts = sorted(R.randrange(len(payload) + 1) for _ in range(pick(0, 0, 1, 2)))
    return [payload[a:b] for a, b in zip([0] + cuts, cuts + [len(payload)])]


def response():
    status = pick("200 OK", "200 OK", "200 OK", "201 Made", "204 No", "304 Same", "404 No", "500 Oh", "100 Continue", "103 Early")
    head = "HTTP/1.1 %s\r\n" % status
    for _ in range(pick(0, 1, 2, 5)):
        head += "%s: %s\r\n" % (pick("x-a", "X-Long", "set-cookie", "vary", "connection", "keep-alive", "upgrade",
                                     "transfer-encoding", "content-type"), pick("a", "b, c", "close", "x" * 300, ""))
    head = head.replace("transfer-encoding:", "x-te:")
    body = b"y" * pick(0, 1, 100, 100, 1000, 8000, 30000)
    kind = pick("length", "length", "chunked", "close", "trailer", "short", "none")
    if status.startswith(("204", "304", "1")):
        kind, body = "none", b""
    if kind in ("length", "short"):
        head += "content-length: %d\r\n" % (len(body) + (5 if kind == "short" else 0))
    if kind in ("chunked", "trailer"):
        head += "transfer-encoding: chunked\r\n"
        out = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in chunks(body) if p)
        body = out + b"0\r\n" + (b"x-t: v\r\n" if kind == "trailer" else b"") + b"\r\n"
    steps = [REQ]
    if status.startswith("1"):
        steps += [(head + "\r\n").encode(), pick(0.0, 0.05), RESP]
    else:
        # Mostly in one piece: how DATA frames are cut goes by how the answer is read.
        whole = (head + "\r\n").encode() + body
        for part in chunks(whole) if R.random() < 0.2 else [whole]:
            steps += [part, 0.02]
    if kind in ("close", "short") or R.random() < 0.08:
        steps.append(CLOSE)
    return steps


def request(sid):
    """The frames of one request."""
    method = pick("GET", "GET", "POST", "PUT", "HEAD", "OPTIONS", "DELETE")
    path = pick("/", "/a?b=1", "/" + "p" * 200, "*" if method == "OPTIONS" else "/*", "/a b", "a", "", "/%41")
    extra = []
    for _ in range(pick(0, 1, 2, 4)):
        extra.append(pick(("x-a", "1"), ("cookie", "a=1"), ("cookie", "b=2"), ("te", "trailers"), ("te", "gzip"),
                          ("connection", "close"), ("host", "h"), ("host", "other"), ("X-Upper", "1"),
                          ("content-length", "5"), ("content-length", "0"), ("expect", "100-continue"),
                          ("x-long", "z" * pick(100, 4000, 9000)), ("x-empty", ""), ("x-ctl", "a\x01b"),
                          (":bad", "1"), ("x y", "1"), ("upgrade", "x"), ("transfer-encoding", "chunked")))
    if R.random() < 0.7:
        extra = [f for f in extra if f[0] in ("x-a", "cookie", "x-long", "x-empty", "expect", "host")]
    body = b"b" * pick(1, 5, 200, 20000) if method in ("POST", "PUT") or R.random() < 0.08 else b""
    authority = pick("h", "h", "h:80", "a.b", None, "")
    scheme = pick("http", "http", "http", "https", "ftp", None)
    blk = block(method=method, path=path, extra=extra, scheme=scheme, authority=authority) if scheme else \
        block(method=method, path=path, extra=extra, authority=authority).replace(field(":scheme", "http"), b"")
    trailers = body and R.random() < 0.15
    flags = ES if not body else 0
    front = b""
    if R.random() < 0.1:
        flags |= PADDED
        front = b"\x03"
    if R.random() < 0.1:
        flags |= PRIO
        front += struct.pack(">IB", pick(0, sid, sid + 2), 7)
    padding = b"\0\0\0" if flags & PADDED else b""
    if R.random() < 0.15 and len(blk) > 3 and not flags & (PADDED | PRIO):
        at = R.randrange(1, len(blk))
        out = [frame(HEADERS, flags, sid, blk[:at]), frame(CONT, EH, sid, blk[at:])]
    else:
        out = [frame(HEADERS, flags | EH, sid, front + blk + padding)]
    if body:
        parts = [p[i:i + 16000] for p in chunks(body) for i in range(0, len(p), 16000)] or [b""]
        for n, part in enumerate(parts):
            out.append(data(sid, part, es=n == len(parts) - 1 and not trailers))
        if trailers:
            out.append(headers(sid, field("x-t", "v"), es=True))
    return out


def out_of_place(sid):
    return pick(data(sid, b"x"), data(sid + 2, b"x"), headers(sid), headers(sid + 1), rst(sid + 4), wu(sid, 0),
                wu(0, 0), wu(0, 0x7fffffff), wu(sid, 0x7fffffff), frame(PING, 0, 0, b"123"), ping(),
                frame(PRIORITY, 0, sid, b"1234"), frame(99, 0, sid, b"abc"), frame(SETTINGS, ACK, 0, b"123456"),
                settings((4, pick(0, 1, 100, 1 << 31))), settings((5, pick(100, 16384, 20000))), settings((1, 0)),
                frame(PUSH, EH, sid, struct.pack(">I", 2)), frame(CONT, EH, sid, b""), goaway(), goaway(sid, 2))


def case(number):
    count = pick(1, 1, 1, 2, 3)
    window = pick(None, None, None, 0, 10, 1000)
    steps = [("wait", 0.15), ACKS]
    if window is not None:
        steps.insert(1, settings((4, window)))
    frames_ = []
    for n in range(count):
        frames_ += request(1 + 2 * n)
        if count > 1 and pick(False, True):
            # Longer than the pause between an interim response and the final one.
            frames_.append(("wait", 0.2))
    for _ in range(pick(0, 0, 1, 1, 2)):
        frames_.insert(R.randrange(len(frames_) + 1), out_of_place(pick(1, 1, 3)))
    if R.random() < 0.15:
        frames_.insert(R.randrange(1, len(frames_) + 1), rst(1, pick(0, 8, 2)))
    steps += frames_
    # Whether a request which a reset or a close follows at once still reaches the
    # server is a matter of timing.
    if window is not None:
        steps += [("wait", 0.2), wu(1, pick(5, 100000)), wu(0, 100000), settings((4, pick(1000, 65535)))]
    end = R.random()
    if end < 0.06:
        steps.append("SHUT")
    elif end < 0.1:
        steps += [("wait", 0.2), pick("RESET", "CLOSE")]
    elif end < 0.14:
        steps += [goaway(), ("wait", 0.2)]
    # Frames which follow each other go out at once: whether a second write still succeeds after
    # an error is a matter of timing.
    joined = []
    for step in steps:
        if isinstance(step, bytes) and joined and isinstance(joined[-1], bytes):
            joined[-1] += step
        else:
            joined.append(step)
    found = {"name": "r%03d" % number, "client": joined, "serve": response() + [REQ, RESP]}
    if count > 1:
        found["unordered"] = True
    return found


RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
CASES = [case(n) for n in range(int(os.environ.get("N", "50")))]
