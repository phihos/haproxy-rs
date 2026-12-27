"""Random HTTP/2 clients of a `mode haterm` frontend: `SEED=1 N=100 h2frames.py cases_haterm_h2_random.py`.

Requests of every shape, several streams, bodies cut anywhere, trailers, padding, resets, small windows, a
half-close, and whole connections sent byte by byte. DATA frames of a stream count as one (where they are cut
follows from the reads), random bodies (`?R=`) are not asked for, and no two streams answer at the same time.
"""
import os
import random
import re
import struct

import haterm_random
from h2frames import *  # noqa: F401,F403

CONFIG = """
global
    nbthread 1
    node n1
defaults
    mode haterm
    timeout client 1s
frontend f
    bind 127.0.0.1:{fe} proto h2
"""


def uri(r):
    while True:
        u = haterm_random.uri(r)
        u = re.sub(r"R=[1-9]\w*", "R=0", u)
        sizes = [v for v in re.findall(r"s=([0-9a-zA-Z]+)", u) if v.isdigit() and int(v) < 15000]
        if len(sizes) == u.count("s=") and not ("p=" in u and any(int(v) > 500 for v in sizes)):
            return u


def one(r, sid):
    """The frames of one request, in pieces."""
    method = r.choice(["GET", "GET", "GET", "HEAD", "POST", "PUT", "OPTIONS", "DELETE"])
    path = uri(r)
    if path.startswith("http://"):
        path = path[len("http://h"):]
    if path.startswith("*") and method != "OPTIONS":
        path = "/" + path
    body = b""
    if method in ("POST", "PUT") or r.random() < 0.05:
        body = bytes(r.choice(b"ab") for _ in range(r.choice([0, 1, 5, 2000, 16000])))
    extra = []
    if body and r.random() < 0.6 or r.random() < 0.05:
        declared = len(body) + (r.choice([-1, 1]) if r.random() < 0.05 else 0)
        extra.append(("content-length", str(max(0, declared))))
    if r.random() < 0.15:
        extra.append(("expect", r.choice(["100-continue", "x"])))
    trailers = bool(body) and r.random() < 0.15
    parts = []
    end = not body and not trailers
    parts.append(headers(sid, method=method, path=path, es=end, extra=extra))
    if not end:
        cuts = sorted(r.randrange(len(body) + 1) for _ in range(r.choice([0, 0, 1, 2])))
        pieces = [body[a:b] for a, b in zip([0] + cuts, cuts + [len(body)])]
        for n, piece in enumerate(pieces):
            last = n == len(pieces) - 1 and not trailers
            if r.random() < 0.1:
                pad = r.randrange(0, 50)
                parts.append(frame(DATA, PADDED | (ES if last else 0), sid, bytes([pad]) + piece + b"\0" * pad))
            else:
                parts.append(data(sid, piece, es=last))
        if trailers:
            parts.append(headers(sid, field("x-t", "1")))
        # Now and then the end never comes.
        if r.random() < 0.06:
            parts.pop()
    return parts


def case(seed, n):
    r = random.Random(seed * 100000 + n)
    steps = []
    if r.random() < 0.12:
        steps.append(settings((4, r.choice([0, 1, 7, 100]))))
    sid = 1
    for _ in range(r.choice([1, 1, 1, 2, 3])):
        parts = one(r, sid)
        how = r.random()
        if how < 0.7:
            steps.append(b"".join(parts))
        else:
            for part in parts:
                steps += [part, r.choice([0.0, 0.02, 0.1])]
        if r.random() < 0.06:
            steps += [r.choice([0.03, 0.06]), rst(sid)]
        if steps and r.random() < 0.3:
            steps.append(wu(sid, r.choice([1, 100, 70000])))
        # The next one waits, so that they do not answer together.
        steps.append(("wait", 0.25))
        sid += 2
    if r.random() < 0.06:
        steps.append("SHUT")
    got = {"name": "%d" % n, "client": steps, "join_data": True, "quiet": 1.4}
    if r.random() < 0.08:
        whole = PREFACE + settings() + b"".join(s for s in steps if isinstance(s, bytes))
        if len(whole) < 400:
            got["preface"] = False
            got["client"] = [x for b in whole for x in (bytes([b]), 0.001)]
            got["name"] += "-bytewise"
    return got


CASES = [case(int(os.environ.get("SEED", "1")), n) for n in range(int(os.environ.get("N", "100")))]
