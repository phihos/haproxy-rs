"""Random ends of HTTP/2 on both sides for idle_ping.py, `term_events` and the
counters included: `SEED=1 N=100 python3 -B idle_ping.py random_h2_ends.py`.

A case is either a server which answers a request in pieces and ends in some
way, or a client whose connection goes wrong in some way. Steps are far enough
apart not to race."""
import os
import random

from idle_ping import *

LOG = 'log-format "%ci %ST %B %tsc te=%[term_events] g=%[fc_glitches] bg=%[bc_glitches]"'


def u32(n):
    return struct.pack(">I", n)


def back(rng):
    body = rng.choice(["ok", "split", "trailers", "headonly", "nohead"])
    end = rng.choice([None, "rst", "goaway", "CLOSE", "SHUT", "RESET", "badframe", "badstatus", "short"])
    code = rng.choice([0, 1, 2, 5, 7, 8, 11])

    def reply(sid):
        head = field(":status", "xx" if end == "badstatus" else "200")
        if end == "short":
            head += field("content-length", "9")
        steps = []
        if body != "nohead":
            steps.append((0, frame(HEADERS, EH | (ES if body == "headonly" else 0), sid, head)))
        if body == "ok":
            steps.append((0, frame(DATA, ES, sid, b"ok")))
        elif body == "split":
            steps.append((0.6, frame(DATA, ES, sid, b"ok")))
        elif body == "trailers":
            steps.append((0, frame(DATA, 0, sid, b"ok") + frame(HEADERS, EH | ES, sid, field("x", "y"))))
        what = {"rst": frame(RST, 0, sid, u32(code)), "goaway": frame(GOAWAY, 0, 0, u32(sid) + u32(code)),
                "badframe": frame(PING, 0, 1, b"abcdefgh")}.get(end, end)
        if end in ("rst", "goaway", "CLOSE", "SHUT", "RESET", "badframe"):
            steps.append((0.3, what))
        # What is due at once goes in one write: whether it arrives in one
        # read is otherwise a race, and shows in `term_events`.
        joined = []
        for delay, piece in steps:
            if joined and not delay and isinstance(piece, bytes):
                joined[-1] = (joined[-1][0], joined[-1][1] + piece)
            else:
                joined.append((delay, piece))
        return joined

    get = b"GET /g HTTP/1.1\r\nHost: a\r\n"
    post = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n"
    method = rng.choice([get, get, post])
    request = method + rng.choice([b"", b"Connection: close\r\n"]) + b"\r\n"
    if method == post:
        request += b"abc"
    return dict(side="back", defaults="timeout server 1100ms; " + LOG, reply=reply, keep_te=True,
                clients=[(0, request)], until=2.6,
                backend="http-reuse " + rng.choice(["safe", "safe", "always"]))


def front(rng):
    hello_ = hello()
    pieces = {
        "preface": PREFACE, "part": PREFACE[:rng.randrange(1, 24)], "bad": b"GET / HTTP/1.1\r\n\r\n",
        "hello": hello_, "shorthello": hello_[:rng.randrange(25, len(hello_) + 1)],
        "nosettings": PREFACE + ping(),
        "request": hello_ + request(1), "open": hello_ + request(1, es=False),
    }
    start = rng.choice(list(pieces))
    script = [(0, pieces[start])]
    if start in ("hello", "request", "open"):
        bad = rng.choice([None, frame(PING, 0, 1, b"abcdefgh"), b"\xff\xff\xff\x00\x00\x00\x00\x00\x01",
                          frame(DATA, 8, 1, b"\x05"), frame(WU, 0, 0, u32(0)), request(2),
                          frame(CONT, 4, 1, b""), frame(GOAWAY, 0, 0, u32(0) + u32(rng.choice([0, 1]))),
                          frame(SETTINGS, 0, 0, b"\0\x05\0\0\0\x01"), frame(RST, 0, 1, u32(8))])
        if bad:
            script.append((0.3, bad))
    end = rng.choice([None, "SHUT", "RESET"])
    if end:
        script.append((0.6, end))
    opts = rng.choice(["", "", "; option dontlognull", "; option http-ignore-probes"])
    return dict(script=script, defaults="timeout client 1100ms; timeout http-keep-alive 2500ms; " + LOG + opts,
                until=3.1)


def case(seed, number):
    rng = random.Random("%s-%s" % (seed, number))
    made = (back if rng.random() < 0.6 else front)(rng)
    made["name"] = "e%s-%d" % (seed, number)
    return made


CASES = [case(os.environ.get("SEED", "1"), n) for n in range(int(os.environ.get("N", "40")))]
