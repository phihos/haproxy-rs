"""Random cases for idle_ping.py: `SEED=1 N=60 python3 -B idle_ping.py random_idle_ping.py`.

Timers are multiples of 0.4 s and each step of a script has a remainder of its
own, so that no step falls on the end of a timer."""
import os
import random

from idle_ping import *

T = 400


def times(rng, count):
    """Ascending moments, no two with the same remainder."""
    out, at = [], 0
    for i in range(count):
        at += rng.randrange(1, 4)
        out.append((at * T + 70 * (i + 1) % T) / 1000)
    return out


def timer(rng, name, chance=0.5):
    return "timeout %s %dms; " % (name, T * rng.randrange(1, 6)) if rng.random() < chance else ""


def front(rng):
    defaults = timer(rng, "client", 0.9) or "timeout client 6s; "
    defaults += timer(rng, "client-fin", 0.3) + timer(rng, "http-keep-alive") + timer(rng, "http-request", 0.3)
    defaults += "timeout server 2s; timeout connect 1s"
    script = [(0, hello())]
    sid = 1
    for at in times(rng, rng.randrange(0, 5)):
        kind = rng.choice(["request", "request", "open", "ping", "ack", "ack", "settings", "window", "half"])
        if kind == "request":
            what = request(sid)
        elif kind == "open":
            what = request(sid, es=False)
        elif kind == "ping":
            what = ping()
        elif kind == "ack":
            what = ping(rng.choice([b"\0\1\2\3\4\5\6\7", b"ZZZZZZZZ"]), True)
        elif kind == "settings":
            what = settings()
        elif kind == "window":
            what = frame(WU, 0, 0, b"\0\0\0\1")
        else:
            what = ping()[:rng.randrange(1, 16)]
        sid += 2
        script.append((at, what))
        if kind == "half":
            break
    return dict(base="", defaults=defaults, script=script, bind="idle-ping %dms" % (T * rng.randrange(1, 5) + 30))


def back(rng):
    defaults = "timeout client 6s; timeout connect 1s; " + (timer(rng, "server", 0.9) or "")
    server = "idle-ping %dms" % (T * rng.randrange(1, 4) + 30)
    if rng.random() < 0.3:
        server += " pool-purge-delay %dms" % (T * rng.randrange(2, 6))
    clients = [(0, "/0")] + [(at, "/%d" % (i + 1)) for i, at in enumerate(times(rng, rng.randrange(0, 3)))]
    extra = [(at + 0.035, ping(rng.choice([b"abcdefgh", b"ZZZZZZZZ"]), rng.random() < 0.5))
             for at in times(rng, rng.randrange(0, 3))]
    return dict(side="back", base="", defaults=defaults, server=server, clients=clients, extra=extra,
                hold=rng.choice([0, 0, 0.5, 1.3]), backend="http-reuse " + rng.choice(["safe", "always", "always"]))


def racy(made):
    """Whether a step, or an answer held back, falls near the end of a ping's
    timer counted from an earlier one."""
    ping = int((made.get("bind") or made.get("server")).split()[1].rstrip("ms")) / 1000
    steps = [at for at, _ in made.get("script", [])]
    if made.get("side") == "back":
        hold = made["hold"]
        steps = [at + d for at, _ in made["clients"] for d in (0, hold)] + [at for at, _ in made["extra"]]
    for a in steps:
        for b in steps:
            apart = (b - a) % ping
            if b - a > 0.08 and min(apart, ping - apart) < 0.09:
                return True
    return False


def case(seed, number):
    rng = random.Random("%s-%s" % (seed, number))
    made = (front if rng.random() < 0.6 else back)(rng)
    while racy(made):
        made = (front if made.get("side") != "back" else back)(rng)
    made["answer"] = rng.choice(["ack", "ack", None, "once", "wrong", 0.17, T * 3 / 1000 + 0.11])
    made["name"] = "r%s-%d" % (seed, number)
    made["until"] = 3.9
    return made


CASES = [case(os.environ.get("SEED", "1"), n) for n in range(int(os.environ.get("N", "40")))]
