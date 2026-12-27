"""`mode haterm` over HTTP/2: `h2frames.py cases_haterm_h2.py`."""
from h2frames import *  # noqa: F401,F403

CONFIG = """
global
    nbthread 1
    node n1
defaults
    mode haterm
    timeout client 2s
frontend f
    bind 127.0.0.1:{fe} proto h2
"""


def get(path, sid=1, method="GET", es=True, extra=()):
    return headers(sid, method=method, path=path, es=es, extra=extra)


def case(name, *steps, **kw):
    return dict(name=name, client=list(steps), **kw)


ABC = data(1, b"abc", es=True)
CL = [("content-length", "3")]
CASES = [case(p, get(p)) for p in (
    "/?s=10", "/?s=0", "/", "/?", "/?r=404&s=2", "/?r=101&s=2", "/?r=100&s=2", "/?r=102&s=2", "/?r=199&s=2",
    "/?r=199&s=0", "/?r=100&s=0", "/?r=150&s=5&p=1", "/?r=100&b=0&s=3", "/?r=204&s=2", "/?r=304&s=2", "/?r=0&s=2", "/?r=99&s=2", "/?r=-1&s=2", "/?r=99999&s=2", "/?r=65636&s=2",
    "/?k=1&s=5", "/?b=0&s=5", "/?b=3&s=5", "/?b=9&s=5", "/?C=1&s=1", "/?K=0&s=1", "/?e=2&s=1&c=0",
    "/?v=0&s=1", "/?s=10&a=4", "/?s=10&a=0", "/?s=10&a=4&G=1", "/?s=40000", "/?s=40000&k=1&v=0",
    "/?s=40000&b=0&v=0", "/?s=3000&p=1000&v=0", "/?s=3&P=200", "/?s=3&t=200", "/?s=-1&a=20",
    "/?s=70000&v=0", "/?s=100k&a=70000&v=0",
)]
CASES += [
    case("head", get("/?s=9", method="HEAD")),
    case("head-b", get("/?s=9&b=4", method="HEAD")),
    case("options", get("*", method="OPTIONS")),
    case("post", get("/?s=3", method="POST", es=False, extra=CL), 0.1, ABC),
    case("post-A", get("/?s=3&A=1", method="POST", es=False, extra=CL), ("wait", 0.3), ABC),
    case("post-B", get("/?s=3&B=2", method="POST", es=False, extra=CL), 0.1, data(1, b"ab"), ("wait", 0.3),
         data(1, b"c", es=True)),
    case("expect", get("/?s=3", method="POST", es=False, extra=CL + [("expect", "x")]), ("wait", 0.3), ABC),
    case("expect-done", get("/?s=3", extra=[("expect", "100-continue")])),
    case("trailers", get("/?s=3", method="POST", es=False), data(1, b"abc"), headers(1, field("x", "y"))),
    case("stall", get("/?s=3", method="POST", es=False, extra=CL), ("wait", 2.6)),
    case("stall-more", get("/?s=3", method="POST", es=False, extra=CL), ("wait", 1.0), ("wait", 1.6), ABC),
    case("stall-more-get", get("/?s=3", method="POST", es=False, extra=CL), ("wait", 2.6), data(1, b"a"), 0.1,
         get("/?s=1", sid=3), ("wait", 0.5)),
    case("stall-A", get("/?s=3&A=1", method="POST", es=False, extra=CL), ("wait", 2.6)),
    case("late", get("/?s=3&t=2500"), ("wait", 3.0)),
    case("bad-length", get("/?s=3", method="POST", es=False, extra=CL), data(1, b"abcd", es=True)),
    case("reset-waiting", get("/?s=3&t=400"), 0.1, rst(1), get("/?s=1", sid=3), ("wait", 1.0)),
    case("abort-then-more", get("/?s=10&a=1"), 0.2, get("/?s=1", sid=3)),
    case("abort-goaway-more", get("/?s=10&a=1&G=1"), 0.2, get("/?s=1", sid=3)),
    case("two", get("/?s=2&t=300") + get("/?s=1", sid=3), ("wait", 0.8)),
    case("small-window", settings((4, 3)) + get("/?s=8"), ("wait", 0.3), wu(1, 100)),
    case("half-close", get("/?s=3&t=500"), 0.1, "SHUT", ("wait", 1.0)),
]

# A client which half-closes with its request unfinished: C answers 400 where a
# DATA frame had come, an empty one too, and resets the stream where none had.
UNFINISHED = headers(1, method="PUT", path="/?F=1&k=1000&G=1&G=0", es=False)
for name, steps in (("half-close-empty", [UNFINISHED, 0.2, data(1, b""), 0.2]),
                    ("half-close-data", [UNFINISHED, 0.2, data(1, b"ab")]),
                    ("half-close-headers", [UNFINISHED, 0.2])):
    CASES.append(case(name, ("wait", 0.15), settings(ack=True), *steps, "SHUT", ("wait", 0.5)))
