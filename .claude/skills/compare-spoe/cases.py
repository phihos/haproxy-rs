"""The cases of drive.py: what the agent does, how the proxy is set up, what the client does."""
import os
import random
import struct
import subprocess

from agent import disconnect, frame, set_var, string, typed, unset_var, varint

CASES = {}


def case(name, **kw):
    CASES[name] = kw


def config(c, fe, server, agent, root):
    spoe = """[e]
spoe-agent ag
    messages %(names)s
    %(groups)s
    use-backend agents
    log stdout format raw local0
    option var-prefix spoe
    %(force)s
    timeout processing %(processing)s
    %(agent)s
%(messages)s
""" % {
        "names": c.get("names", "m"),
        "force": c.get("force", "option force-set-var"),
        "groups": c.get("groups", ""),
        "processing": c.get("processing", "500ms"),
        "agent": "\n    ".join(c.get("options", [])),
        "messages": c.get("messages", "spoe-message m\n    args beh=req.hdr(x-beh) src\n"
                          "    event on-frontend-http-request"),
    }
    spoe += c.get("more", "")
    show = c.get("show", "http-request set-header x-score %[var(sess.spoe.score)]")
    cfg = c.get("sections", "") + """global
    stats socket %(root)s/cli level admin
    %(nbthread)s
    %(global)s
defaults
    mode %(mode)s
    timeout connect 1s
    timeout client %(client)s
    timeout server 3s
    log stdout format raw daemon
    log-format "L %(format)s"
frontend fe
    bind 127.0.0.1:%(fe)d
    %(filter)s
    %(front)s
    %(show)s
    default_backend be
backend be
    server s1 127.0.0.1:%(server)d
    %(back)s
backend agents
    mode %(spop_mode)s
    timeout connect %(agent_connect)s
    timeout server %(agent_server)s
    %(spop)s
    server a %(agent_addr)s %(srv)s
""" % {
        "nbthread": "" if c.get("sections") else "nbthread %d" % c.get("nbthread", 1), "root": root, "fe": fe, "server": server, "agent": agent,
        "global": "\n    ".join(c.get("global", [])),
        "mode": c.get("mode", "http"),
        "client": c.get("client", "3s"),
        "format": c.get("format", "%ST %ts err=%[var(txn.spoe.err)] score=%[var(sess.spoe.score)]"),
        "front": "\n    ".join(c.get("front", [])),
        "filter": c.get("filter", "filter spoe engine e config ROOT/spoe.conf").replace("ROOT", root),
        "back": "\n    ".join(l.replace("ROOT", root) for l in c.get("back", [])),
        "show": show if c.get("mode", "http") == "http" else "",
        "spop_mode": c.get("spop_mode", "spop"),
        "agent_server": c.get("agent_server", "3s"),
        "agent_connect": c.get("agent_connect", "1s"),
        "spop": "\n    ".join(c.get("spop", [])),
        "srv": c.get("srv", "").replace("AGENT", str(agent)),
        "agent_addr": c.get("agent_addr", "127.0.0.1:%s" % c.get("agent_port", agent)),
    }
    return {"haproxy.cfg": cfg, "spoe.conf": spoe}


def pem(root):
    """A certificate with its key, made in `root`."""
    path = os.path.join(root, "agent.pem")
    subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=agent "
                   "-keyout %s -out %s.crt 2>/dev/null && cat %s.crt >> %s" % (path, path, path, path), shell=True, check=True)
    return path


def get(beh="", **opts):
    return ("get", "x-beh: %s\r\n" % beh if beh else "", opts)


GETS2 = [get("one"), get("two")]
ERRS = ["option set-on-error err", "option set-process-time pt", "option set-total-time tt"]

case("ok", steps=GETS2, options=ERRS,
     show="http-request set-header x-v %[var(sess.spoe.score)],%[var(txn.spoe.pt),div(1000000),add(1)]")

# HELLO answers
for name, hello in [
    ("never", "never"), ("close", "close"), ("late-ok", ("late", 0.2)), ("late", ("late", 1.0)),
    ("split1", ("split", 1)), ("split7", ("split", 7)),
    ("vsn", ("kv", {"vsn": "1.0"})), ("vsn-bad", ("kv", {"vsn": "x"})),
    ("vsn-many", ("kv", {"vsn": " 2.0 "})), ("vsn-minor", ("kv", {"vsn": "2.1"})),
    ("no-version", ("kv", {"drop": ("version",)})),
    ("no-size", ("kv", {"drop": ("max-frame-size",)})),
    ("no-caps", ("kv", {"drop": ("capabilities",)})),
    ("size-small", ("kv", {"size": 255})), ("size-min", ("kv", {"size": 256})),
    ("size-big", ("kv", {"size": 16381})),
    ("nopipe", ("kv", {"caps": "async, fragmentation"})), ("caps-space", ("kv", {"caps": " pipelining"})),
    ("unknown-key", ("kv", {"extra": string("x") + typed("ipv6", "::1") + string("y") + typed("null")})),
    ("bad-key", ("kv", {"extra": b"\x00"})), ("truncated-item", ("kv", {"extra": b"\x05ab"})),
    ("ack-first", ("raw", frame(103, b"", 1, 1))),
    ("disco", ("raw", disconnect(5))), ("disco0", ("raw", disconnect(0))),
    ("type9", ("raw", frame(9, b""))), ("no-fin", ("raw", frame(101, b"", flags=0))),
    ("sid", ("raw", frame(101, b"", sid=1, fid=1))), ("huge", ("raw", struct.pack(">I", 1 << 20) + b"\x65\0\0\0\1\0\0")),
    ("negative", ("raw", struct.pack(">I", 0xffffffff) + b"\x65\0\0\0\1\0\0")),
    ("short-len", ("raw", struct.pack(">I", 3) + b"\x65\0\0\0\1\0\0")),
    ("garbage", ("raw", b"HTTP/1.1 400 Bad Request\r\n\r\n")),
    ("half", ("raw", b"\0\0\0\x20\x65\0\0")),
]:
    case("hello-" + name, agent={"hello": hello}, options=ERRS, steps=GETS2, processing="700ms")

# answers to NOTIFY; the first request gets the odd answer, the second "ok"
for name, ack in [
    ("empty", ("act", b"")), ("never", "never"), ("close", "close"),
    ("late-ok", ("late", 0.2, set_var("sess", "score", typed("int32", 7)))),
    ("late", ("late", 0.9, set_var("sess", "score", typed("int32", 7)))),
    ("split1", ("split", 1, set_var("sess", "score", typed("str", "abc")))),
    ("unset", ("act", set_var("sess", "score", typed("str", "a")) + unset_var("sess", "score"))),
    ("null", ("act", set_var("sess", "score", typed("str", "a")) + set_var("sess", "score", typed("null")))),
    ("badact", ("act", set_var("sess", "score", typed("str", "a")) + b"\x07" + set_var("sess", "score", typed("str", "b")))),
    ("badscope", ("act", set_var(9, "score", typed("str", "b")))),
    ("nargs", ("act", b"\x01\x02\x01" + string("score") + typed("str", "b"))),
    ("truncated", ("act", set_var("sess", "score", typed("str", "abcdef"))[:-3])),
    ("short", ("act", b"\x01\x03")),
    ("toobig", ("raw", lambda s, f: struct.pack(">I", 20000) + b"\x67\0\0\0\1" + varint(s) + varint(f) + b"x" * 100)),
    ("negative", ("raw", lambda s, f: struct.pack(">I", 0x80000000) + b"\x67\0\0\0\1\1\1")),
    ("shortlen", ("raw", lambda s, f: struct.pack(">I", 2) + b"\x67\0\0\0\1\1\1")),
    ("type9", ("raw", lambda s, f: frame(9, b"abc", s, f))),
    ("type9-then-ok", ("raw", lambda s, f: frame(9, b"abc", s, f) + frame(103, set_var("sess", "score", typed("str", "t")), s, f))),
    ("hello-again", ("raw", lambda s, f: frame(101, b"", 0, 0) + frame(103, b"", s, f))),
    ("nofin", ("raw", lambda s, f: frame(103, b"", s, f, flags=0))),
    ("sid0", ("raw", lambda s, f: frame(103, b"", 0, 1))),
    ("fid0", ("raw", lambda s, f: frame(103, b"", s, 0))),
    ("fid2", ("raw", lambda s, f: frame(103, b"", s, 2))),
    ("sid-future", ("raw", lambda s, f: frame(103, b"", s + 2, f))),
    ("sid-even", ("raw", lambda s, f: frame(103, b"", s + 1, f))),
    ("sid-huge", ("raw", lambda s, f: frame(103, b"", 2**63, f))),
    ("half", ("raw", lambda s, f: frame(103, b"", s, f)[:6])),
    ("half-close", ("rawclose", lambda s, f: frame(103, b"abc", s, f)[:9])),
    ("ack-close", ("rawclose", lambda s, f: frame(103, set_var("sess", "score", typed("str", "c")), s, f))),
    ("disco0", ("disconnect", 0)), ("disco1", ("disconnect", 1)), ("disco7", ("disconnect", 7)),
    ("disco99", ("disconnect", 99)), ("disco1000", ("disconnect", 1000)),
    ("disco-bad", ("raw", lambda s, f: frame(102, b"\x00"))),
    ("double", ("raw", lambda s, f: frame(103, set_var("sess", "score", typed("str", "d")), s, f) * 2)),
]:
    case("ack-" + name, agent={"acks": [ack, "ok"]}, options=ERRS, steps=GETS2)
    case("cont-" + name, agent={"acks": [ack, "ok"]}, options=ERRS + ["option continue-on-error"], steps=GETS2)

# several streams at once
def parallel(n, gap=0.05):
    return [("bg", get("p%d" % i)) for i in range(n)] + [("wait",)]


case("par-late-hello", agent={"hello": ("late", 0.4)}, steps=parallel(4), options=ERRS, processing="2s")
case("par-nopipe", agent={"hello": ("kv", {"caps": ""}), "acks": [("late", 0.4, b"")]},
     steps=parallel(4), options=ERRS, processing="2s")
case("par-nopipe-agent", agent={"acks": [("late", 0.4, b"")]}, steps=parallel(4),
     options=ERRS + ["no option pipelining"], processing="2s")
case("par-25", agent={"acks": [("late", 0.6, b"")]}, steps=parallel(25), options=ERRS, processing="2s")
case("par-never", agent={"acks": ["never", "ok"]}, steps=parallel(3) + [get("after")], options=ERRS,
     processing="300ms")
case("maxconn", agent={"acks": [("late", 0.3, b"")]}, steps=parallel(3), options=ERRS, processing="2s",
     srv="maxconn 1")
case("retry-slow", agent={"hello": [("raw", frame(9, b"")), "ok"]}, steps=[get("one")], processing="3s", options=ERRS)
case("retry-vsn", agent={"hello": [("kv", {"vsn": "1.0"}), "ok"]}, steps=[get("one")], processing="3s",
     options=ERRS)
case("agent-server-timeout", agent={"acks": [("late", 1.0, b"")]}, steps=GETS2, options=ERRS,
     processing="2s", agent_server="400ms")
case("idle-timeout", agent={}, steps=[get("one"), ("sleep", 1.0), get("two")], options=ERRS,
     agent_server="400ms")
case("down", agent={}, steps=GETS2, options=ERRS, srv="disabled", processing="2s")
case("refused", agent={}, steps=GETS2, options=ERRS, processing="3s", spop=["retries 1"],
     agent_port=1)
case("toobig-msg", agent={"hello": ("kv", {"size": 256})}, steps=[("get", "x-beh: %s\r\n" % ("v" * 300), {})],
     options=ERRS)
case("toobig-agent", agent={}, steps=[("get", "x-beh: %s\r\n" % ("v" * 300), {})],
     options=ERRS + ["max-frame-size 256"])
case("toobig-ack", agent={"acks": [("act", set_var("sess", "score", typed("str", "v" * 300)))]},
     steps=GETS2, options=ERRS + ["max-frame-size 256"])
case("client-abort", agent={"acks": [("late", 0.5, b""), "ok"]},
     steps=[get(abort=0.1), get("two")], options=ERRS, processing="2s")
case("client-reset", agent={"acks": [("late", 0.5, b""), "ok"]},
     steps=[get(abort=0.1, reset=True), get("two")], options=ERRS, processing="2s")
case("hello-never-long", agent={"hello": "never"}, steps=GETS2[:1], options=ERRS, processing="6s",
     spop=["retries 1"])
case("hello-never-server", agent={"hello": "never"}, steps=GETS2[:1], options=ERRS, processing="6s",
     agent_server="400ms")

# which time limit runs: `timeout server` of the agents' backend is 1s
SCORE = set_var("sess", "score", typed("int32", 7))
for name, hello, ack in [
    ("late-both", ("late", 0.7), ("late", 0.7, SCORE)),
    ("late-hello", ("late", 0.7), ("late", 0.2, SCORE)),
    ("late-ack", "ok", ("late", 1.4, SCORE)),
    ("drip-short", "ok", ("drip", 4, 0.2, SCORE)),
    ("drip-long", "ok", ("drip", 4, 0.4, SCORE)),
    ("noise", "ok", ("noise", 3, 0.4, SCORE)),
    ("hello-drip", ("split", 1), ("late", 0.8, SCORE)),
]:
    case("time-" + name, agent={"hello": hello, "acks": [ack, "ok"]}, options=ERRS, steps=GETS2,
         processing="5s", agent_server="1s")
# Before the connection is ready `timeout connect` runs, then `timeout server`,
# anew from the `NOTIFY` also with independent streams; a connection taken
# over runs under `timeout server` at once.
for name, connect, hello, ack in [
    ("indep", "1s", ("late", 0.7), ("late", 0.7, SCORE)),
    ("hello-over-server", "3s", ("late", 1.4), ("late", 0.1, SCORE)),
    ("hello-over-connect", "1s", ("late", 1.4), ("late", 0.1, SCORE)),
    ("ack-never", "3s", ("late", 0.5), "never"),
    ("hello-never", "3s", "never", "never"),
]:
    case("time-" + name, agent={"hello": hello, "acks": [ack, "ok"]}, options=ERRS, steps=GETS2,
         processing="9s", agent_server="1s", agent_connect=connect,
         spop=["option independent-streams"] if name == "indep" else [])

# The connection taken over ends before the `HELLO`.
for name, hello in [("one", ["ok", "ok"]), ("all", ("lateclose", 1.5))]:
    if name == "one":
        hello = [("lateclose", 1.5), "ok"]
    case("time-hello-close-" + name, agent={"hello": hello, "acks": ["ok"]}, options=ERRS, steps=GETS2,
         processing="9s", agent_server="3s")

# events at the analysers
TCPMSG = "spoe-message m\n    args x=src\n    event on-%s\n"
PIECES = ("raw", [b"GET /", b" HTTP/1.1\r\nhost: a\r\n", b"connection: close\r\n\r\n"], {})
for name, event in [("client-session", "client-session"), ("tcp-fe", "frontend-tcp-request"),
                    ("switching", "switching-rules"), ("tcp-be", "backend-tcp-request"),
                    ("tcp-res", "tcp-response"), ("server-session", "server-session")]:
    case("tcp-" + name, mode="tcp", messages=TCPMSG % event, steps=[PIECES], options=ERRS,
         front=["tcp-request inspect-delay 3s", "tcp-request content accept if { req.len ge 30 }"],
         format="%ts")
for event in ["client-session", "frontend-tcp-request", "switching-rules", "backend-tcp-request",
              "frontend-http-request", "backend-http-request", "server-session", "tcp-response",
              "http-response"]:
    case("ev-" + event, messages=TCPMSG % event, steps=GETS2[:1], options=ERRS)

# send-spoe-group
GMSG = """spoe-message m
    args beh=req.hdr(x-beh) src
spoe-message r
    args st=status
spoe-group g
    messages m
spoe-group gr
    messages r
spoe-group empty
"""


def group(name, rules, **kw):
    kw.setdefault("options", ERRS)
    kw.setdefault("steps", GETS2)
    case("group-" + name, messages=GMSG, names="", groups="groups g gr empty", front=rules, **kw)


group("req", ["http-request send-spoe-group e g", "http-request set-header x-after %[var(sess.spoe.score)]"])
group("twice", ["http-request send-spoe-group e g", "http-request send-spoe-group e empty",
                "http-request send-spoe-group e g"])
group("cond", ["http-request send-spoe-group e g if { req.hdr(x-beh) two }"])
group("res", ["http-response send-spoe-group e gr", "http-response set-header x-r %[var(sess.spoe.score)]"])
group("after-res", ["http-response send-spoe-group e g"])
group("slow", ["http-request send-spoe-group e g"], agent={"acks": [("late", 0.9, b""), "ok"]})
group("never-cont", ["http-request send-spoe-group e g", "http-request send-spoe-group e g"],
      agent={"acks": ["never", "ok"]}, options=ERRS + ["option continue-on-error"], processing="300ms")
group("abort", ["http-request send-spoe-group e g"], agent={"acks": [("late", 0.5, b""), "ok"]},
      steps=[get(abort=0.1), get("two")], processing="2s")
group("late-client", ["timeout http-request 10s", "http-request send-spoe-group e g"],
      agent={"acks": [("late", 1.0, b""), "ok"]}, client="400ms", processing="3s",
      steps=[("raw", b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 5\r\nconnection: close\r\n\r\nab", {})])
for name, rules in [
    ("tcp-nodelay", ["tcp-request content send-spoe-group e g"]),
    ("tcp-delay", ["tcp-request inspect-delay 2s", "tcp-request content send-spoe-group e g",
                   "tcp-request content accept"]),
    ("tcp-short", ["tcp-request inspect-delay 300ms", "tcp-request content send-spoe-group e g"]),
    ("tcp-res-nodelay", ["tcp-response content send-spoe-group e gr"]),
    ("tcp-res-delay", ["tcp-response inspect-delay 2s", "tcp-response content send-spoe-group e gr",
                       "tcp-response content accept"]),
]:
    late = {"acks": [("late", 0.6 if name == "tcp-short" else 0.2, set_var("sess", "score", typed("uint32", 9)))]}
    side = "back" if "-res-" in name else "front"
    group(name, rules if side == "front" else [], agent=late, processing="2s",
          back=rules if side == "back" else [],
          show="http-request set-header x-score %[var(sess.spoe.score)]")
    group("m" + name, rules if side == "front" else [], mode="tcp", agent=late, processing="2s",
          back=rules if side == "back" else [],
          steps=[("raw", b"GET / HTTP/1.1\r\nhost: a\r\nx-beh: t\r\nconnection: close\r\n\r\n", {})],
          format="%ts err=%[var(txn.spoe.err)]")

# conditions, variables, logs
COND = """spoe-message m
    args beh=req.hdr(x-beh)
    event on-frontend-http-request if { req.hdr(x-beh) yes }
spoe-message n
    args n=int(5) b=bool(1) s=str(abc) e=str() ip=ipv4(1.2.3.4) ip6=ipv6(::1) m=method bin=bin(00ff) none=req.hdr(nope) neg=int(-1) big=int(9223372036854775807)
    event on-frontend-http-request if { req.hdr(x-beh) types }
"""
case("cond", messages=COND, names="m n", steps=[get("no"), get("yes"), get("types")], options=ERRS)
case("dontlog", steps=GETS2, options=ERRS + ["option dontlog-normal"], agent={"acks": ["ok", "never"]},
     processing="300ms")
ACTS = (set_var("sess", "score", typed("str", "a")) + set_var("txn", "new", typed("str", "b"))
        + set_var("proc", "glob", typed("str", "c")) + set_var("req", "rq", typed("bool", 1))
        + set_var("res", "rs", typed("str", "d")) + set_var("sess", "x" * 60, typed("str", "e"))
        + set_var("sess", "a b", typed("str", "f")) + set_var("sess", "ip", typed("ipv6", "::2"))
        + set_var("sess", "bin", typed("bin", "xyz")) + set_var("sess", "n", typed("int64", 2**64 - 1)))
VARS = ("%[var(sess.spoe.score)],%[var(txn.spoe.new)],%[var(proc.spoe.glob)],%[var(req.spoe.rq)],"
        "%[var(res.spoe.rs)],%[var(sess.spoe.ip)],%[var(sess.spoe.bin)],%[var(sess.spoe.n)]")
case("vars-force", agent={"acks": [("act", ACTS)]}, steps=GETS2[:1], options=ERRS,
     show="http-request set-header x-v " + VARS)
# Without force-set-var only known variables are set.
for name, front in [("noforce", []), ("noforce-known", ["http-request set-var(proc.spoe.glob) str(z)"])]:
    case("vars-" + name, agent={"acks": [("act", ACTS)]}, steps=GETS2[:1], options=ERRS, force="",
         front=front, show="http-request set-header x-v " + VARS)

# several requests on one connection, a body, a filter in the backend
case("keepalive", steps=[("raw", [b"GET / HTTP/1.1\r\nhost: a\r\nx-beh: k1\r\n\r\n",
                                  b"GET / HTTP/1.1\r\nhost: a\r\nx-beh: k2\r\nconnection: close\r\n\r\n"], {})],
     options=ERRS)
case("post", steps=[("raw", [b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 4\r\nconnection: close\r\n\r\nab", b"cd"], {})],
     options=ERRS, agent={"acks": [("late", 0.4, b"")]}, processing="2s")
case("two-events", messages="""spoe-message m
    args src
    event on-client-session
spoe-message n
    args st=status
    event on-http-response
""", names="m n", steps=GETS2, options=ERRS + ["option set-total-time tt"])

# a filter of the backend, and two engines
BEV = """spoe-message m
    args beh=req.hdr(x-beh)
    event on-backend-http-request
spoe-message n
    args a=str(fe)
    event on-frontend-http-request
spoe-message o
    args b=str(sess)
    event on-server-session
spoe-message p
    args st=status
    event on-http-response
"""
case("back-filter", messages=BEV, names="m n o p", filter="", back=["filter spoe engine e config ROOT/spoe.conf"],
     steps=GETS2, options=ERRS)
SECOND = """[f]
spoe-agent ag2
    messages m
    use-backend agents
    log stdout format raw local0
    option var-prefix other
    timeout processing 500ms
spoe-message m
    args src
    event on-frontend-http-request
"""
case("two-engines", more=SECOND, steps=GETS2, options=ERRS,
     filter="filter spoe engine e config ROOT/spoe.conf\n    filter spoe engine f config ROOT/spoe.conf",
     sort=True)
case("threads", nbthread=4, steps=parallel(20), options=ERRS, processing="3s", sort=True)
case("vars-registered", agent={"acks": [("act", ACTS)]}, steps=GETS2[:1], options=ERRS + ["register-var-names score new ip"],
     force="", show="http-request set-header x-v " + VARS)

# An agent which says HELLO and reads nothing more: what finds no room waits
# with its stream, and an idle connection ends without a DISCONNECT.
BIG = get("v" * 8000)
for name, srv_timeout, processing in [("noread", "1s", "20ms"), ("noread-server", "20ms", "1s")]:
    case(name, agent={"noread": True}, agent_server=srv_timeout, processing=processing, options=ERRS,
         steps=[("many", 80, BIG), ("sleep", 1.3), ("resume",)], quiet=True,
         show="", **{"global": ["tune.sndbuf.backend 4096"]}, format="%ST err=%[var(txn.spoe.err)]")


# The client gives up while the agent is asked: what `set-on-error` says of it (`SPOE_CTX_ERR_INTERRUPT`), and
# the status of the response which was already there.
for event in ["on-client-session", "on-frontend-http-request", "on-server-session", "on-http-response"]:
    for reset in [False, True]:
        case("abort-%s-%s" % (event, "reset" if reset else "shut"), agent={"acks": [("late", 0.9, b""), "ok"]},
             options=ERRS, processing="2s", steps=[get("a", abort=0.2, reset=reset)],
             messages="spoe-message m\n    args src\n    event %s\n" % event)


# A processing given up before the agent has said `HELLO`: the exchange's stream stays with its connection.
for wait in [0.4, 1.4, 2.4, 4.4]:
    case("noready-%d" % (wait * 10), agent={"hello": "never"}, options=ERRS, processing="300ms",
         steps=[get("a"), ("sleep", wait)])
    # The second exchange takes the connection of the first, which is not ready either.
    case("noready-kept-%d" % (wait * 10), agent={"hello": "never"}, options=ERRS, processing="1200ms",
         steps=[get("a"), ("sleep", wait)])

# The same with the exchange still waiting when its time on the connection is over: the connection is not closed then.
case("noready-waited", agent={"hello": "never"}, options=ERRS, processing="5s", steps=[get("a"), ("sleep", 1.4)])

# An `AGENT-HELLO` for a stream holds up the connection for as long as the stream is there, not for longer.
case("hello-for-stream", agent={"acks": [("raw", lambda s, f: frame(101, b"", s, f)), "ok"]}, options=ERRS,
     processing="2s", agent_server="400ms", steps=[get("a"), ("sleep", 0.1), get("b"), ("sleep", 0.1), get("c")])


# The agents' backend has a stream per exchange, whose rules see the variables of the client's (`psess.`, `ptxn.`,
# `preq.`) and may store in them.
for name, lines in [
    ("reject", ["tcp-request content reject"]),
    # Which kills the connection with the stream.
    ("res-reject", ["tcp-response content reject"]),
    ("psess", ["tcp-request content reject if { var(psess.x) -m str abc }"]),
    ("ptxn", ["tcp-request content reject if { var(ptxn.y) -m str def }"]),
    ("preq", ["tcp-request content reject if { var(preq.z) -m str ghi }"]),
    ("write", ["tcp-request content set-var(psess.w) var(ptxn.y)", "tcp-request content set-var(ptxn.v) var(preq.z)",
               "tcp-request content unset-var(psess.x)", "tcp-response content set-var(ptxn.r) str(res)"]),
    ("use-server", ["use-server a if { var(psess.x) -m str abc }", "balance roundrobin", "server b 127.0.0.1:1"]),
]:
    case("parent-" + name, spop=lines, options=ERRS, steps=GETS2[:1],
         front=["tcp-request session set-var(sess.x) str(abc)", "tcp-request content set-var(txn.y) str(def)",
                "tcp-request content set-var(req.z) str(ghi)"],
         show="http-request set-header x-v %[var(sess.spoe.score)],%[var(sess.w)],%[var(txn.v)],%[var(sess.x)],%[var(txn.r)]")


# What is between the proxy and the agent.
THREE = [get("one"), ("sleep", 0.1), get("two"), ("sleep", 0.1), get("three")]
for name, kw in [
    ("tls", dict(agent={"tls": True}, srv="ssl verify none")),
    ("tls-alpn", dict(agent={"tls": True}, srv="ssl verify none alpn spop/2.0 sni str(agent)")),
    ("tls-verify", dict(agent={"tls": True}, srv="ssl")),
    ("tls-threads", dict(agent={"tls": True}, srv="ssl verify none", nbthread=4)),
    # Without a `chroot` the reference, as root, makes one of its own, and the path is not there.
    ("unix", dict(agent={"unix": True}, **{"global": ["chroot /"]})),
    ("socks4", dict(agent={"socks4": True}, srv="socks4 127.0.0.1:AGENT")),
    ("send-proxy", dict(srv="send-proxy-v2")),
    ("check", dict(srv="check inter 200ms")),
]:
    case("to-" + name, options=ERRS, steps=THREE, **kw)


# A reload while an exchange is under way, and while its connection waits.
for name, ack, steps in [
    ("busy", ("late", 1.0, set_var("sess", "score", typed("int32", 7))),
     [("bg", get("one")), ("sleep", 0.2), ("reload",), get("two"), ("wait",), ("sleep", 0.3)]),
    ("idle", "ok", [get("one"), ("sleep", 0.2), ("reload",), get("two"), ("sleep", 0.3)]),
]:
    case("reload-" + name, agent={"acks": [ack, "ok"]}, options=ERRS, steps=steps, processing="3s", master=True,
         sort=True)


def drawn(seed, count):

    """Random combinations of what the agent does, the settings and the requests: cases `rnd000`..."""
    r = random.Random(seed)

    def value():
        kind = r.choice(["null", "bool", "int32", "uint32", "int64", "uint64", "ipv4", "ipv6", "str", "bin"])
        return typed(kind, {"null": None, "bool": r.randrange(2), "ipv4": "10.1.2.3", "ipv6": "::2",
                            "str": "v" * r.choice([0, 1, 7, 100, 300]), "bin": "\x00\xff"}.get(kind, r.randrange(-5, 2**40)))

    def actions():
        out = b""
        for _ in range(r.choice([0, 1, 1, 2, 4])):
            scope = r.choice(["proc", "sess", "sess", "sess", "txn", "req", "res"])
            name = r.choice(["score", "score", "x_1", "a b", "y" * 70, ""])
            out += set_var(scope, name, value()) if r.random() < 0.8 else unset_var(scope, name)
        if r.random() < 0.15:
            at = r.randrange(len(out) + 1)
            out = out[:at] + r.choice([b"", b"\x07", b"\x01\x02", bytes([r.randrange(256)])])
        return out

    def ack():
        how = r.choice(["act"] * 9 + ["late", "later", "never", "close", "split", "disconnect", "frame", "cut", "rawclose"])
        if how == "act":
            return ("act", actions())
        if how in ("late", "later"):
            # Times are printed in tenths of a second: keep clear of the halves.
            return ("late", {"late": 0.12, "later": 0.9}[how], actions())
        if how == "split":
            return ("split", r.choice([1, 3, 7, 20]), actions())
        if how == "disconnect":
            return ("disconnect", r.choice([0, 1, 5, 99]))
        if how == "frame":
            kind, flags, sid, fid = r.choice([9, 101, 103, 103]), r.choice([1, 1, 0, 3]), r.choice([0, 1]), r.choice([0, 1, 2])
            return ("raw", lambda s, f, a=(kind, flags, sid, fid): frame(a[0], b"", s + a[2] - 1, a[3] or f, flags=a[1]))
        if how in ("cut", "rawclose"):
            keep = r.randrange(1, 12)
            return ("raw" if how == "cut" else "rawclose", lambda s, f, k=keep: frame(103, b"", s, f)[:k])
        return how

    def hello():
        bad = r.choice(["never", "close", ("late", 0.2), ("split", 1), ("kv", {"vsn": "2.1"}),
                        ("kv", {"vsn": "1.0"}), ("kv", {"size": r.choice([255, 256, 1000, 16381])}),
                        ("kv", {"caps": r.choice(["", "async", "pipelining, fragmentation"])}),
                        ("kv", {"drop": (r.choice(["version", "max-frame-size", "capabilities"]),)})])
        # Most cases get as far as a `NOTIFY`: an odd `HELLO` is rare, and often only the first connection's.
        if r.random() < 0.75:
            return "ok"
        return [bad, "ok"] if r.random() < 0.5 else bad

    events = ["on-frontend-http-request", "on-frontend-http-request", "on-backend-http-request",
              "on-http-response", "on-client-session", "on-server-session", "on-switching-rules"]
    for number in range(count):
        options = list(ERRS)
        for option in ["option continue-on-error", "option dontlog-normal", "max-frame-size 256", "max-waiting-frames 1",
                       "no option pipelining", "maxconnrate 1", "maxerrrate 1", "option send-frag-payload"]:
            if r.random() < 0.08:
                options.append(option)
        event = r.choice(events)
        # What an event may ask for: the parser refuses the rest.
        args = {"on-http-response": "st=status src", "on-client-session": "src",
                "on-server-session": "src"}.get(event, "beh=req.hdr(x-beh) src")
        kw = {"agent": {"hello": hello(), "acks": [ack() for _ in range(r.randrange(1, 4))] + ["ok"]},
              "options": options, "processing": r.choice(["300ms", "600ms", "2s"]),
              "messages": "spoe-message m\n    args %s\n    event %s\n" % (args, event)}
        if r.random() < 0.15:
            kw["agent_server"] = "400ms"
        if r.random() < 0.15:
            kw["show"] = "http-request set-header x-score %[var(txn.spoe.new)],%[var(sess.spoe.score)]"
        steps = []
        for i in range(r.randrange(1, 4)):
            extra = {}
            if r.random() < 0.1:
                extra = {"abort": 0.1, "reset": r.random() < 0.5}
            # A connection the agent or the proxy ends is still there when the client has its answer: whether the
            # next request finds it goes by timing.
            if i:
                steps.append(("sleep", 0.1))
            steps.append(get(r.choice(["a", "b", "v" * 300, ""]) + str(i), **extra))
        # Several threads, which take each other's idle connections, and what the server line says of keeping them.
        if r.random() < 0.3:
            kw["nbthread"] = 4
            if r.random() < 0.15:
                kw["global"] = ["tune.idle-pool.shared off"]
        if r.random() < 0.15:
            kw["srv"] = r.choice(["pool-low-conn 3", "pool-max-conn 0", "pool-max-conn 1", "max-reuse 0", "max-reuse 1",
                                  "pool-purge-delay 0", "pool-purge-delay 100ms", "maxconn 1"])
        case("rnd%03d" % number, steps=steps, **kw)


# A frame 0 is refused with its header left standing: what comes next is dropped as its payload, a
# `DISCONNECT` follows, and the rest is read on as frames.
case("kept-header", processing="600ms", options=ERRS,
     agent={"acks": [("late", 0.9, set_var("sess", "score", typed("int32", 8))),
                     ("raw", lambda s, f: frame(103, b"\0" * 11, s, 0)), "ok"]},
     steps=[get("s0"), ("sleep", 0.1), get("s1"), ("sleep", 0.1), get("s2")])


def strays(seed, count):
    """Stray, cut and ill-formed frames between the answers: cases `str000`..., `SPOE_STRAY=seed:count`."""
    r = random.Random(seed)

    def one(s, f):
        """What the agent says to the `NOTIFY` of stream `s`: the bytes, as a function of the two."""
        good = frame(103, set_var("sess", "score", typed("int32", 7)), s, f)
        how = r.choice(["good", "zeros", "junk", "cut", "frame", "frame", "frame", "length", "nothing"])
        if how == "good":
            return good
        if how == "zeros":
            return b"\0" * r.choice([1, 2, 3, 4, 8, 11])
        if how == "junk":
            return bytes(r.randrange(256) for _ in range(r.choice([1, 2, 5, 11, 20])))
        if how == "nothing":
            return b""
        if how == "cut":
            return good[:r.randrange(1, len(good))]
        if how == "length":
            return frame(103, b"\0" * r.choice([0, 3]), s, f, length=r.choice([0, 3, 7, 8, 20, 40, 2**31, 16381]))
        kind = r.choice([9, 101, 102, 103, 103, 103])
        sid = max(0, s + r.choice([-99, -2, 0, 0, 2, 100]))
        payload = bytes(r.choice([0, 1, 3, 255]) for _ in range(r.choice([0, 0, 1, 4, 30])))
        return frame(kind, payload, sid, r.choice([0, 1, 1, 2]), flags=r.choice([0, 1, 1, 1, 3]))

    def ack():
        how = r.choice(["ok", "late", "never", "raw", "raw", "raw", "raw"])
        if how == "ok":
            return "ok"
        if how == "never":
            return how
        if how == "late":
            return ("late", r.choice([0.12, 0.9]), set_var("sess", "score", typed("int32", 8)))
        # The pieces are drawn now, the ids filled in when the `NOTIFY` is there.
        states = []
        for _ in range(r.choice([1, 1, 2, 3])):
            states.append(r.getstate())
            one(5, 1)

        def make(s, f, states=states):
            keep = r.getstate()
            out = b""
            for state in states:
                r.setstate(state)
                out += one(s, f)
            r.setstate(keep)
            return out

        return ("raw", make) if r.random() < 0.9 else ("rawclose", make)

    for number in range(count):
        kw = {"agent": {"acks": [ack() for _ in range(r.randrange(1, 4))] + ["ok"]}, "options": ERRS,
              "processing": r.choice(["300ms", "600ms", "2s"]),
              "messages": "spoe-message m\n    args beh=req.hdr(x-beh) src\n    event on-frontend-http-request\n"}
        if r.random() < 0.2:
            kw["agent_server"] = "400ms"
        if r.random() < 0.2:
            kw["options"] = ERRS + ["no option pipelining"]
        steps = []
        for i in range(r.randrange(2, 5)):
            if i:
                steps.append(("sleep", r.choice([0.1, 0.1, 0.5])))
            steps.append(get("s%d" % i))
        case("str%03d" % number, steps=steps, **kw)


if os.environ.get("SPOE_STRAY"):
    strays(*map(int, os.environ["SPOE_STRAY"].split(":")))
if os.environ.get("SPOE_RANDOM"):
    drawn(*map(int, os.environ["SPOE_RANDOM"].split(":")))
