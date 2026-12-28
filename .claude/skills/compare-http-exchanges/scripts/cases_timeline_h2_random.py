# Random HTTP/2 cases for timeline.py: the kinds and options of cases_timeline_random.py with a request of one stream,
# its body and trailers in pieces and the client's end. SEED=1 N=150 STAT=1 BRIEF=1 python3 -B timeline.py
# cases_timeline_h2_random.py; run it on the reference against itself first (OURS=).
import os
import random
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[1])))
from h2frames import PREFACE, settings, block, headers, data, rst, field, frame, GOAWAY  # noqa: E402

r = random.Random(int(os.environ["SEED"]))
N = int(os.environ["N"])
exec(open(os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "cases_timeline_random.py")).read().split("OPT=")[0]
     .split("CASES=[]")[1].replace("r=random", "r_=random"))
OPT = ["", "", "option http-buffer-request", "http-request set-timeout client 700ms", "option abortonclose",
       "no option abortonclose", "timeout http-keep-alive 700ms", "timeout http-request 700ms", "option httpclose"]
# A listener whose backlog is full: connects hang.
HANG = socket.socket()
HANG.bind(("127.0.0.1", 0))
HANG.listen(0)
FILL = []
for _ in range(2):
    s = socket.socket()
    s.setblocking(False)
    s.connect_ex(HANG.getsockname())
    FILL.append(s)
BASE = """
global
    nbthread 1
    stats socket ipv4@127.0.0.1:{stats} level admin
    log 127.0.0.1:{log} local0
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U"
    timeout client {tc}
    timeout server {ts}
    timeout connect 2500ms
    timeout queue 2500ms
listen li
    bind 127.0.0.1:{fe} proto h2
    {rules}
"""
CASES = []
for n in range(N):
    k = r.choice(list(KIND) + ["hang", "queue"])
    if k == "hang":
        c = dict(rules="retries 1\n    server s1 127.0.0.1:%d" % HANG.getsockname()[1])
    elif k == "queue":
        c = dict(rules="server s1 127.0.0.1:{s1} maxconn 1", serve=["head", ("sleep", 3.2), ("send", R), "drain"],
                 second=(0.0, b"GET /hold HTTP/1.1\r\nHost: a\r\n\r\n"))
    else:
        c = dict(KIND[k])
        c["rules"] = c.get("rules", "") + "\n    server s1 127.0.0.1:{s1}"
    opt = r.choice(OPT)
    c["rules"] = opt + "\n    " + c["rules"]
    m = r.choice(["POST"] * 4 + ["GET", "PUT", "CONNECT"])
    extra = r.choice([[]] * 6 + [[("expect", "100-continue")], [("content-length", "40")], [("content-length", "20")]])
    body = r.choice([0, 1, 2, 3, 3]) if m != "GET" else r.choice([0] * 5 + [2])
    parts = [data(1, b"0123456789"), data(1, b"x" * 30)][:max(body - 1, 0)]
    if body == 3:
        parts.append(r.choice([headers(1, field("x-t", "1")), data(1, b"", es=True), data(1, b"end", es=True)]))
    elif parts and r.random() < .7:
        parts[-1] = parts[-1][:4] + b"\x01" + parts[-1][5:]
    if m == "CONNECT":
        head = headers(1, field(":method", "CONNECT") + field(":authority", "a:80"), es=body == 0)
    else:
        head = headers(1, block(method=m, path="/u", extra=extra), es=body == 0)
    send = [PREFACE + settings() + head]
    end = r.choice(["all", "all", "all", "stop", "SHUT", "CLOSE", "RESET", "rst", "goaway"])
    if parts and r.random() < .5:
        send[0] += parts.pop(0)
    for i, p in enumerate(parts):
        if end != "all" and i == len(parts) - 1:
            break
        send += [r.choice([0.0, 0.3, 1.0]), p]
    pause = r.choice([0.0, 0.3, 1.0])
    if end == "rst":
        send += [pause, rst(1)]
    elif end == "goaway":
        send += [pause, frame(GOAWAY, 0, 0, b"\0\0\0\0\0\0\0\0")]
    elif end not in ("all", "stop"):
        send += [pause, end]
    c.setdefault("tc", "1700ms")
    c.setdefault("ts", "3700ms")
    CASES.append(dict(c, h2=True, name="%d %s [%s] %s body%d %s %s" % (n, k, opt, m, body, end, extra), send=send, wait=4.2))
