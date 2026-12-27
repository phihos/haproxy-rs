#!/usr/bin/env python3
"""Early data over QUIC to servers: the binary under test connects with `server quic4@ ... allow-0rtt`,
the reference serves (early.py turned round).

    early_back.py BINARY [case ...]              the fixed cases
    SEED=n [COUNT=30] early_back.py BINARY [rN]  random configurations

Ports BASE (41600) to BASE+2; W a directory of its own. Compare outputs with early_cmp.py. What the
server saw is in the `S` lines, what the client logged in the `C` lines (retries last).
"""
import os, sys, time, subprocess, re, atexit, signal
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import REF, W, start, wait_port, exchange, req
BIN = os.path.abspath(sys.argv[1]); BASE = int(os.environ.get("BASE", "41600"))
procs = []
def kill():
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
atexit.register(kill)
SFMT = r'"S %ST %B %tsc %{+Q}r early=%[ssl_fc_early_rcvd]/%[ssl_fc_has_early] res=%[ssl_fc_is_resumed] hdr=%[var(txn.ed)] sid=%[fc_nb_streams] conn=%[fc_pp_unique_id]%rt"'
CFMT = r'"C %b/%s %ST %B %tsc %rc bc=%[bc_err]/%[ssl_bc_err]/%[ssl_bc_is_resumed] %[ssl_bc_alpn] reused=%[bc_reused] fc=%[ssl_fc_early_rcvd]"'
def server(port, bind="allow-0rtt", glob="", rules=""):
    return f"""global
  limited-quic
{glob}
defaults
  mode http
  log stdout format raw local0
  log-format {SFMT}
  timeout client 5s
frontend f
  bind quic4@127.0.0.1:{port} ssl crt {W}/s.pem alpn h3 {bind}
  http-request set-var(txn.ed) req.hdr(early-data)
{rules}
  http-request return status 200 content-type text/plain lf-string "hdr=%[req.hdr(early-data)] rcvd=%[ssl_fc_early_rcvd] has=%[ssl_fc_has_early] res=%[ssl_fc_is_resumed] body=%[req.body_size]\\n"
"""
def client(http, quic, sopts="allow-0rtt", back="", glob="", reuse="never", retry="0rtt-rejected conn-failure", front="", alpn="alpn h3", more=""):
    return f"""global
  limited-quic
  expose-experimental-directives
  nbthread 1
{glob}
defaults
  mode http
  log stdout format raw local0
  log-format {CFMT[:-1] + more}"
  timeout client 20s
  timeout server {os.environ.get("TS","4s")}
  timeout connect 3s
frontend g
  bind 127.0.0.1:{http} {front}
  default_backend b
backend b
  {"http-reuse " + reuse if reuse else ""}
  {"retry-on " + retry if retry else ""}
{back}
  server s quic4@127.0.0.1:{quic} ssl verify none {alpn} sni str(a.example) {sopts}
"""
def lines(name):
    out = []
    for l in open(f"{W}/{name}.log", errors="replace"):
        l = l.rstrip("\n")
        if l.startswith("S ") or l.startswith("C "): out.append(re.sub(r"conn=\S+", "", l))
        else:
            l = re.sub(r"\d+\.\d+\.\d+\.\d+:\d+", "A", l)
            if "started" not in l and "NOTICE" not in l: out.append(l)
    return out
def ask(http, what, body=b""):
    r = exchange(http, req(what, "POST" if body else "GET", body=body))
    head, _, b = r.partition(b"\r\n\r\n")
    print("  ->", head.split(b"\r\n")[0].decode(errors="replace"), b.decode(errors="replace").strip()[:200] if b"200" in head[:20] else "")
def run(name, sopts={}, copts={}, restart=None, bodies=(0, 0, 0), between=0.3, relay=None, down=None):
    print("==", name)
    n = os.environ.get("N", "")
    sp, cp = BASE, BASE + 1
    s = start(REF, server(sp, **sopts), "srv" + n); procs.append(s)
    if relay is not None:
        procs.append(subprocess.Popen([sys.executable, HERE + "/early_relay.py", str(BASE + 2), str(sp), "1", str(relay)]))
    c = start(BIN, client(cp, sp if relay is None else BASE + 2, **copts), "cli" + n); procs.append(c)
    time.sleep(0.4); wait_port(cp)
    first = []
    for i, size in enumerate(bodies):
        if restart is not None and i == 1:
            s.terminate(); s.wait(); first = lines("srv" + n)
            s = start(REF, server(sp, **restart), "srv" + n); procs.append(s); time.sleep(0.4)
        if down is not None and i == 1:
            s.send_signal(getattr(signal, down))
        ask(cp, "/%d" % i, b"x" * size)
        time.sleep(between)
    time.sleep(0.3)
    if down == "SIGSTOP":
        s.send_signal(signal.SIGCONT); time.sleep(0.3)
    for p in (s, c):
        p.terminate(); p.wait()
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
    for l in first + lines("srv" + n) + lines("cli" + n):
        print("  ", l)
CASES = {
  "plain": {},
  "post": dict(bodies=(0, 10, 3000)),
  "big": dict(bodies=(0, 100000, 100000)),
  "noallow": dict(sopts=dict(bind="")),
  "noallow-client": dict(copts=dict(sopts="")),
  "noretry": dict(copts=dict(retry="")),
  "retry-all": dict(copts=dict(retry="all-retryable-errors")),
  "reuse": dict(copts=dict(reuse="")),
  "reuse-always": dict(copts=dict(reuse="always")),
  "noalpn": dict(copts=dict(alpn="")),
  "wait": dict(sopts=dict(rules="  http-request wait-for-handshake")),
  "nocache": dict(sopts=dict(glob="  tune.ssl.cachesize 0")),
  "notickets": dict(sopts=dict(bind="allow-0rtt no-tls-tickets")),
  "retry": dict(sopts=dict(bind="allow-0rtt quic-force-retry")),
  "restart": dict(restart=dict()),
  "restart-noallow": dict(restart=dict(bind="")),
  "restart-noretry": dict(restart=dict(), copts=dict(retry="")),
  "restart-post": dict(restart=dict(), bodies=(0, 3000, 0)),
  "rules425": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_has_early }")),
  "rules425-all": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_early_rcvd }"), copts=dict(retry="all-retryable-errors")),
  "rules425-425": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_early_rcvd }"), copts=dict(retry="425")),
  "cut": dict(relay=1, bodies=(0, 0)),
  "cut2": dict(relay=2, bodies=(0, 0)),
  "cut-post": dict(relay=1, bodies=(0, 30000)),
  "down": dict(down="SIGKILL", bodies=(0, 0)),
  "down-post": dict(down="SIGKILL", bodies=(0, 3000)),
  "down-retry": dict(down="SIGKILL", bodies=(0, 0), copts=dict(retry="all-retryable-errors")),
  "hang": dict(down="SIGSTOP", bodies=(0, 0)),
  "hang-post": dict(down="SIGSTOP", bodies=(0, 3000)),
  "down-noretry": dict(down="SIGKILL", bodies=(0, 0), copts=dict(retry="")),
  "hang-noretry": dict(down="SIGSTOP", bodies=(0, 0), copts=dict(retry="")),
  "hang-noallow-client": dict(down="SIGSTOP", bodies=(0, 0), copts=dict(sopts="")),
  "hang-noallow": dict(down="SIGSTOP", bodies=(0, 0), sopts=dict(bind="")),
  "timing": dict(down="SIGSTOP", bodies=(0, 0), copts=dict(retry="", more=" Tc=%Tc st=%[cur_server_timeout]")),
  "timing-retry": dict(down="SIGSTOP", bodies=(0, 0), copts=dict(more=" Tc=%Tc")),
  "restart-post-small": dict(restart=dict(), bodies=(0, 10, 0)),
  "restart-post-noallow": dict(restart=dict(bind=""), bodies=(0, 3000, 0)),
  "restart-big": dict(restart=dict(), bodies=(0, 100000, 0)),
  # The second request is refused as early data, and larger than a buffer.
  "hang-post-16k": dict(down="SIGSTOP", bodies=(0, 16000)),
  "hang-post-big": dict(down="SIGSTOP", bodies=(0, 100000)),
  "down-post-big": dict(down="SIGKILL", bodies=(0, 20000)),
  "less-data-16k": dict(restart=dict(glob="  tune.bufsize 4096"), bodies=(0, 16000, 0), copts=dict(retry="all-retryable-errors")),
  "less-data-20k": dict(restart=dict(glob="  tune.bufsize 4096"), bodies=(0, 20000, 0), copts=dict(retry="0rtt-rejected 425")),
  "restart-noallow-20k": dict(restart=dict(bind=""), bodies=(0, 20000, 0)),
  # The server which comes back takes early data, the one before did not.
  "restart-allow": dict(sopts=dict(bind=""), restart=dict(), bodies=(0, 0, 0, 0)),
  # A request too large to be kept is not sent again.
  "rules425-sizes": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_early_rcvd }"), bodies=(0, 14000, 16000, 20000, 100000)),
  "rules425-sizes-always": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_early_rcvd }"), copts=dict(reuse="always"), bodies=(0, 16000, 20000)),
  # Answered before the whole body has left: `SD--`.
  "sizes": dict(bodies=(0, 4000, 8000, 12000, 15000, 20000, 40000)),
  "restart-noallow-16k": dict(restart=dict(bind=""), bodies=(0, 16000, 0), copts=dict(retry="all-retryable-errors")),
  "restart-noallow-big": dict(restart=dict(bind=""), bodies=(0, 100000, 0)),
  "noallow-big": dict(restart=dict(bind=""), bodies=(0, 20000, 20000)),
  "rules425-big": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_early_rcvd }"), copts=dict(retry="425"), bodies=(0, 20000, 0)),
  # A server which refuses the early data and now allows less.
  "less-data": dict(restart=dict(glob="  tune.bufsize 4096"), bodies=(0, 14000, 0)),
  "less-data-big": dict(restart=dict(glob="  tune.bufsize 4096"), bodies=(0, 100000, 0)),
  "less-streams": dict(restart=dict(glob="  tune.quic.fe.stream.max-concurrent 1"), bodies=(0, 0, 0), copts=dict(reuse="always")),
  "less-conn": dict(restart=dict(glob="  tune.bufsize 4096\n  tune.quic.fe.stream.max-concurrent 1"), bodies=(0, 14000, 14000)),
}
def randomised(rng):
    bind = " ".join(o for o, p in (("allow-0rtt", .85), ("no-tls-tickets", .1), ("quic-force-retry", .15)) if rng.random() < p)
    rules = []
    if rng.random() < .25: rules.append("  http-request wait-for-handshake")
    if rng.random() < .2: rules.append("  http-request deny status 425 if { ssl_fc_early_rcvd }")
    copts = dict(sopts="allow-0rtt" if rng.random() < .9 else "",
                 reuse=rng.choice(("never", "never", "", "always")),
                 retry=rng.choice(("0rtt-rejected", "0rtt-rejected conn-failure", "all-retryable-errors", "425", "", "conn-failure")),
                 glob="  nbthread %d" % rng.randint(1, 3))
    spec = dict(sopts=dict(bind=bind, rules="\n".join(rules)), copts=copts,
                bodies=tuple(rng.choice((0, 0, 1, 700, 1500, 20000, 100000)) for _ in range(rng.randint(2, 4))),
                between=rng.choice((.05, .3, .8)))
    r = rng.random()
    if r < .2: spec["restart"] = dict(bind=rng.choice(("", "allow-0rtt")), rules=spec["sopts"]["rules"])
    return spec
if os.environ.get("SEED"):
    import random
    rng = random.Random(int(os.environ["SEED"]))
    CASES = {}
    for i in range(int(os.environ.get("COUNT", "30"))):
        spec = randomised(rng)
        CASES["r%d %r" % (i, spec)] = spec
for name, spec in CASES.items():
    if not sys.argv[2:] or name.split()[0] in sys.argv[2:]:
        run(name, **spec)
