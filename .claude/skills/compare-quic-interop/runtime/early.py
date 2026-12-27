#!/usr/bin/env python3
"""Early data over QUIC: the reference's `server quic4@ ... allow-0rtt` is the
client, the binary under test serves.

    early.py BINARY [case ...]              the fixed cases
    SEED=n [COUNT=30] early.py BINARY [rN]  random configurations

Ports BASE (41500) to BASE+2; TS is the client's `timeout server`; W a directory
of its own for what is written. Compare two outputs with early_cmp.py. The
reference differs from itself in about a third of the random cases: `SD--` or
`----` in the client's log, `504 sH` of a `wait-for-handshake` whose handshake
has long ended, `502 SH` after a lost Finished, `<timeout>`. Run it twice.
With `no-tls-tickets` the reference as a client with `http-reuse never` resumes nothing,
where ours does; with the default reuse it resumes too. That is the client's doing.
"""
import os, sys, time, subprocess, re, socket, atexit
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import REF, W, start, wait_port, exchange, req
BIN = os.path.abspath(sys.argv[1]); BASE = int(os.environ.get("BASE", "41500"))
procs = []
def kill():
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
atexit.register(kill)
SFMT = r'"S %ST %B %tsc %ac/%fc %{+Q}r %HV early=%[ssl_fc_early_rcvd]/%[ssl_fc_has_early]/%[fc_err]/%[ssl_fc_err] res=%[ssl_fc_is_resumed] %sslv %sslc %[ssl_fc_curve] rid=%[var(txn.ed)]"'
def server(port, bind="allow-0rtt", glob="", rules="", fname="f"):
    return f"""global
  limited-quic
{glob}
defaults
  mode http
  log stdout format raw local0
  log-format {SFMT}
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend {fname}
  bind quic4@127.0.0.1:{port} ssl crt {W}/s.pem alpn h3 {bind}
  http-request set-var(txn.ed) req.hdr(early-data)
{rules}
  http-request return status 200 content-type text/plain lf-string "hdr=%[req.hdr(early-data)] rcvd=%[ssl_fc_early_rcvd] has=%[ssl_fc_has_early] res=%[ssl_fc_is_resumed] body=%[req.body_size]\\n"
"""
def client(http, quic, server_opts="allow-0rtt", back="", glob=""):
    return f"""global
  limited-quic
  expose-experimental-directives
  nbthread 1
{glob}
defaults
  mode http
  timeout client 20s
  timeout server {os.environ.get("TS","8s")}
  timeout connect 3s
frontend g
  log stdout format raw local0
  option httplog
  bind 127.0.0.1:{http}
  default_backend b
backend b
  http-reuse never
  retry-on 0rtt-rejected conn-failure
{back}
  server s quic4@127.0.0.1:{quic} ssl verify none alpn h3 sni str(a.example) {server_opts}
"""
def lines(name):
    out = []
    for l in open(f"{W}/{name}.log", errors="replace"):
        l = l.rstrip("\n")
        if l.startswith("S "): out.append(l)
        elif " g b/" in l:
            m = re.search(r"\] g (\S+) \S+ (\S+) (\S+) - - (\S+) \S+ \S+ (.*)", l)
            out.append("C " + " ".join(m.groups()) if m else l)
        else:
            l = re.sub(r"\d+\.\d+\.\d+\.\d+:\d+", "A", l)
            if "started" not in l: out.append(l)
    return out
def ask(http, what, body=b""):
    r = exchange(http, req(what, "POST" if body else "GET", body=body))
    head, _, b = r.partition(b"\r\n\r\n")
    print("  ->", head.split(b"\r\n")[0].decode(errors="replace"), b.decode(errors="replace").strip()[:200])
def run(name, sopts={}, copts={}, restart=None, bodies=(0, 0, 0), between=0.3, relay=None):
    print("==", name)
    sp, cp = BASE, BASE + 1
    s = start(BIN, server(sp, **sopts), "srv%s" % os.environ.get("N","")); procs.append(s)
    if relay is not None:
        procs.append(subprocess.Popen([sys.executable, HERE + "/early_relay.py", str(BASE + 2), str(sp), "1", str(relay)]))
    c = start(REF, client(cp, sp if relay is None else BASE + 2, **copts), "cli%s" % os.environ.get("N","")); procs.append(c)
    time.sleep(0.4); wait_port(cp)
    for i, n in enumerate(bodies):
        if restart is not None and i == 1:
            s.terminate(); s.wait(); first = lines("srv%s" % os.environ.get("N",""))
            s = start(BIN, server(sp, **restart), "srv"); procs.append(s); time.sleep(0.4)
        ask(cp, "/%d" % i, b"x" * n)
        time.sleep(between)
    time.sleep(0.3 if relay is None else 7)
    for p in (s, c):
        p.terminate(); p.wait()
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
    for l in (first if restart is not None else []) + lines("srv%s" % os.environ.get("N","")) + lines("cli%s" % os.environ.get("N","")):
        print("  ", l)
CASES = {
  "plain": {},
  "fast150": dict(bodies=(0, 0, 0, 0, 0), between=0.15),
  "post": dict(bodies=(0, 10, 3000)),
  "big": dict(bodies=(0, 100000, 100000)),
  "noallow": dict(sopts=dict(bind="")),
  "noallow-client": dict(copts=dict(server_opts="")),
  "wait": dict(sopts=dict(rules="  http-request wait-for-handshake")),
  "waitbody": dict(sopts=dict(rules="  option http-buffer-request\n  http-request wait-for-handshake"), bodies=(0, 3000, 3000)),
  "nocache": dict(sopts=dict(glob="  tune.ssl.cachesize 0")),
  "notickets-only": dict(sopts=dict(bind="no-tls-tickets")),
  "notickets": dict(sopts=dict(bind="allow-0rtt no-tls-tickets")),
  "retry": dict(sopts=dict(bind="allow-0rtt quic-force-retry")),
  "restart": dict(restart=dict()),
  "restart-noallow": dict(restart=dict(bind="")),
  "restart-allow": dict(sopts=dict(bind=""), restart=dict()),
  "rules425": dict(sopts=dict(rules="  http-request deny status 425 if { ssl_fc_has_early }")),
  "rulesrcvd": dict(sopts=dict(rules="  http-request deny status 403 if { ssl_fc_early_rcvd } !{ method GET }"), bodies=(0, 5, 0)),
  "expect": dict(sopts=dict(rules="  tcp-request session reject if { ssl_fc_early_rcvd }")),
  "nocache-only": dict(sopts=dict(bind="", glob="  tune.ssl.cachesize 0")),
  "cut": dict(relay=1, bodies=(0, 0)),
  "cut-wait": dict(relay=1, bodies=(0, 0), sopts=dict(rules="  http-request wait-for-handshake")),
  "cut-post": dict(relay=1, bodies=(0, 30000)),
  "cut2": dict(relay=2, bodies=(0, 0)),
  "layer4": dict(sopts=dict(rules="  tcp-request connection track-sc0 src table t\nbackend t\n  stick-table type ip size 10 store conn_cnt\nfrontend ff\n  bind 127.0.0.1:41599")),
}
def randomised(rng):
    bind = " ".join(o for o, p in (("allow-0rtt", .85), ("no-tls-tickets", .12), ("quic-force-retry", .2)) if rng.random() < p)
    rules = []
    if rng.random() < .25: rules.append("  option http-buffer-request")
    if rng.random() < .25: rules.append("  http-request wait-for-handshake if { path /1 }" if rng.random() < .5 else "  http-request wait-for-handshake")
    if rng.random() < .15: rules.append("  http-request deny status 425 if { ssl_fc_has_early }")
    if rng.random() < .15: rules.append("  http-request deny status 403 if { ssl_fc_early_rcvd } !{ method GET }")
    if rng.random() < .1: rules.append("  tcp-request session reject if { ssl_fc_early_rcvd }")
    spec = dict(sopts=dict(bind=bind, rules="\n".join(rules), glob="  nbthread %d" % rng.randint(1, 4)),
                bodies=tuple(rng.choice((0, 0, 1, 700, 1500, 20000, 100000)) for _ in range(rng.randint(2, 4))),
                between=rng.choice((.05, .3, .8)))
    r = rng.random()
    if r < .15: spec["restart"] = dict(bind=rng.choice(("", "allow-0rtt")), rules=spec["sopts"]["rules"])
    elif r < .25: spec["relay"] = rng.choice((1, 2))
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
