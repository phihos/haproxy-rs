#!/usr/bin/env python3
"""The lines of the sources quic, qcm, h3 (and any other) which the reference and ours write for the same HTTP/3
connection, and which of them only one side has.

    traces.py OURS LEVEL VERBOSITY SOURCES [SCENARIO [SIDE]]
    traces.py target/debug/haproxy state clean h3,qcm get+post other

SIDE fe (default): the process under test takes HTTP/3 from the reference; other: it sends HTTP/3 to the reference.
SCENARIO: get post abort err big, joined with +. The lines are left in ref.txt and our.txt of the directory it names.
Read a difference only after comparing the reference with itself (give it as OURS): C opens its control stream at a
time which races with the client's streams, and packets split bodies as they like."""
import os, re, signal, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) > 1 and sys.argv[1] != "--one":
    OURS, LEVEL, VERB, SOURCES = sys.argv[1:5]
    SCEN = sys.argv[5] if len(sys.argv) > 5 else "get"
    SIDE = sys.argv[6] if len(sys.argv) > 6 else "fe"
    out = tempfile.mkdtemp(prefix="qtraces-")
    ref = os.environ.get("UP", "/home/user/upstream/ref") + "/haproxy"
    runs = [subprocess.Popen([sys.executable, __file__, "--one", binary, f"{out}/{name}", LEVEL, VERB, SOURCES, SCEN],
                             env=dict(os.environ, SIDE=SIDE, BASE=str(base)), stdout=subprocess.DEVNULL)
            for name, binary, base in (("ref", ref, 26100), ("our", os.path.abspath(OURS), 26110))]
    for run in runs:
        run.wait(60)

    def lines(name):
        text = open(f"{out}/{name}/{'srv' if SIDE == 'fe' else 'cli'}.log", errors="replace").read()
        found = [l[4:] for l in text.splitlines() if l.startswith("[0")]
        for old, new in ((r"0x[0-9a-f]+", "P"), (r"@[0-9a-f]+P?", "@P"), (r"\.ti=[0-9/]+", ".ti=T"),
                         (r"bwnd=[0-9]+/[0-9]+", "bwnd=B"), (r"src/", "")):
            found = [re.sub(old, new, l) for l in found]
        open(f"{out}/{name}.txt", "w").write("".join(l + "\n" for l in found))
        return found

    ref, our = lines("ref"), lines("our")
    print(f"{out}: {len(ref)} lines of the reference, {len(our)} of ours")
    short = lambda found: {re.sub(r" : qcc=.*| qcc=.*", "", l) for l in found}
    for mark, only in (("<", short(ref) - short(our)), (">", short(our) - short(ref))):
        for l in sorted(only):
            print(mark, l)
    sys.exit()

# One side, in a process of its own.
sys.argv.pop(1)
W = os.path.abspath(sys.argv[2]); os.makedirs(W, exist_ok=True)
os.environ["W"] = W
sys.path.insert(0, HERE)
from common import *
BIN, LEVEL, VERB, SOURCES = sys.argv[1], sys.argv[3], sys.argv[4], sys.argv[5].split(",")
SCEN = sys.argv[6]
BASE = int(os.environ["BASE"])
Q, BK, CL = BASE, BASE+1, BASE+2
side = os.environ["SIDE"]
def origin():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", BK)); s.listen(20)
    def one(c):
        c.settimeout(10)
        d = b""
        try:
            while b"\r\n\r\n" not in d:
                b = c.recv(65536)
                if not b: return
                d += b
            head, rest = d.split(b"\r\n\r\n", 1)
            path = head.split()[1]
            m = re.search(rb"content-length: *(\d+)", head, re.I)
            n = int(m.group(1)) if m else 0
            while len(rest) < n:
                b = c.recv(65536)
                if not b: break
                rest += b
            if path == b"/big":
                body = b"x"*3000000
            elif path == b"/slow":
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc"); time.sleep(3); return
            elif path == b"/close":
                return
            else:
                body = b"hello\n"
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\nconnection: close\r\n\r\n" % len(body) + body)
        except OSError: pass
        finally: c.close()
    def run():
        while True:
            c,_ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
origin()
traces = "traces\n" + "".join(f"  trace {s} sink stderr level {LEVEL} verbosity {VERB} start now\n" for s in SOURCES)
if side == "fe":
    srv = f"""global
  limited-quic
  expose-experimental-directives
  nbthread 1
{traces}
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend f
  bind quic4@127.0.0.1:{Q} ssl crt {W}/s.pem alpn h3
  default_backend b
backend b
  server s 127.0.0.1:{BK}
"""
    cli = client_cfg(CL, Q).replace("log stdout format raw local0\n  option httplog\n","")
else:
    # under test is the client side: the reference serves
    cli = client_cfg(CL, Q).replace("log stdout format raw local0\n  option httplog\n","")
    cli = cli.replace("global\n", "global\n").replace("defaults\n", traces + "defaults\n",1)
    srv = f"""global
  limited-quic
  nbthread 1
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend f
  bind quic4@127.0.0.1:{Q} ssl crt {W}/s.pem alpn h3
  default_backend b
backend b
  server s 127.0.0.1:{BK}
"""
procs = []
try:
    under = start(BIN if side=="fe" else REF, srv, "srv"); procs.append(under)
    time.sleep(0.6)
    other = start(REF if side=="fe" else BIN, cli, "cli"); procs.append(other)
    wait_port(CL); time.sleep(0.1)
    def req(data, t=8):
        r = exchange(CL, data, t)
        return r[:60]
    for sc in SCEN.split("+"):
        if sc == "get": print(req(b"GET /a HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"))
        elif sc == "post":
            print(req(b"POST /a HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: 100000\r\n\r\n" + b"y"*100000))
        elif sc == "abort":
            s = socket.create_connection(("127.0.0.1", CL)); s.sendall(b"GET /slow HTTP/1.1\r\nhost: a\r\n\r\n")
            print(s.recv(100)[:20]); time.sleep(0.3); s.close()
        elif sc == "err": print(req(b"GET /close HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"))
        elif sc == "big": print(req(b"GET /big HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"))
        time.sleep(0.5)
    time.sleep(0.3)
    for p in procs[::-1]:
        p.send_signal(signal.SIGUSR1)
        try: p.wait(1.5)
        except Exception: pass
finally:
    for p in procs:
        if p.poll() is None: p.kill(); p.wait()
