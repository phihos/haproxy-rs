# Frames and their times as the client of reg-tests/quic sees them: idle timeouts, rules, limits, Retry, ALPN.
import struct, subprocess, signal, time
import os, sys, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
# A directory of one's own for configurations and logs; it needs the certificate.
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-")
if not os.path.exists(W + "/s.pem"):
    certs = os.path.join(HERE, "../../../../crates/hap-tls/src/client/testdata")
    with open(W + "/s.pem", "w") as pem:
        pem.write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
sys.path.insert(0, UP + "/reg-tests/quic/qclient")
from qclient import QClient, client_hello
from qcrypto import varint
R = UP + "/reg-tests/quic"
BINS = {"ref": UP + "/haproxy", "ours": os.environ.get("OURS", os.path.abspath("target/debug/haproxy"))}
def cfg(port, extra="", front="", bind="", defaults=""):
    return f"""global
  limited-quic
  stats socket {W}/p{port}.sock level admin
{extra}
defaults
  mode http
  log stdout format raw local0
  log-format "LOG %ST %B %tsc %HU %fc %TR %Tw %Tc %Tr %Ta %ID %rt"
  timeout connect 5s
  timeout client 5s
  timeout server 5s
{defaults}
frontend fe
  bind quic4@127.0.0.1:{port} ssl crt {R}/certs/common.pem alpn h3 {bind}
{front}
  http-request return status 200 content-type text/plain string ok
"""
def cli(port, cmd):
    import socket
    s = socket.socket(socket.AF_UNIX); s.connect(f"{W}/p{port}.sock"); s.sendall(cmd.encode() + b"\n")
    out = b""
    while True:
        b = s.recv(65536)
        if not b: break
        out += b
    return out.decode()
_orig = QClient.on_frames
def _frames(self, space, frames):
    for t, info in frames:
        if t in (0x1c, 0x1d): self.close_type = (hex(t), space)
    _orig(self, space, frames)
QClient.on_frames = _frames
def connect(port, **kw):
    c = QClient(("127.0.0.1", port))
    c.t0 = time.time()
    ok = c.handshake(**kw)
    return c, ok
def watch(c, seconds):
    """Acknowledges and notes what comes until the server closes."""
    seen = []
    end = time.time() + seconds
    streams = {}
    while time.time() < end and not c.closed:
        c.recv_all(0.05)
        for sid in list(c.streams):
            d, fin = c.stream_data(sid)
            if streams.get(sid) != (d, fin):
                streams[sid] = (d, fin)
                seen.append((round((time.time() - c.t0) * 2) / 2, "stream", sid, d.hex()[:60], fin))
        if c.ck_ap and c.largest[3] >= 0:
            c.send_1rtt(c.ack_frame(3))
    if c.closed:
        seen.append((round((time.time() - c.t0) * 2) / 2, "close", c.closed[0], c.closed[1], c.close_type))
    return seen
def run(name, scenario, port, **kw):
    path = f"{W}/probe-{name}.cfg"
    open(path, "w").write(cfg(port, **kw))
    log = open(f"{W}/probe-{name}.log", "w")
    server = subprocess.Popen([BINS[name], "-f", path, "-db"], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(0.4)
    try:
        out = scenario(port)
    except Exception as e:
        out = "EXC %r" % e
    time.sleep(0.3)
    alive = server.poll() is None
    server.send_signal(signal.SIGTERM)
    try: server.wait(5)
    except subprocess.TimeoutExpired: server.kill()
    logs = [l.strip() for l in open(f"{W}/probe-{name}.log") if l.startswith("LOG")]
    return out, logs, alive
def both(label, scenario, port=27700, **kw):
    a = run("ref", scenario, port, **kw); b = run("ours", scenario, port, **kw)
    same = a == b
    print(("== " if same else "!! ") + label, flush=True)
    print("  ref ", a); 
    if not same: print("  ours", b)

def idle(port):
    c, ok = connect(port)
    return ok, watch(c, 8)
def setup(port):
    c, ok = connect(port); c.h3_setup()
    return ok, watch(c, 8)
def after_request(port):
    c, ok = connect(port); c.h3_setup()
    d, fin = c.request(0)
    return ok, d.hex()[:80], fin, watch(c, 8)
def headers_only(port):
    c, ok = connect(port); c.h3_setup()
    c.send_1rtt(c.stream_frame(0, c.h3_frame(1, c.qpack_get()), fin=False))
    return ok, watch(c, 8)
def half_headers(port):
    c, ok = connect(port); c.h3_setup()
    f = c.h3_frame(1, c.qpack_get())
    c.send_1rtt(c.stream_frame(0, f[:5], fin=False))
    return ok, watch(c, 8)
def empty_stream(port):
    c, ok = connect(port); c.h3_setup()
    c.send_1rtt(c.stream_frame(0, b"", fin=True))
    return ok, watch(c, 8)
def plain(port):
    c, ok = connect(port)
    if not ok: return ok, c.closed, [e[0] for e in c.events][:6]
    c.h3_setup()
    d, fin = c.request(0, wait=1.5)
    return ok, d.hex()[:40], fin, watch(c, 1)
def bad_request(port):
    # Two :method; with a glitches threshold the connection closes, and what stream frames precede it (the
    # reference sometimes has its SETTINGS out already).
    c, ok = connect(port); got = []
    old = c.on_frames
    def seen(space, fr):
        got.extend(hex(t) for t, _ in fr if t >= 8 or t in (4, 5))
        old(space, fr)
    c.on_frames = seen
    c.h3_setup()
    c.send_1rtt(c.stream_frame(0, c.h3_frame(1, b"\0\0\xd1\xd1")))
    return ok, [x for x in watch(c, 2) if x[1] == "close"], got[-6:]
def alpn(name):
    def f(port):
        c = QClient(("127.0.0.1", port)); c.t0 = time.time()
        def hook(c):
            c.ch = client_hello(c.priv.public_key().public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.Raw, __import__("cryptography").hazmat.primitives.serialization.PublicFormat.Raw), c.scid, alpn=name)
            c.send_long(0, b"\x06" + varint(0) + varint(len(c.ch)) + c.ch, pad_to=1200)
        ok = c.handshake(ch_hook=hook, wait=1.0)
        return ok, c.closed
    return f
def two(port):
    a, ok = connect(port)
    if not ok: return "first failed"
    a.h3_setup(); r1 = a.request(0, wait=1)[1]
    b = QClient(("127.0.0.1", port)); b.t0 = time.time()
    ok2 = b.handshake(wait=1.0)
    w = None
    if ok2:
        b.h3_setup(); r2 = b.request(0, wait=1)[1]; w = (r2, watch(b, 1))
    return ok, r1, ok2, w, b.closed, [e[0] for e in b.events][:3], watch(a, 6)[-1:]
if __name__ == "__main__":
    import cryptography.hazmat.primitives.serialization
    for d in ["", "  timeout http-request 1s\n", "  timeout http-keep-alive 2s\n  timeout http-request 1s\n"]:
        print("--- defaults", repr(d))
        for f in (idle, setup, after_request, headers_only, half_headers, empty_stream):
            both(f.__name__, f, defaults=d)
    for label, kw in [("tcp reject", dict(front="  tcp-request connection reject")),
                      ("session silent-drop", dict(front="  tcp-request session silent-drop")),
                      ("content reject", dict(front="  tcp-request content reject")),
                      ("http silent-drop", dict(front="  http-request silent-drop")),
                      ("http deny", dict(front="  http-request deny")),
                      ("force-retry", dict(bind="quic-force-retry"))]:
        both(label, plain, **kw)
    both("glitches", bad_request, extra="  tune.quic.fe.sec.glitches-threshold 1")
    for a in (b"hq-interop", b"h2", b""):
        both("alpn %r" % a, alpn(a))
    for label, kw in [("global maxconn", dict(extra="  maxconn 2")), ("frontend maxconn", dict(front="  maxconn 1")),
                      ("maxsslconn", dict(extra="  maxsslconn 1"))]:
        both(label, two, **kw)
