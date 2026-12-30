#!/usr/bin/env python3
"""h2_head_waits.py BINARY: an HTTP/2 client whose first data comes with its head, an HTTP/1 server (also over TLS), and
whatever can go wrong meanwhile: a filter which fails or wakes late, a server which refuses or closes, retries, a client
which resets or leaves. One line a case, to be compared by its first word; run the reference twice."""
import itertools, os, socket, ssl, struct, subprocess, sys, tempfile, threading, time, re
from concurrent.futures import ThreadPoolExecutor
BIN = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
REF = subprocess.run([sys.executable, HERE + "/../../catch-up/scripts/port.py", "where"], capture_output=True, text=True).stdout
PEM = re.search(r"C reference.*?: (\S+)", REF)[1] + "/reg-tests/ssl/certs/common.pem"
FILTERS = {
 "none": "", "fail": 'error("boom")', "late": 'core.msleep(400)\n  return nil', "hold": 'msg:forward(0) core.msleep(400) return nil',
 "lateFail": 'core.msleep(400) error("boom")',
}
def lua(body):
    return """local F={flags=filter.FLT_CFG_FL_HTX}
function F:new() return setmetatable({},{__index=self}) end
function F:start_analyze(txn,chn) filter.register_data_filter(self,chn); return filter.CONTINUE end
function F:http_payload(txn,msg)
  if msg:is_resp() then return end
  %s
end
core.register_filter("f",F,function(c) return c end)
""" % body
def frame(t, f, sid, p): return struct.pack(">I", len(p))[1:] + bytes([t, f]) + struct.pack(">I", sid) + p
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
def run(case):
    filt, server, retry, client, tls = case
    d = tempfile.mkdtemp(prefix="st-def-"); fe, be = port(), port()
    events = []; t0 = [None]
    def ev(x): events.append((round((time.monotonic() - (t0[0] or time.monotonic())) * 2) / 2, x))
    ls = None
    if server != "refuse":
        ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", be)); ls.listen(20)
        ctx = None
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(PEM)
        def serve(c, n):
            try:
                if ctx: c = ctx.wrap_socket(c, server_side=True)
                if server == "close" or (server == "close1" and n == 0): ev("s%d close" % n); c.close(); return
                c.settimeout(3); got = b""
                while True:
                    x = c.recv(65536)
                    if not x: ev("s%d eof %r" % (n, summary(got))); break
                    got += x
                    if server == "close_after": ev("s%d got %r, close" % (n, summary(got))); break
                    if server == "close_after1" and n == 0: ev("s%d got %r, close" % (n, summary(got))); break
                    ev("s%d has %r" % (n, summary(got)))
                    if got.endswith(b"0\r\n\r\n") or (b"content-length: 20\r\n" in got and len(got.split(b"\r\n\r\n", 1)[-1]) >= 20):
                        c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"); ev("s%d answered" % n); c.settimeout(1)
                c.close()
            except Exception as e:
                ev("s%d %s" % (n, type(e).__name__)); c.close()
        def accept():
            for n in itertools.count():
                try: c, _ = ls.accept()
                except OSError: return
                threading.Thread(target=serve, args=(c, n), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
    cfg = "global\n log stdout format raw daemon\n"
    if FILTERS[filt]:
        open(d + "/f.lua", "w").write(lua(FILTERS[filt])); cfg += " lua-load %s/f.lua\n" % d
    cfg += ("defaults\n mode http\n log global\n log-format %%ST,%%ts,%%U,%%B,%%rc\n timeout client 3s\n timeout server 2s\n timeout connect 1s\n%s"
            "listen l\n bind 127.0.0.1:%d proto h2\n%s server s 127.0.0.1:%d%s\n") % (
            " retries 2\n" + (" retry-on all-retryable-errors\n" if retry == "all" else ""), fe,
            " filter lua.f\n" if FILTERS[filt] else "", be, " ssl verify none" if tls else "")
    open(d + "/c.cfg", "w").write(cfg)
    p = subprocess.Popen([BIN, "-db", "-f", d + "/c.cfg"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try: c = socket.create_connection(("127.0.0.1", fe), 1); break
            except OSError: time.sleep(0.02)
        c.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b""))
        time.sleep(0.2)
        cl = client.startswith("cl-"); kind = client[3:] if cl else client
        hp = b"\x83\x86\x84\x41\x01h" + (b"\x0f\x0d\x0220" if cl else b"")
        head = frame(1, 4, 1, hp); first = frame(0, 0, 1, b"a" * 10); rest = frame(0, 1, 1, b"b" * 10)
        t0[0] = time.monotonic()
        later = []
        if kind == "plain": c.sendall(head + first); later = [(1.0, rest)]
        elif kind == "rstWith": c.sendall(head + first + frame(3, 0, 1, struct.pack(">I", 8)))
        elif kind == "rstSoon": c.sendall(head + first); later = [(0.1, frame(3, 0, 1, struct.pack(">I", 8)))]
        elif kind == "gone": c.sendall(head + first); later = [(0.1, None)]
        elif kind == "stall": c.sendall(head + first)
        buf = b""; c.settimeout(0.05); end = time.monotonic() + 4; closed = False
        while time.monotonic() < end:
            if later and time.monotonic() - t0[0] >= later[0][0]:
                _, data = later.pop(0)
                if data is None: c.close(); closed = True; break
                c.sendall(data)
            try: x = c.recv(65536)
            except socket.timeout: continue
            except OSError: break
            if not x: break
            buf += x
            while len(buf) >= 9:
                n = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + n: break
                t, f, sid, pl = buf[3], buf[4], int.from_bytes(buf[5:9], "big"), buf[9:9 + n]; buf = buf[9 + n:]
                if sid: ev("client type=%d flags=%d %s" % (t, f, pl[:1].hex() if t == 1 else pl[:4].hex() if t == 3 else len(pl)))
        if not closed: c.close()
        time.sleep(1.2 if closed else 0.1)
    finally:
        p.terminate()
        try: out = p.communicate(timeout=3)[0]
        except subprocess.TimeoutExpired: p.kill(); out = p.communicate()[0]
        if ls: ls.close()
        subprocess.run(["rm", "-rf", d])
    log = [l for l in out.decode(errors="replace").splitlines() if re.match(r"-?\d+,", l)]
    # Sides are not ordered against each other; a server's partial reads are merged.
    server_side = {}
    for t, e in events:
        if e.startswith("s"): server_side.setdefault(e.split()[0], []).append((t, e.split(" ", 1)[1]))
    out_s = []
    for k, v in sorted(server_side.items()):
        v = [x for i, x in enumerate(v) if not (x[1].startswith("has ") and i + 1 < len(v) and v[i + 1][1].startswith("has ") and v[i + 1][0] == x[0])]
        out_s.append((k, v))
    return "%s client=%s server=%s log=%s" % ("/".join(map(str, case)), [(t, e[7:]) for t, e in events if e.startswith("client")], out_s, log)
def summary(got):
    head, sep, body = got.partition(b"\r\n\r\n")
    if not sep: return "partial %d" % len(got)
    return "head+%r" % body
cases = [(f, s, r, k, t) for f in FILTERS for s in ("ok", "close", "close1", "close_after", "close_after1", "refuse") for r in ("def", "all")
         for k in ("plain", "rstWith", "rstSoon", "gone", "stall", "cl-plain") for t in (0, 1)]
# Every filter against every server and client; retries and TLS by turns.
cases = [c for c in cases if (list(FILTERS).index(c[0]) == 0) or (("def", "all").index(c[2]) == c[4] and c[3] in ("plain", "rstSoon", "cl-plain"))]
cases = [c for c in cases if not (c[1] == "refuse" and c[4])]
with ThreadPoolExecutor(12) as ex:
    for line in ex.map(run, cases): print(line, flush=True)
