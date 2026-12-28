#!/usr/bin/env python3
# Two proxies over clear QMux, a tap between them: `qmux_figures.py CLIENT SERVER` (`ref` or `ours`). Printed are the
# bytes of each direction for bodies of 1 MB each way, the serving side's counters, `show sess all` of both while a
# request is held, and what a peer gets back which gathers glitches.
from common import *
from qmux import tp, rec, stream, request, frames, CONTROL, dv
import threading

bins = {"ref": REF, "ours": OURS}
client, server = (bins.get(a, a) for a in sys.argv[1:3])
ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", BASE + 1))
ls.listen(50)


def one(x):
    data = b""
    while b"\r\n\r\n" not in data:
        more = x.recv(65536)
        if not more:
            return
        data += more
    head, _, body = data.partition(b"\r\n\r\n")
    length = re.search(rb"(?i)content-length: (\d+)", head)
    while length and len(body) < int(length[1]):
        body += x.recv(65536)
    if b"/slow" in head:
        time.sleep(3)
    size = 1 << 20 if b"/big" in head else 2
    x.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % size + b"b" * size)
    time.sleep(0.3)
    x.close()


def serve(sock, handle):
    while True:
        x, _ = sock.accept()
        threading.Thread(target=handle, args=(x,), daemon=True).start()


moved = [0, 0]


def pump(a, b, way):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            moved[way] += len(data)
            b.sendall(data)
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def tap(x):
    y = socket.create_connection(("127.0.0.1", BASE))
    threading.Thread(target=pump, args=(x, y, 0), daemon=True).start()
    pump(y, x, 1)


tl = socket.socket()
tl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tl.bind(("127.0.0.1", BASE + 3))
tl.listen(50)
threading.Thread(target=serve, args=(ls, one), daemon=True).start()
threading.Thread(target=serve, args=(tl, tap), daemon=True).start()
base = "global\n  expose-experimental-directives\n  nbthread 1\n  stats socket {sock} level admin\n{extra}defaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 2s\n  log stderr format raw local0\n"
scfg = base.format(sock=f"{W}/s.sock", extra="  tune.quic.fe.sec.glitches-threshold 3\n") + f"""frontend f
  bind 127.0.0.1:{BASE} proto qmux
  default_backend b
backend b
  server s 127.0.0.1:{BASE + 1}
"""
ccfg = base.format(sock=f"{W}/c.sock", extra="") + f"""frontend g
  bind 127.0.0.1:{BASE + 2}
  default_backend b
backend b
  http-reuse always
  server s 127.0.0.1:{BASE + 3} proto qmux
"""


def cli(sock, cmd):
    x = socket.socket(socket.AF_UNIX)
    x.settimeout(5)
    x.connect(sock)
    x.sendall(cmd.encode() + b"\n")
    out = b""
    while True:
        more = x.recv(65536)
        if not more:
            return out.decode(errors="replace")
        out += more


s = start(server, scfg, "figs")
c = start(client, ccfg, "figc")
time.sleep(0.7)
try:
    for path, method, body in [("/a", "GET", b""), ("/big", "GET", b""), ("/up", "POST", b"x" * (1 << 20))]:
        before = list(moved)
        r = exchange(BASE + 2, req(path, method, body=body), timeout=8)
        time.sleep(0.5)
        print(method, path, r[:15], len(r), "to server", moved[0] - before[0], "to client", moved[1] - before[1])
    info = cli(f"{W}/s.sock", "show info")
    print([l for l in info.splitlines() if "TotalBytesOut" in l or "MaxZlib" in l])
    held = threading.Thread(target=exchange, args=(BASE + 2, req("/slow")), daemon=True)
    held.start()
    time.sleep(1)
    for name, sock in (("server", f"{W}/s.sock"), ("client", f"{W}/c.sock")):
        for line in cli(sock, "show sess all").splitlines():
            if re.search(r"proto=|h3|qcc=|qcs|\.strm|\.conn|\.sd|flags=|mux=|xprt", line):
                line = re.sub(r"0x[0-9a-f]+(?=[0-9a-f]{6})[0-9a-f]+", "P", line)
                print(name, re.sub(r"\[\d\d/[^]]*\]|:\d{4,5}\b|calls=\d+|rate=\d+|age=\w+|exp=\S+|rex=\S+|wex=\S+|lra=\S+|fsb=\S+", "", line))
    held.join()
    # Requests with a header name in capitals.
    p = socket.create_connection(("127.0.0.1", BASE), timeout=3)
    p.sendall(tp() + rec(CONTROL))
    answered = b""
    try:
        for i in range(6):
            p.sendall(rec(stream(4 * i, request(extra=[(b"X-Up", b"1")]), True)))
            time.sleep(0.15)
        while True:
            more = p.recv(65536)
            if not more:
                break
            answered += more
    except OSError as e:
        print("glitches:", type(e).__name__)
    at, kinds = 0, []
    while at < len(answered):
        length, at = dv(answered, at)
        for f in frames(answered[at:at + length]):
            if f[0] != "TP":
                kinds.append((f[0][:6], f[1]) if f[0].startswith("STREAM") or "CLOSE" in f[0] or "STOP" in f[0] or "RESET" in f[0] else f[0])
        at += length
    print("glitches:", kinds)
finally:
    for p in (s, c):
        p.terminate()
        p.wait()
for name in ("figs", "figc"):
    for line in open(f"{W}/{name}.log"):
        if re.search(r'"(GET|POST)', line):
            print(name, re.sub(r"\d+\.\d+\.\d+\.\d+:\d+|\[\d\d/[^]]*\]| -?\d+/-?\d+/-?\d+/-?\d+/\+?-?\d+", "", line.strip()))
