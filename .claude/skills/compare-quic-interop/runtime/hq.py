#!/usr/bin/env python3
# `hq-interop`, HTTP/0.9 over QUIC, between two proxies: `hq.py CLIENT SERVER` (binaries, `ref` or `ours`).
# Requests with and without bodies go through CLIENT to SERVER to an origin; printed are what the client of the pair
# got, what the origin was asked and both logs. `tune.quic.interop` lets the bind line have the protocol.
from common import *
import threading

bins = {"ref": REF, "ours": OURS}
client, server = (bins.get(a, a) for a in sys.argv[1:3])
asked = []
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
    path = data.split()[1]
    asked.append(data.split(b"\r\n")[0])
    head = b"HTTP/1.1 200 OK\r\n"
    answers = {
        b"/big": head + b"content-length: 300000\r\n\r\n" + b"b" * 300000,
        b"/chunked": head + b"transfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n",
        b"/empty": head + b"content-length: 0\r\n\r\n",
        b"/404": b"HTTP/1.1 404 No\r\ncontent-length: 4\r\n\r\ngone",
        b"/cut": head + b"content-length: 100\r\n\r\nabc",
        b"/nothing": b"",
    }
    try:
        x.sendall(answers.get(path, head + b"content-length: 2\r\n\r\nok"))
        time.sleep(0.2)
    finally:
        x.close()


def serve():
    while True:
        x, _ = ls.accept()
        threading.Thread(target=one, args=(x,), daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
scfg = server_cfg(BASE, BASE + 1, "  expose-experimental-directives\n  tune.quic.interop fe", "", "").replace("alpn h3", "alpn hq-interop")
ccfg = client_cfg(BASE + 2, BASE, reuse="  http-reuse always").replace("alpn h3", "alpn hq-interop")
# `CHECK=1`: the server line has an HTTP check as well, whose request the origin sees.
if os.environ.get("CHECK"):
    ccfg = ccfg.replace("alpn hq-interop", "alpn hq-interop check inter 500").replace(
        "backend b\n", "backend b\n  option httpchk GET /chk\n")
s = start(server, scfg, "hqs")
c = start(client, ccfg, "hqc")
time.sleep(0.7)
try:
    cases = [("/a", "GET", b""), ("/big", "GET", b""), ("/chunked", "GET", b""), ("/empty", "GET", b""),
             ("/404", "GET", b""), ("/cut", "GET", b""), ("/nothing", "GET", b""), ("/q?x=1", "GET", b""),
             ("/post", "POST", b"hello"), ("/head", "HEAD", b""), ("http://a.example/abs", "GET", b""),
             ("/a", "GET", b"")]
    for path, method, body in cases:
        r = exchange(BASE + 2, req(path, method, body=body), timeout=4)
        headers, _, rest = r.partition(b"\r\n\r\n")
        print(method, path, headers.split(b"\r\n"), len(rest), rest[:16])
        time.sleep(0.3)
    out = []
    ts = [threading.Thread(target=lambda: out.append(exchange(BASE + 2, req("/big"), timeout=8))) for _ in range(150)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    print("150 at once:", sorted({(r[:15], len(r.partition(b"\r\n\r\n")[2])) for r in out}))
finally:
    for p in (s, c):
        p.terminate()
        p.wait()
print("origin", asked[:12])
if os.environ.get("CHECK"):
    print("checked", sum(1 for a in asked if b"/chk" in a) > 1)
for name in ("hqs", "hqc"):
    for line in open(f"{W}/{name}.log"):
        if re.search(r"(GET|POST|HEAD) |ALERT|WARNING|Server b/", line) and "/big" not in line and "/chk" not in line:
            line = re.sub(r"sid=\d+|Th=\d+|\d+\.\d+\.\d+\.\d+:\d+|\[\d\d/[^]]*\]| -?\d+/-?\d+/-?\d+/-?\d+/\+?-?\d+", "", line.strip())
            print(name, line.replace(client, "BIN").replace(server, "BIN"))
