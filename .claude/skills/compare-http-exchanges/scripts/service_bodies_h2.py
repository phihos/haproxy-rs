#!/usr/bin/env python3
"""service_bodies_h2.py BINARY OUT.json [filter...]: service_bodies.py over HTTP/2, with a second stream in the same
write as the first's head, as its last part, or behind it. FLAVOR=plain|buffer (`option http-buffer-request`)."""
import json, os, re, select, socket, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import service_bodies as m  # noqa: E402
SERVICES = [s for s in m.SERVICES if s != "monitor"] + ["monitor"]
BODIES = ["none", "here", "later", "parts", "never", "half", "trailers", "trailerslater", "big", "biglater", "expect",
          "expecthere", "short", "shortlater", "long", "nocl", "emptyend", "rst", "rstlate", "shut"]
SECONDS = ["same", "first", "behind"]

def frame(t, flags, sid, p=b""):
    return len(p).to_bytes(3, "big") + bytes([t, flags]) + sid.to_bytes(4, "big") + p
def field(n, v):
    def s(b):
        if len(b) < 127: return bytes([len(b)]) + b
        n = len(b) - 127; out = b"\x7f"
        while n >= 128: out += bytes([n % 128 + 128]); n //= 128
        return out + bytes([n]) + b
    return b"\x00" + s(n) + s(v)
def head(sid, method, path, extra, es):
    b = field(b":method", method) + field(b":scheme", b"http") + field(b":path", path) + field(b":authority", b"a")
    for n, v in extra: b += field(n, v)
    return frame(1, 4 | es, sid, b)
def data(sid, p, es=0):
    return b"".join(frame(0, es if at + 16000 >= len(p) else 0, sid, p[at:at + 16000]) for at in range(0, max(len(p), 1), 16000))

def steps(cid, service, body, second):
    method = b"GET" if service in ("stats", "cache") else b"POST"
    path = b"/mon" if service == "monitor" else b"/c%d" % cid
    d = m.body_of(cid, 100); big = m.body_of(cid, 40000)
    if service == "statspost": d = b"b=be&action=ready&s=x&" + m.body_of(cid, 78)
    cl = lambda n: [(b"content-length", b"%d" % n)]
    h = lambda extra, es=0: head(1, method, path, extra, es)
    tr = frame(1, 5, 1, field(b"x-t", b"1"))
    ex = [(b"expect", b"100-continue")]
    table = {
        "none": [(0, h([], 1))],
        "here": [(0, h(cl(len(d))) + data(1, d, 1))],
        "later": [(0, h(cl(len(d)))), (0.4, data(1, d, 1))],
        "parts": [(0, h(cl(len(d))) + data(1, d[:50])), (0.4, data(1, d[50:], 1))],
        "never": [(0, h(cl(len(d))))],
        "half": [(0, h(cl(len(d))) + data(1, d[:50]))],
        "trailers": [(0, h(cl(len(d))) + data(1, d) + tr)],
        "trailerslater": [(0, h(cl(len(d))) + data(1, d)), (0.4, tr)],
        "big": [(0, h(cl(len(big))) + data(1, big, 1))],
        "biglater": [(0, h(cl(len(big)))), (0.4, data(1, big[:20000])), (0.2, data(1, big[20000:], 1))],
        "expect": [(0, h(cl(len(d)) + ex)), (0.4, data(1, d, 1))],
        "expecthere": [(0, h(cl(len(d)) + ex) + data(1, d, 1))],
        "short": [(0, h(cl(len(d))) + data(1, d[:50], 1))],
        "shortlater": [(0, h(cl(len(d)))), (0.4, data(1, d[:50], 1))],
        "long": [(0, h(cl(50))), (0.3, data(1, d, 1))],
        "nocl": [(0, h([]) + data(1, d[:50])), (0.4, data(1, d[50:], 1))],
        "emptyend": [(0, h(cl(len(d))) + data(1, d)), (0.4, data(1, b"", 1))],
        "rst": [(0, h(cl(len(d))) + data(1, d[:50])), (0.4, frame(3, 0, 1, (8).to_bytes(4, "big")))],
        "rstlate": [(0, h(cl(len(d))) + data(1, d[:50])), (1.3, frame(3, 0, 1, (8).to_bytes(4, "big")))],
        "shut": [(0, h(cl(len(d))) + data(1, d[:50])), (0.4, "SHUT")],
    }
    s = list(table[body])
    follow = head(3, b"GET", b"/mon" if service == "monitor" else b"/c%d-next" % cid, [], 1)
    pre = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
    if second == "same":
        delay, b = s[-1]
        if b == "SHUT": return None
        s[-1] = (delay, b + follow)
    elif second == "first":
        delay, b = s[0]; s[0] = (delay, b + follow)
    else:
        if body == "shut": return None
        s.append((0.4, follow))
    delay, b = s[0]; s[0] = (delay, pre + b)
    return s

def client(p, plan, quiet, ports_of):
    c = socket.create_connection(("127.0.0.1", p), timeout=5); ports_of.append(c.getsockname()[1])
    got, ended, t0, buf = [], [None], time.monotonic(), [b""]
    def read(until):
        while True:
            left = until - time.monotonic()
            if left <= 0 or ended[0]: return
            r, _, _ = select.select([c], [], [], left)
            if not r: return
            try: d = c.recv(65536)
            except ConnectionResetError: ended[0] = "reset"; return
            if not d: ended[0] = "eof@%.1f" % (round((time.monotonic() - t0) * 2) / 2); return
            buf[0] += d
            while len(buf[0]) >= 9:
                n = int.from_bytes(buf[0][:3], "big")
                if len(buf[0]) < 9 + n: break
                t, f, sid, body = buf[0][3], buf[0][4], int.from_bytes(buf[0][5:9], "big"), buf[0][9:9 + n]
                buf[0] = buf[0][9 + n:]
                if t == 4 and not f & 1:
                    try: c.sendall(frame(4, 1, 0))
                    except OSError: pass
                at = round((time.monotonic() - t0) * 2) / 2
                if t == 1: got.append((sid, "HEADERS %x %s @%.1f" % (f, body[:1].hex() if body[:1] != b"\x48" else body[:5].hex(), at)))
                elif t == 0:
                    if n:
                        try: c.sendall(frame(8, 0, 0, n.to_bytes(4, "big")) + frame(8, 0, sid, n.to_bytes(4, "big")))
                        except OSError: pass
                    if got and got[-1][0] == sid and got[-1][1].startswith("DATA 0"): got.pop()
                    got.append((sid, "DATA %x %d" % (f, n)))
                elif t == 3: got.append((sid, "RST %d @%.1f" % (int.from_bytes(body, "big"), at)))
                elif t == 7: got.append((0, "GOAWAY %d last %d @%.1f" % (int.from_bytes(body[4:8], "big"), int.from_bytes(body[:4], "big"), at)))
    for pause, b in plan:
        if pause: read(time.monotonic() + pause)
        try:
            if b == "SHUT": c.shutdown(socket.SHUT_WR)
            else: c.sendall(b)
        except OSError: break
    read(time.monotonic() + quiet)
    c.close()
    out = []
    for sid in (1, 3, 0):
        frames = [f for s, f in got if s == sid]
        merged, total = [], 0
        for f in frames:
            if f.startswith("DATA"):
                total += int(f.split()[2])
                if f.split()[1] == "1": merged.append("DATA end total %d" % total)
            else: merged.append(f)
        if total and not any(x.startswith("DATA end") for x in merged): merged.append("DATA open %d" % total)
        out.append("s%d: %s" % (sid, "; ".join(merged)))
    return out + [ended[0] or "open"]

def main():
    binary, out = sys.argv[1], sys.argv[2]; wanted = sys.argv[3:]
    flavor = os.environ.get("FLAVOR", "plain")
    ports = {n: m.port() for n in m.SERVICES}
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); u.settimeout(0.2)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    logs, stop = [], []
    def logger():
        while not stop:
            try: logs.append(u.recv(65536).decode("latin1"))
            except socket.timeout: pass
    threading.Thread(target=logger, daemon=True).start()
    cfg = m.HERE + "/h.cfg"
    text = m.config(ports, u.getsockname()[1], m.origin(), "plain" if flavor == "buffer" else flavor)
    text = re.sub(r"(bind 127.0.0.1:\d+)", r"\1 proto h2", text)
    if flavor == "buffer": text = text.replace("    mode http\n", "    mode http\n    option http-buffer-request\n")
    open(cfg, "w").write(text)
    proc = subprocess.Popen([binary, "-db", "-f", cfg], stdout=open(m.HERE + "/out", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(200):
            try: socket.create_connection(("127.0.0.1", ports["nosrv"]), timeout=1).close(); break
            except OSError:
                if proc.poll() is not None: sys.exit(open(m.HERE + "/out").read())
                time.sleep(0.02)
        cases, cid = [], 0
        for s in SERVICES:
            for b in BODIES:
                for n in SECONDS:
                    cid += 1
                    name = "%s %s %s" % (s, b, n)
                    plan = steps(cid, s, b, n)
                    if plan and (not wanted or any(w in name for w in wanted)): cases.append((cid, name, s, plan))
        marks = {}
        def one(case):
            cid, name, s, plan = case
            if s == "cache":
                client(ports[s], [(0, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + head(1, b"GET", b"/c%d" % cid, [], 1))], 1, [])
            mine = []
            got = client(ports[s], plan, 1.8, mine)
            marks[cid] = mine[0]
            return cid, name, got
        with ThreadPoolExecutor(int(os.environ.get("WORKERS", 40))) as pool:
            done = list(pool.map(one, cases))
        time.sleep(0.5)
        alive = proc.poll() is None
    finally:
        stop.append(1); proc.kill(); proc.wait()
    result = {}
    for cid, name, got in done:
        s = name.split()[0]
        lines = []
        for l in logs:
            if "]: %d li_%s " % (marks[cid], s) not in l: continue
            f = l.split("]: ", 1)[1].split()[2:]
            if len(f) < 7: continue
            path, st, ts, up, down, meth, ta = f[:7]
            path = re.sub(r"c\d+", "c", path)
            if s in ("stats", "statspost", "prom"): down = "*"
            ta = str(round(int(ta.lstrip("+")) / 500) * 500)
            lines.append(" ".join([path, st, ts, up, down, meth, ta]))
        result[name] = got + sorted(lines)
    if not alive: result["CRASH"] = [open(m.HERE + "/out").read()[-2000:]]
    json.dump(result, open(out, "w"), indent=0)
    import shutil; shutil.rmtree(m.HERE)
if __name__ == "__main__":
    main()
