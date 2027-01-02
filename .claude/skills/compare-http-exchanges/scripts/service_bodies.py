#!/usr/bin/env python3
"""service_bodies.py BINARY OUT.json [filter...]: every service which answers a request itself x how its body comes x
whether and when the next request follows, over HTTP/1.1; some 500 cases in 30 s. FLAVOR=plain|set (timeout client 1s,
or 5s with `set-timeout client 700ms`). Bodies are made of requests: a log line or a response for `inbody` means a piece
of a body was taken for one. Compare with service_bodies_cmp.py."""
import itertools, json, os, re, select, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

HERE = tempfile.mkdtemp(prefix="sbm-")
SERVICES = ["stats", "statspost", "return", "deny", "redirect", "prom", "lua", "luaread", "cache", "monitor", "errorfile", "nosrv"]
BODIES = ["none", "here", "later", "parts", "never", "half", "chunk", "chunklater", "trailers", "trailerslater",
          "big", "biglater", "expect", "expecthere", "chunkhalf", "chunkparts", "cut"]
NEXTS = ["same", "behind", "never"]

NEXT_PORT = itertools.count(10000 + int.from_bytes(os.urandom(4), "big") % 22000)

def port():
    """Below the ephemeral ports: a port the system chooses may be given to another proxy which runs beside."""
    while True:
        p = 10000 + (next(NEXT_PORT) - 10000) % 22000
        with socket.socket() as s:
            try: s.bind(("127.0.0.1", p))
            except OSError: continue
        return p

def origin():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(200)
    def handle(c):
        buf = b""
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    d = c.recv(65536)
                    if not d: return
                    buf += d
                buf = buf.split(b"\r\n\r\n", 1)[1]
                c.sendall(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: 2\r\n\r\nok")
        except OSError: pass
        finally: c.close()
    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]

LUA = '''
core.register_service("fixed", "http", function(a)
  a:set_status(200) a:add_header("content-length", "2") a:start_response() a:send("ok") end)
core.register_service("reads", "http", function(a)
  local b = a:receive()
  a:set_status(200) a:add_header("content-length", "2") a:start_response() a:send("ok") end)
'''

def config(ports, logport, srv, flavor):
    lua = HERE + "/s.lua"; open(lua, "w").write(LUA)
    err = HERE + "/403.http"; open(err, "wb").write(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 3\r\n\r\nno\n")
    tc = "1s" if flavor == "plain" else "5s"
    st = "" if flavor == "plain" else "    http-request set-timeout client 700ms\n"
    cfg = """global
    nbthread 1
    log 127.0.0.1:%d len 8192 local0
    lua-load %s
defaults
    mode http
    log global
    log-format "%%cp %%f %%HU %%ST %%tsc %%U %%B %%HM %%Ta"
    timeout client %s
    timeout server 2s
    timeout connect 1s
cache c
    total-max-size 4
    max-age 600
""" % (logport, lua, tc)
    rules = {
        "stats": "    stats enable\n    stats uri /\n",
        "statspost": "    stats enable\n    stats uri /\n    stats admin if TRUE\n",
        "return": "    http-request return status 200 content-type text/plain string ok\n",
        "deny": "    http-request deny\n",
        "redirect": "    http-request redirect location /x\n",
        "prom": "    http-request use-service prometheus-exporter\n",
        "lua": "    http-request use-service lua.fixed\n",
        "luaread": "    http-request use-service lua.reads\n",
        "cache": "    http-request cache-use c\n    http-response cache-store c\n    server s1 127.0.0.1:%d\n" % srv,
        "monitor": "    monitor-uri /\n",
        "errorfile": "    errorfile 403 %s\n    http-request deny\n" % err,
        "nosrv": "",
    }
    for name in SERVICES:
        r = rules[name]
        if name == "monitor":
            r = "    monitor-uri /mon\n"
        cfg += "listen li_%s\n    bind 127.0.0.1:%d\n%s%s" % (name, ports[name], st, r)
    return cfg

def body_of(cid, n):
    unit = b"GET /c%d-inbody HTTP/1.1\r\nHost: a\r\n\r\n" % cid
    return (unit * (n // len(unit) + 1))[:n]

def chunked(data, sizes, trailers=False):
    out, at = [], 0
    for n in sizes:
        out.append(b"%x\r\n%s\r\n" % (n, data[at:at + n])); at += n
    last = b"0\r\nX-T: 1\r\n\r\n" if trailers else b"0\r\n\r\n"
    return out, last

def steps(cid, service, body, nxt):
    """A list of (pause before, bytes)."""
    method = b"GET" if service in ("stats", "cache") else b"POST"
    path = b"/c%d" % cid
    if service == "monitor":
        path = b"/mon"
    head = b"%s %s HTTP/1.1\r\nHost: a\r\n" % (method, path)
    follow = b"GET /c%d-next HTTP/1.1\r\nHost: a\r\n\r\n" % cid
    data = body_of(cid, 100)
    big = body_of(cid, 40000)
    if service == "statspost":
        data = b"b=be&action=ready&s=x&" + body_of(cid, 78)
    cl = lambda d, e=b"": head + b"Content-Length: %d\r\n%s\r\n" % (len(d), e)
    te = head + b"Transfer-Encoding: chunked\r\n\r\n"
    chunks, last = chunked(data, [40, 60])
    tchunks, tlast = chunked(data, [40, 60], True)
    table = {
        "none": [(0, head + b"\r\n")],
        "here": [(0, cl(data) + data)],
        "later": [(0, cl(data)), (0.4, data)],
        "parts": [(0, cl(data) + data[:50]), (0.4, data[50:])],
        "never": [(0, cl(data))],
        "half": [(0, cl(data) + data[:50])],
        "cut": [(0, cl(data) + data[:50]), (0.3, "SHUT")],
        "chunk": [(0, te + b"".join(chunks) + last)],
        "chunklater": [(0, te), (0.4, b"".join(chunks) + last)],
        "trailers": [(0, te + b"".join(tchunks) + tlast)],
        "trailerslater": [(0, te + b"".join(tchunks)), (0.4, tlast)],
        "chunkhalf": [(0, te + chunks[0])],
        "chunkparts": [(0, te + chunks[0][:10]), (0.2, chunks[0][10:]), (0.2, chunks[1]), (0.2, last)],
        "big": [(0, cl(big) + big)],
        "biglater": [(0, cl(big)), (0.4, big[:20000]), (0.2, big[20000:])],
        "expect": [(0, cl(data, b"Expect: 100-continue\r\n")), (0.4, data)],
        "expecthere": [(0, cl(data, b"Expect: 100-continue\r\n") + data)],
    }
    s = list(table[body])
    if body in ("never", "half", "chunkhalf", "cut"):
        if nxt != "never": return None
    elif nxt == "same":
        d, b = s[-1]; s[-1] = (d, b + follow)
    elif nxt == "behind":
        s.append((0.4, follow))
    return s

def responses(data):
    out = []
    while data:
        head, sep, rest = data.partition(b"\r\n\r\n")
        if not sep: out.append("partial " + repr(data[:60])); break
        lines = head.split(b"\r\n")
        h = {l.split(b":", 1)[0].lower(): l.split(b":", 1)[1].strip() for l in lines[1:]}
        text = lines[0].decode("latin1")
        if b"connection" in h: text += " [%s]" % h[b"connection"].decode()
        if text.startswith("HTTP/1.1 100"):
            out.append(text); data = rest; continue
        if b"content-length" in h:
            n = int(h[b"content-length"]); data = rest[n:]
            if len(rest) < n: out.append(text + " short"); break
        elif h.get(b"transfer-encoding") == b"chunked":
            at, data = 0, None
            while True:
                end = rest.find(b"\r\n", at)
                if end < 0: break
                n = int(rest[at:end].split(b";")[0], 16)
                if n == 0:
                    data = rest[end + 4:]; break
                at = end + 2 + n + 2
            if data is None: out.append(text + " unended"); break
        else:
            text += " to-close"; data = b""
        out.append(text)
    return out

def client(p, plan, quiet, ports_of):
    c = socket.create_connection(("127.0.0.1", p), timeout=5)
    ports_of.append(c.getsockname()[1])
    got, ended, t0 = [], [None], time.monotonic()
    def read(until):
        while True:
            left = until - time.monotonic()
            if left <= 0 or ended[0]: return
            r, _, _ = select.select([c], [], [], left)
            if not r: return
            try: d = c.recv(65536)
            except ConnectionResetError:
                ended[0] = ("reset", time.monotonic() - t0); return
            if not d: ended[0] = ("eof", time.monotonic() - t0); return
            got.append(d)
    for pause, b in plan:
        if pause: read(time.monotonic() + pause)
        try:
            if b == "SHUT": c.shutdown(socket.SHUT_WR)
            else: c.sendall(b)
        except OSError: break
    read(time.monotonic() + quiet)
    c.close()
    end = "open" if not ended[0] else "%s@%.1f" % (ended[0][0], round(ended[0][1] * 2) / 2)
    return responses(b"".join(got)) + [end]

def main():
    binary, out = sys.argv[1], sys.argv[2]
    wanted = sys.argv[3:]
    flavor = os.environ.get("FLAVOR", "plain")
    ports = {n: port() for n in SERVICES}
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); u.settimeout(0.2)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    logs, stop = [], []
    def logger():
        while not stop:
            try: logs.append(u.recv(65536).decode("latin1"))
            except socket.timeout: pass
    threading.Thread(target=logger, daemon=True).start()
    cfg = HERE + "/h.cfg"
    open(cfg, "w").write(config(ports, u.getsockname()[1], origin(), flavor))
    proc = subprocess.Popen([binary, "-db", "-f", cfg], stdout=open(HERE + "/out", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(200):
            try: socket.create_connection(("127.0.0.1", ports["nosrv"]), timeout=1).close(); break
            except OSError:
                if proc.poll() is not None: sys.exit(open(HERE + "/out").read())
                time.sleep(0.02)
        cases, cid = [], 0
        for s in SERVICES:
            for b in BODIES:
                for n in NEXTS:
                    cid += 1
                    name = "%s %s %s" % (s, b, n)
                    plan = steps(cid, s, b, n)
                    if plan and (not wanted or any(w in name for w in wanted)):
                        cases.append((cid, name, s, plan))
        def one(case):
            cid, name, s, plan = case
            if s == "cache":
                client(ports[s], [(0, b"GET /c%d HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" % cid)], 2, [])
            mine = []
            got = client(ports[s], plan, 1.8, mine)
            marks[cid] = mine[0]
            return cid, name, got
        marks = {}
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
        mine = [l for l in logs if "]: %d li_%s " % (marks[cid], s) in l]
        for l in mine:
            f = l.split("]: ", 1)[1].split()[2:]
            if len(f) < 7: continue
            path, st, ts, up, down, meth, ta = f[:7]
            path = re.sub(r"c\d+", "c", path)
            if s in ("stats", "statspost", "prom"): down = "*"
            ta = str(round(int(ta.lstrip("+")) / 500) * 500)
            lines.append(" ".join([path, st, ts, up, down, meth, ta]))
        result[name] = got + sorted(lines)
    if not alive: result["CRASH"] = [open(HERE + "/out").read()[-2000:]]
    json.dump(result, open(out, "w"), indent=0)
    import shutil; shutil.rmtree(HERE)
if __name__ == "__main__":
    main()
