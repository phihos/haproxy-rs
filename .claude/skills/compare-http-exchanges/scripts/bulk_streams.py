#!/usr/bin/env python3
"""CPU of a proxy per MB of bodies: HTTP/2 and HTTP/3 clients of an HTTP/1 server, and HTTP/1 clients of an HTTP/2 server.

    quiet.sh python3 -B bulk_streams.py ROUNDS NAME=BINARY...

CASES=kind-streams-threads,... picks: kinds h2up h2down h3up h3down h1up h1down (h1: HTTP/1 client, HTTP/2 server;
there `streams` doubles the connections) and h2tun (`CONNECT` tunnels of one HTTP/2 connection, upload, to a sink), MB the megabytes a case (1000; 300 for HTTP/3), SIZE the bytes of a body (1048576). The default is HTTP/2 and
HTTP/3 clients with 1 and 10 streams a connection, on 1 and 4 threads. TRACE=FILE: the proxy's system calls, counted
by `strace -c` (one case and one binary; the CPU figures are then worth nothing). The server is the reference (`mode haterm`); of
an HTTP/3 client the reference in front is the client (`server quic4@`) and h2load speaks HTTP/1 to it. A run which
loses requests is repeated (twice at most). Figures: ms of CPU of the proxy a MB (schedstat), its user and system time."""
import os, resource, socket, statistics, subprocess, sys, tempfile, time
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
rounds = int(sys.argv[1]); bins = dict(a.split("=", 1) for a in sys.argv[2:])
d = tempfile.mkdtemp(prefix="bulk-streams-")
base = 22000 + os.getpid() % 900 * 8
ORIGIN, H2, QUIC, GW, ORIGIN2, H1, TUN, SINK = range(base, base + 8)
certs = ROOT + "/crates/hap-tls/src/client/testdata"
open(d + "/s.pem", "w").write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
SIZE = int(os.environ.get("SIZE", str(1 << 20)))
open(d + "/body", "wb").write(os.urandom(SIZE))
DFLT = "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n"
open(d + "/origin.cfg", "w").write(f"global\n  nbthread 2\n  maxconn 4000\ndefaults\n  mode haterm\n  timeout client 30s\nfrontend f\n  bind 127.0.0.1:{ORIGIN}\nfrontend f2\n  bind 127.0.0.1:{ORIGIN2} proto h2\n")
for n in (1, 4):
    open(d + f"/proxy{n}.cfg", "w").write(f"global\n  nbthread {n}\n  limited-quic\n  maxconn 4000\n{DFLT}listen l\n  bind 127.0.0.1:{H2} proto h2\n"
        f"  bind quic4@127.0.0.1:{QUIC} ssl crt {d}/s.pem alpn h3\n  server s 127.0.0.1:{ORIGIN}\nlisten l1\n  bind 127.0.0.1:{H1}\n  server s 127.0.0.1:{ORIGIN2} proto h2\n"
        f"listen t\n  bind 127.0.0.1:{TUN} proto h2\n  server s 127.0.0.1:{SINK}\n")
open(d + "/gw.cfg", "w").write(f"global\n  nbthread 2\n  limited-quic\n  expose-experimental-directives\n  maxconn 4000\n{DFLT}listen g\n  bind 127.0.0.1:{GW}\n"
    f"  http-reuse never\n  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 sni str(a.example)\n")
def start(binary, cfg, cpus):
    trace = os.environ.get("TRACE")
    trace = ["strace", "-f", "-c", "-o", trace] if trace and cfg.startswith("proxy") else []
    return subprocess.Popen(trace + ["taskset", "-c", cpus, binary, "-db", "-f", f"{d}/{cfg}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def cpu(p):
    total = sum(int(open(f"/proc/{p.pid}/task/{t}/schedstat").read().split()[0]) for t in os.listdir(f"/proc/{p.pid}/task")) / 1e6
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    tick = 1000 / os.sysconf("SC_CLK_TCK")
    return total, int(f[11]) * tick, int(f[12]) * tick
def load(kind, m, n):
    if kind == "h2tun": return tunnels(m, n)
    h3 = kind.startswith("h3")
    cmd = ["taskset", "-c", "2,3", "h2load", "-t2", f"-c{2 * m if h3 else 2}", f"-n{n}"]
    h1s = kind.startswith("h1")
    if h1s: cmd = cmd[:4] + ["-t2", f"-c{2 * m}", f"-n{n}", "--h1"]
    elif h3: cmd += ["--h1"]
    else: cmd += [f"-m{m}"]
    if kind.endswith("up"): cmd += ["-d", d + "/body", f"http://127.0.0.1:{GW if h3 else H1 if h1s else H2}/"]
    else: cmd += [f"http://127.0.0.1:{GW if h3 else H1 if h1s else H2}/?s={SIZE}"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=25).stdout
    assert f"{n} succeeded" in out, (kind, current[0], out[-700:])
SINK_SERVER = """
import socket, sys, threading
l = socket.create_server(("127.0.0.1", int(sys.argv[1])))
def one(c):
    head, room = b"", bytearray(1 << 20)
    while b"\\r\\n\\r\\n" not in head:
        got = c.recv(4096)
        if not got: return
        head += got
    c.sendall(b"HTTP/1.1 200 OK\\r\\n\\r\\n")
    while c.recv_into(room): pass
    c.close()
while True: threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
"""
def tunnels(m, mb):
    """`m` tunnels of one HTTP/2 connection which send `mb` MB between them."""
    frame = lambda t, f, sid, p: len(p).to_bytes(3, "big") + bytes([t, f]) + sid.to_bytes(4, "big") + p
    lit = lambda n, v: bytes([0, len(n)]) + n + bytes([len(v)]) + v
    c = socket.create_connection(("127.0.0.1", TUN)); c.settimeout(20)
    head = lit(b":method", b"CONNECT") + lit(b":authority", b"a:80")
    ids = [1 + 2 * i for i in range(m)]
    c.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + b"".join(frame(1, 4, i, head) for i in ids))
    window, conn, left, open_, got = {i: 65535 for i in ids}, 65535, {i: (mb << 20) // m for i in ids}, set(), b""
    ended = set()
    while len(ended) < m:
        out = []
        for i in ids:
            while i in open_ and left[i] and min(window[i], conn) > 0:
                n = min(16384, left[i], window[i], conn)
                left[i] -= n; window[i] -= n; conn -= n
                out.append(frame(0, 0 if left[i] else 1, i, bytes(n)))
        if out: c.sendall(b"".join(out))
        more = c.recv(1 << 16); assert more, "the proxy closed"; got += more
        while len(got) >= 9 and len(got) >= 9 + int.from_bytes(got[:3], "big"):
            n, t, flags, sid = int.from_bytes(got[:3], "big"), got[3], got[4], int.from_bytes(got[5:9], "big")
            p, got = got[9:9 + n], got[9 + n:]
            if t == 8:
                if sid: window[sid] += int.from_bytes(p, "big")
                else: conn += int.from_bytes(p, "big")
            elif t == 1: open_.add(sid)
            elif t == 4 and not flags & 1:
                for at in range(0, n, 6):
                    if p[at:at + 2] == b"\x00\x04":
                        for i in ids: window[i] += int.from_bytes(p[at + 2:at + 6], "big") - 65535
                c.sendall(frame(4, 1, 0, b""))
            elif t in (3, 7): raise AssertionError(("reset", t, p))
            if t in (0, 1) and flags & 1: ended.add(sid)
    c.close()
current = [""]
cases = os.environ.get("CASES")
cases = cases.split(",") if cases else [f"{k}-{m}-{t}" for t in (1, 4) for k in ("h2up", "h2down", "h3up", "h3down") for m in (1, 10)]
origin = start(REF, "origin.cfg", "1")
sink = subprocess.Popen(["taskset", "-c", "1", sys.executable, "-c", SINK_SERVER, str(SINK)])
res = {}
try:
    for r in range(rounds):
        for case in cases:
            kind, m, t = case.split("-"); m, t = int(m), int(t)
            total = int(os.environ.get("MB", "300" if kind.startswith("h3") else "1000"))
            for name, binary in bins.items():
                current[0] = name
                for attempt in range(3):
                    p = start(binary, f"proxy{t}.cfg", "0" if t == 1 else "0-3")
                    time.sleep(0.4)
                    gw = start(REF, "gw.cfg", "1") if kind.startswith("h3") else None
                    try:
                        time.sleep(0.6 if gw else 0.1)
                        load(kind, m, 1 if kind == "h2tun" else 100)
                        a = cpu(p); w = time.time()
                        # A tunnel is loaded by the megabyte, the rest by the request of one MB.
                        load(kind, m, total if kind == "h2tun" else total * (1 << 20) // SIZE)
                        b = cpu(p); w = time.time() - w
                        res.setdefault((case, name), []).append(tuple((y - x) / total for x, y in zip(a, b)) + (total / w / 1000,))
                        break
                    except (AssertionError, subprocess.TimeoutExpired) as e:
                        print("retry", case, name, str(e)[:80], flush=True)
                    finally:
                        for q in (p, gw):
                            if q:
                                # Killed itself, strace would leave the proxy running.
                                subprocess.run(["pkill", "-P", str(q.pid)]) if os.environ.get("TRACE") else q.kill()
                                q.wait()
            print(r, case, " ".join("%s %.3f u%.3f %.2fGB/s" % (n, res[case, n][-1][0], res[case, n][-1][1], res[case, n][-1][3]) for n in bins if (case, n) in res), flush=True)
finally:
    origin.kill(); origin.wait(); sink.kill(); sink.wait()
print("\nmedian, ms of CPU a MB (user, system)")
for case in cases:
    print(f"{case:14}", "   ".join("%s %.3f (%.3f, %.3f)" % ((n,) + tuple(statistics.median(x[i] for x in res[case, n]) for i in range(3))) if (case, n) in res else n + " failed" for n in bins))
