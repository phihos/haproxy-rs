#!/usr/bin/env python3
"""Servers which change state under traffic: SRV records and addresses which change several times a second,
`set server` and `set weight` commands at random, 60 keep-alive clients, four threads.

    churn.py BINARY SECONDS ALGORITHM

Prints the proxy's VmRSS at the start and after each quarter, its descriptors, what clients got (no TIMEOUT and no
closed connection is expected) and what is left of streams and queues. The share of 503s depends on how fast the
clients are and says nothing between two binaries; memory, crashes and hangs do."""
import os, sys, time, tempfile, shutil, socket, threading, random, select, resource, collections
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
threading.stack_size(1 << 17)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns
from run import Proxy, free_port
secs = float(sys.argv[2]); algo = sys.argv[3]
ls = socket.socket(); ls.bind(("0.0.0.0", 0)); ls.listen(512); sport = ls.getsockname()[1]
def serve(c):
    b = b""
    try:
        while True:
            while b"\r\n\r\n" not in b:
                m = c.recv(4096)
                if not m: return
                b += m
            b = b.split(b"\r\n\r\n", 1)[1]
            time.sleep(random.choice([0, 0, 0, 0.005, 0.02]))
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except OSError: pass
    finally: c.close()
def acc():
    while True:
        threading.Thread(target=serve, args=(ls.accept()[0],), daemon=True).start()
threading.Thread(target=acc, daemon=True).start()
rng = random.Random(1)
def answer(q, tcp, times):
    g = int(time.time() * 4)
    r = random.Random(g)
    if q.kind == dns.SRV:
        names = r.sample(range(30), r.randrange(0, 20))
        return [(0, dns.reply(q, [dns.srv(q.name, "t%d.test" % i, sport, weight=r.choice([1, 256, 512])) for i in names]))]
    if q.kind != dns.A: return [(0, dns.reply(q))]
    r = random.Random(q.name + str(g // 3))
    if r.random() < 0.2: return [(0, dns.reply(q, rcode=3))]
    return [(0, dns.reply(q, [dns.a(q.name, "127.0.0.%d" % (1 + r.randrange(20)))]))]
server = dns.Server(answer)
front = free_port()
d = tempfile.mkdtemp(prefix="rd-churn-")
cfg = f"""global
    stats socket @cli@ level admin
    maxconn 2000
    nbthread 4
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
    timeout queue 500ms
    retries 2
    option redispatch
resolvers r
    nameserver n 127.0.0.1:{server.port}
    hold valid 50ms
    hold nx 50ms
    hold obsolete 0
    timeout resolve 50ms
    timeout retry 50ms
    accepted_payload_size 4000
frontend f
    bind 127.0.0.1:{front}
    default_backend be
backend be
    balance {algo}
    cookie SRV insert indirect dynamic
    dynamic-cookie-key k
    default-server resolvers r resolve-prefer ipv4 maxconn 2 slowstart 2s init-addr none check inter 200ms
    server-template s 20 _x._tcp.test
    server a a.test:{sport}
    server b b.test:{sport}
    server c 127.0.0.1:{sport} backup
"""
p = Proxy(sys.argv[1], d, cfg)
def rss():
    return int([l for l in open("/proc/%d/status" % p.process.pid) if l.startswith("VmRSS")][0].split()[1])
end = time.time() + secs
codes = collections.Counter()
def client():
    c = None
    while time.time() < end:
        try:
            if c is None: c = socket.create_connection(("127.0.0.1", front), timeout=8)
            c.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            got = b""
            while b"\r\n\r\n" not in got:
                m = c.recv(4096)
                if not m: raise OSError("closed")
                got += m
            head, body = got.split(b"\r\n\r\n", 1)
            n = int([l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0].split()[1])
            while len(body) < n: body += c.recv(4096)
            codes[head.split()[1].decode()] += 1
            if random.random() < 0.1: c.close(); c = None
        except socket.timeout:
            codes["TIMEOUT"] += 1; c = None
        except OSError as e:
            codes[type(e).__name__] += 1; c = None
def churn():
    names = ["a", "b", "c"] + ["s%d" % i for i in range(1, 21)]
    while time.time() < end:
        n = random.choice(names)
        cmd = random.choice(["state maint", "state ready", "state ready", "state drain", "health down", "health up", "health up", "health stopping", "weight 0", "weight 10"])
        p.cli(f"set weight be/{n} {cmd.split()[1]}" if cmd.startswith("weight") else f"set server be/{n} {cmd}")
        if random.random() < 0.05: p.cli("show stat"); p.cli("show servers state be")
        time.sleep(0.01)
time.sleep(0.5); r0 = rss()
ts = [threading.Thread(target=client) for _ in range(60)] + [threading.Thread(target=churn)]
for t in ts: t.start()
marks = []
for i in range(4):
    time.sleep(secs / 4); marks.append(rss())
for t in ts: t.join(12)
time.sleep(1.5)
info = [l for l in p.cli("show info").split("\n") if l.startswith(("CurrConns", "Tasks"))]
stat = [l.split(",") for l in p.cli("show stat").splitlines() if l.startswith("be,BACKEND")]
print("rss", r0, marks, "fds", len(os.listdir("/proc/%d/fd" % p.process.pid)), "alive", p.process.poll() is None)
print(dict(codes), info, "scur", stat[0][4] if stat else None, "qcur", stat[0][2] if stat else None)
errs = [l for l in p.errors().splitlines() if "panic" in l.lower() or "BUG" in l]
print(errs[:5])
p.stop(); server.stopped = True; shutil.rmtree(d)
