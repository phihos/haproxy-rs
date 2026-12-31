#!/usr/bin/env python3
"""What requests wait for while a large stick table grows and is walked and cleared over the CLI.

table_stalls.py BINARY ENTRIES NBTHREAD

Four processes send `track-sc0` requests at 2000 a second in all, one in five with a new key.  Latency counts from
the time a request was due, so a stall is not hidden behind the requests which it kept from being sent.  A line for
each phase: how long the command took and p50, p99.9 and max of the requests meanwhile.  SKIP="clear,filtered"
leaves phases out.  With nbthread 1 a command which does not give way (`clear table`, a filter which lets nothing
through) stalls every request for as long as it takes, in C too.  Run under quiet.sh, the binaries in turns.
"""
import multiprocessing, os, random, shutil, socket, subprocess, sys, tempfile, time

from cost import free_port

RATE, GENS = 2000, 4


class Proxy:
    def __init__(self, binary, body, threads):
        self.d = tempfile.mkdtemp(prefix="table-stalls-")
        self.port = free_port()
        open(f"{self.d}/c.cfg", "w").write(
            f"global\n stats socket {self.d}/s level admin\n stats timeout 100s\n nbthread {threads}\n maxconn 2000\n"
            "defaults\n mode http\n timeout connect 5s\n timeout client 60s\n timeout server 60s\n"
            + body.replace("PORT", str(self.port)))
        self.p = subprocess.Popen([os.path.abspath(binary), "-db", "-f", f"{self.d}/c.cfg"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(500):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                time.sleep(0.01)
        self.p.kill()
        sys.exit("no start")

    def close(self):
        self.p.kill()
        self.p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def request(s, buffer, head):
    s.sendall(head)
    while b"\r\n\r\n" not in buffer:
        x = s.recv(65536)
        if not x:
            raise OSError("closed")
        buffer += x
    return None, buffer.split(b"\r\n\r\n", 1)[1]


def ip(i):
    v = (i * 0x9E3779B1) & 0xffffffff
    return b"%d.%d.%d.%d" % (v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255)

def generate(port, gen, entries, stop, out):
    r = random.Random(gen)
    s = socket.create_connection(("127.0.0.1", port), 60)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    step, due, new, samples, buf = GENS / RATE, time.monotonic() + gen / RATE, entries + 1 + gen, [], b""
    while not stop.is_set():
        now = time.monotonic()
        if now < due:
            time.sleep(due - now)
        if r.random() < 0.2:
            i, new = new, new + GENS
        else:
            i = r.randrange(entries)
        _, buf = request(s, buf, b"GET / HTTP/1.1\r\nHost: a\r\nx-ip: %s\r\n\r\n" % ip(i))
        samples.append((due, time.monotonic() - due))
        due += step
    out.put(samples)

def drain(px, command):
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{px.d}/s")
    s.sendall(command + b"\n")
    size = 0
    while x := s.recv(1 << 20):
        size += len(x)
    s.close()
    return size

def feed(px, first, count):
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{px.d}/s")
    s.sendall(b"prompt i\n")
    for start in range(first, first + count, 500):
        lines = b"".join(b"set table f key %s data.gpc0 %d\n" % (ip(i), i % 100) for i in range(start, min(start + 500, first + count)))
        s.sendall(lines)
        got = 0
        n = lines.count(b"\n")
        while got < n:
            got += s.recv(1 << 18).count(b"\n")
    s.sendall(b"quit\n")
    while s.recv(1 << 18):
        pass
    s.close()

binary, entries, threads = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
px = Proxy(binary, f"frontend f\n bind 127.0.0.1:PORT\n stick-table type ip size {2 * entries} expire 30m store gpc0\n"
                   " http-request track-sc0 hdr_ip(x-ip)\n http-request return status 200\n", threads)
try:
    ctx = multiprocessing.get_context("fork")
    stop, out = ctx.Event(), ctx.Queue()
    gens = [ctx.Process(target=generate, args=(px.port, g, entries, stop, out), daemon=True) for g in range(GENS)]
    [g.start() for g in gens]
    phases = []
    def phase(name, what):
        if name in os.environ.get("SKIP", "").split(","):
            return
        time.sleep(0.5)
        begin = time.monotonic()
        what()
        end = time.monotonic()
        time.sleep(0.3)
        phases.append((name, begin, time.monotonic(), end - begin))
    phase("grow", lambda: feed(px, 0, entries))
    phase("idle", lambda: time.sleep(5))
    phase("first show", lambda: drain(px, b"show table f"))
    feed(px, entries * 3, 10000)
    phase("show +10k", lambda: drain(px, b"show table f data.gpc0 gt 1000000"))
    phase("filtered", lambda: drain(px, b"show table f data.gpc0 gt 98"))
    phase("clear", lambda: drain(px, b"clear table f"))
    stop.set()
    if px.p.poll() is not None:
        sys.exit(f"the proxy ended: {px.p.poll()}")
    samples = []
    for _ in gens:
        samples += out.get(timeout=30)
    name = os.path.basename(os.path.dirname(os.path.abspath(binary)))
    for what, begin, end, took in phases:
        w = sorted(l for due, l in samples if begin <= due < end) or [0]
        print(f"{name:4} {entries//1000}k nb{threads} {what:11} took {took:6.2f}s  p50 {w[len(w)//2]*1000:6.2f} p99.9 {w[int((len(w)-1)*0.999)]*1000:8.2f} max {w[-1]*1000:8.2f} ms  n {len(w)}", flush=True)
finally:
    px.close()
