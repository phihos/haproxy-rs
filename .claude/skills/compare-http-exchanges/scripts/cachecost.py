#!/usr/bin/env python3
"""What the cache costs at size. Release builds, a quiet machine, the binaries in turns. Needs h2load.

    cachecost.py KIND BINARY...     KIND: hits misses many full vary
    THREADS=4 (1: also the longest wait of a small request on the thread)  SECONDS=4
    NOCACHE=1: without the two rules, to tell what the proxy costs from what the cache does

hits: 40 connections on one object of 1 kB, 100 kB and 5 MB. misses: every request a new object. many: 100,000 objects
of 1 kB: filling, memory, `show cache`, hits spread over them. full: 100,000 names over a cache of 16 MB which replaces
all the time. vary: eight variants of 1000 names. The origin is a script, so a miss measures it too: compare the CPU.
"""
import asyncio, os, random, re, resource, shutil, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
THREADS = int(os.environ.get("THREADS", 4))
SECONDS = int(os.environ.get("SECONDS", 4))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def origin(port):
    """/SIZE/NAME is SIZE bytes which stay for ten minutes."""
    bodies = {}

    async def serve(reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                size = int(head.split(b" ", 2)[1].split(b"/")[1])
                body = bodies.setdefault(size, b"x" * size)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nCache-Control: max-age=600\r\n%s\r\n"
                             % (size, b"Vary: accept-encoding\r\n" if b"/v" in head[:40] else b""))
                writer.write(body)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", port, backlog=1000) as server:
        await server.serve_forever()


class Proxy:
    def __init__(self, binary, total, most):
        self.d = tempfile.mkdtemp(prefix="cache-cost-")
        self.port, self.ready, up = free_port(), free_port(), free_port()
        self.origin = subprocess.Popen([sys.executable, "-B", __file__, "origin", str(up)])
        open(f"{self.d}/cfg", "w").write(f"""global
 nbthread {THREADS}
 maxconn 2000
 stats socket {self.d}/sock level admin
 stats timeout 100s
defaults
 mode http
 timeout connect 5s
 timeout client 100s
 timeout server 100s
frontend ready
 bind 127.0.0.1:{self.ready}
 http-request return status 200
listen l
 bind 127.0.0.1:{self.port}
{"" if os.environ.get("NOCACHE") else " http-request cache-use c"}
{"" if os.environ.get("NOCACHE") else " http-response cache-store c"}
 server s 127.0.0.1:{up}
cache c
 total-max-size {total}
 max-object-size {most}
 max-age 600
 process-vary on
 max-secondary-entries 12
""")
        self.proc = subprocess.Popen([binary, "-db", "-f", f"{self.d}/cfg"], stdout=subprocess.DEVNULL,
                                     stderr=open(f"{self.d}/err", "wb"))
        self.probe = None
        for port in (self.ready, up):
            for _ in range(500):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.01)
        if self.proc.poll() is not None:
            sys.exit(open(f"{self.d}/err").read())
        if THREADS == 1:
            self.probe = subprocess.Popen([sys.executable, "-B", f"{HERE}/stall.py", "probe"], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, env=dict(os.environ, PORT=str(self.ready)))

    def cpu(self):
        f = open(f"/proc/{self.proc.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

    def rss(self):
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{self.proc.pid}/status").read())[1]) // 1024

    def wait(self):
        """The longest wait since the last call, in ms; `-` with several threads."""
        if not self.probe:
            return "-"
        self.probe.stdin.write(b"r\nm\n")
        self.probe.stdin.flush()
        return "%.1f" % float(self.probe.stdout.readline())

    def load(self, what, paths, connections=40, extra=(), requests=None):
        listing = f"{self.d}/urls"
        open(listing, "w").write("".join(f"http://127.0.0.1:{self.port}{p}\n" for p in paths))
        self.wait()
        before = self.cpu()
        how = ["-n", str(requests)] if requests else ["-D", str(SECONDS)]
        out = subprocess.run(["h2load", "--h1", "-t", "1", "-c", str(connections), *how, *extra, "-i", listing],
                             capture_output=True, text=True, timeout=200).stdout
        used = self.cpu() - before
        done = int(re.search(r"(\d+) done", out)[1])
        good = int(re.search(r"status codes: (\d+) 2xx", out)[1])
        rate = float(re.search(r"([\d.]+) req/s", out)[1])
        mean = re.search(r"time for request:\s+\S+\s+(\S+)\s+(\S+)", out)
        print(f"  {what:22} req/s {rate:8.0f}  cpu us/req {used / max(done, 1) * 1e6:7.1f}  longest {mean[1]:>8}  "
              f"wait ms {self.wait():>6}  rss MB {self.rss():5}" + ("" if good == done else f"  NOT 2xx {done - good}"),
              flush=True)

    def cli(self, what, command):
        self.wait()
        before, begin = self.cpu(), time.time()
        s = socket.socket(socket.AF_UNIX)
        s.connect(f"{self.d}/sock")
        s.sendall(command.encode() + b"\n")
        size = lines = 0
        while data := s.recv(1 << 18):
            size += len(data)
            lines += data.count(b"\n")
        s.close()
        print(f"  {what:22} took s {time.time() - begin:.2f}  cpu s {self.cpu() - before:.2f}  lines {lines}  "
              f"wait ms {self.wait()}", flush=True)

    def close(self):
        for p in (self.probe, self.proc, self.origin):
            if p:
                p.kill()
                p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def hits(binary):
    proxy = Proxy(binary, 64, 6_000_000)
    try:
        for size, connections in ((1000, 40), (100_000, 40), (5_000_000, 8)):
            proxy.load("prime", [f"/{size}/a"], 1, requests=1)
            time.sleep(0.2)
            proxy.load(f"hit {size}", [f"/{size}/a"], connections)
    finally:
        proxy.close()


def misses(binary):
    for size, total, most in ((1000, 256, 100_000), (100_000, 256, 200_000), (5_000_000, 64, 6_000_000)):
        proxy = Proxy(binary, total, most)
        try:
            count = {1000: 40000, 100_000: 2000, 5_000_000: 60}[size]
            proxy.load(f"miss {size}", [f"/{size}/{i}" for i in range(count)], 8, requests=count)
        finally:
            proxy.close()


def many(binary):
    proxy = Proxy(binary, 256, 100_000)
    try:
        paths = [f"/1000/{i}" for i in range(100_000)]
        proxy.load("fill 100000", paths, 8, requests=len(paths))
        proxy.load("hit over 100000", random.Random(1).sample(paths, len(paths)))
        proxy.cli("show cache", "show cache")
    finally:
        proxy.close()


def full(binary):
    proxy = Proxy(binary, 16, 100_000)
    try:
        rng = random.Random(1)
        proxy.load("fill", [f"/1000/{i}" for i in range(20000)], 8, requests=20000)
        proxy.load("replacing, 1 kB", [f"/1000/{rng.randrange(100_000)}" for _ in range(100_000)])
        proxy.load("replacing, mixed", [f"/{rng.choice([100, 1000, 1000, 30000])}/m{rng.randrange(20000)}"
                                        for _ in range(100_000)])
        proxy.cli("show cache", "show cache")
    finally:
        proxy.close()


def vary(binary):
    for encoding in ("gzip", "br", "identity", "gzip, br"):
        proxy = Proxy(binary, 64, 100_000)
        try:
            paths = [f"/1000/v{i}" for i in range(1000)]
            for e in ("gzip", "br", "identity", "gzip, br"):
                proxy.load("fill " + e, paths, 8, ("-H", f"accept-encoding: {e}"), len(paths))
            proxy.load("hit " + encoding, paths, 40, ("-H", f"accept-encoding: {encoding}"))
        finally:
            proxy.close()
        break


if sys.argv[1] == "origin":
    asyncio.run(origin(int(sys.argv[2])))
else:
    for binary in sys.argv[2:]:
        print(f"== {sys.argv[1]} {binary}", flush=True)
        globals()[sys.argv[1]](os.path.abspath(binary))
