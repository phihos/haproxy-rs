#!/usr/bin/env python3
"""What the cache costs at size. Release builds, a quiet machine, the binaries in turns. Needs h2load.

    cachecost.py KIND BINARY...     KIND: hits misses many full store vary footprint
    THREADS=4 (1: also the longest wait of a small request on the thread)  SECONDS=4
    CALLGRIND=PREFIX: under callgrind (use a `-n` kind: full, many, store, vary), with a dump of each load;
`icount.py sum PREFIX.LOAD N self|diff|callees` reads it. VALGRIND adds options (--separate-threads=no).
SAMPLE=LABEL: where the CPU of the loads so labelled goes, kernel included (compare-quic-interop's sample.py).
NOCACHE=1: without the two rules, to tell what the proxy costs from what the cache does

The origin is the reference (PYORIGIN=1: a script, as older figures had it).
hits: 40 connections on one object of 1 kB, 100 kB and 5 MB. misses: every request a new object. many: 100,000 objects
of 1 kB: filling, memory, `show cache`, hits spread over them. full: 100,000 names over a cache of 16 MB which replaces
all the time. vary: eight variants of 1000 names. """
import asyncio, os, random, re, resource, shutil, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
THREADS = int(os.environ.get("THREADS", 4))
SECONDS = int(os.environ.get("SECONDS", 4))
SCALE = int(os.environ.get("SCALE", 1))  # fewer names and requests in full, many and store, for callgrind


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


REFERENCE = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
SIZES = (100, 1000, 30000, 100_000, 5_000_000)


def origin_of(directory, port):
    """The reference as the origin, or with PYORIGIN=1 the script, which every request waits for."""
    if os.environ.get("PYORIGIN"):
        return subprocess.Popen([sys.executable, "-B", __file__, "origin", str(port)])
    rules = ""
    for size in SIZES:
        open(f"{directory}/b{size}", "wb").write(b"x" * size)
        for vary, extra in (("", ""), ("v", " hdr vary accept-encoding")):
            rules += (f" http-request return status 200 hdr cache-control max-age=600{extra} content-type text/plain "
                      f"file {directory}/b{size} if {{ path_beg /{size}/{vary} }}\n")
    open(f"{directory}/origin.cfg", "w").write(f"""global
 nbthread 2
 maxconn 2000
 tune.bufsize {max(SIZES) + 16384}
defaults
 mode http
 timeout client 100s
frontend o
 bind 127.0.0.1:{port}
{rules}""")
    return subprocess.Popen([REFERENCE, "-db", "-f", f"{directory}/origin.cfg"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


class Proxy:
    def __init__(self, binary, total, most):
        self.d = tempfile.mkdtemp(prefix="cache-cost-")
        self.port, self.ready, up = free_port(), free_port(), free_port()
        self.origin = origin_of(self.d, up)
        self.dumps = os.environ.get("CALLGRIND")
        open(f"{self.d}/cfg", "w").write(f"""global
 nbthread {THREADS}
 maxconn 500
{" chroot /" if self.dumps else ""}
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
        under = ["valgrind", "--tool=callgrind", f"--callgrind-out-file={self.d}/cg", f"--vgdb-prefix={self.d}/vgdb",
                 *os.environ.get("VALGRIND", "").split()] if self.dumps else []
        self.proc = subprocess.Popen([*under, binary, "-db", "-f", f"{self.d}/cfg"], stdout=subprocess.DEVNULL,
                                     stderr=open(f"{self.d}/err", "wb"))
        self.probe = None
        for port in (self.ready, up):
            for _ in range(3000):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.01)
        if self.proc.poll() is not None:
            sys.exit(open(f"{self.d}/err").read())
        if THREADS == 1 and not self.dumps:
            self.probe = subprocess.Popen([sys.executable, "-B", f"{HERE}/stall.py", "probe"], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, env=dict(os.environ, PORT=str(self.ready)))

    def cpu(self):
        f = open(f"/proc/{self.proc.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

    def faults(self):
        f = open(f"/proc/{self.proc.pid}/stat").read().rsplit(")", 1)[1].split()
        return int(f[7])

    def kb(self):
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{self.proc.pid}/status").read())[1])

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
        # h2load has every client begin at the top of its list: eight clients would ask for the same name at once and
        # all but one be hits. So each connection is an h2load of its own with its own part of the names.
        parts = connections if len(paths) >= connections else 1
        for i in range(parts):
            open(f"{self.d}/urls{i}", "w").write("".join(f"http://127.0.0.1:{self.port}{p}\n" for p in paths[i::parts]))
        self.wait()
        # CALLGRIND=PREFIX: each load but the priming one leaves PREFIX.LOAD.
        counted = self.dumps and what != "prime"
        if counted:
            self.control("-z")
        before, faulted = self.cpu(), self.faults()
        running = []
        for i in range(parts):
            how = ["-n", str(len(paths[i::parts]) if requests == len(paths) else requests // parts)] if requests else \
                  ["-D", str(SECONDS)]
            running.append(subprocess.Popen(["h2load", "--h1", "-t", "1", "-c", str(connections // parts), *how, *extra,
                                             "-i", f"{self.d}/urls{i}"], stdout=subprocess.PIPE, text=True))
        sampler = None
        if os.environ.get("SAMPLE") and what.startswith(os.environ["SAMPLE"]):
            sampler = subprocess.Popen([sys.executable, "-B", f"{HERE}/../../compare-quic-interop/runtime/sample.py",
                                        str(self.proc.pid), "3", "45"], stdout=subprocess.PIPE, text=True)
        outs = [p.communicate(timeout=200)[0] for p in running]
        if sampler:
            print(sampler.communicate()[0], flush=True)
        used, faulted = self.cpu() - before, self.faults() - faulted
        done = sum(int(re.search(r"(\d+) done", out)[1]) for out in outs)
        if counted:
            self.dump(what, done)
        good = sum(int(re.search(r"status codes: (\d+) 2xx", out)[1]) for out in outs)
        rate = sum(float(re.search(r"([\d.]+) req/s", out)[1]) for out in outs)
        worst = lambda out: re.search(r"time for request:\s+\S+\s+(\S+)\s+(\S+)", out)
        seconds = lambda text: float(text.rstrip("ums")) * {"us": 1e-6, "ms": 1e-3}.get(text[-2:], 1)
        mean = max((worst(out) for out in outs), key=lambda m: seconds(m[1]))
        print(f"  {what:22} req/s {rate:8.0f}  cpu us/req {used / max(done, 1) * 1e6:7.1f}  longest {mean[1]:>8}  "
              f"wait ms {self.wait():>6}  faults/req {faulted / max(done, 1):5.1f}  rss MB {self.rss():5}" + ("" if good == done else f"  NOT 2xx {done - good}"),
              flush=True)

    def control(self, *arguments):
        subprocess.run(["callgrind_control", f"--vgdb-prefix={self.d}/vgdb", *arguments, str(self.proc.pid)],
                       capture_output=True, timeout=60, check=True)

    def dump(self, what, done):
        self.control("-d")
        time.sleep(1)
        out = f"{self.dumps}.{what.replace(' ', '_').replace(',', '')}"
        shutil.copy(sorted(__import__("glob").glob(f"{self.d}/cg.*"))[-1], out)
        total = int(re.search(r"^summary: (\d+)", open(out).read(), re.M)[1])
        print(f"  {what:22} instr/req {total // max(done, 1)}  requests {done}  ({out})", flush=True)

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
        paths = [f"/1000/{i}" for i in range(100_000 // SCALE)]
        proxy.load("fill 100000", paths, 8, requests=len(paths))
        proxy.load("hit over 100000", random.Random(1).sample(paths, len(paths)))
        proxy.cli("show cache", "show cache")
    finally:
        proxy.close()


def full(binary):
    proxy = Proxy(binary, 16, 100_000)
    try:
        rng = random.Random(1)
        proxy.load("fill", [f"/1000/{i}" for i in range(20000 // SCALE)], 8, requests=20000 // SCALE)
        proxy.load("replacing, 1 kB", [f"/1000/{rng.randrange(100_000)}" for _ in range(100_000 // SCALE)])
        proxy.load("replacing, mixed", [f"/{rng.choice([100, 1000, 1000, 30000])}/m{rng.randrange(20000)}"
                                        for _ in range(100_000 // SCALE)])
        proxy.cli("show cache", "show cache")
    finally:
        proxy.close()


def store(binary):
    """Point 1: every request stores 100 kB in a full 16 MB cache."""
    proxy = Proxy(binary, 16, 200_000)
    try:
        proxy.load("prime", [f"/100000/p{i}" for i in range(400)], 8, requests=400)
        for turn in range(2):
            proxy.load("store 100 kB, full", [f"/100000/{turn}-{i}" for i in range(20000)], 8, requests=20000)
    finally:
        proxy.close()


def footprint(binary):
    """Memory of a full cache of 64 MB: at the start, filled with small and with large objects, and after churn."""
    for size, most in ((1000, 100_000), (100_000, 200_000)):
        proxy = Proxy(binary, 64, most)
        try:
            count = 64 * 1024 * 1024 // (size + 1024) * 2
            print(f"  {size}: rss kB at start {proxy.kb()}", flush=True)
            for turn in range(3):
                proxy.load(f"fill {size}", [f"/{size}/{turn}-{i}" for i in range(count)], 8, requests=count)
                print(f"  {size}: rss kB full, turn {turn}: {proxy.kb()}", flush=True)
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
