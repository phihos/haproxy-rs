#!/usr/bin/env python3
"""What name resolution costs at size. Release builds, a quiet machine, the binaries in turns. `doresolve` needs h2load.

    cost.py KIND BINARY...     KIND: names srv doresolve
    THREADS=1  SERVERS=5000  SECONDS=8

names: servers with a name each, TTLs of a second: time until all have an address, CPU and memory while the names are
asked again, the longest wait of a small request on the thread, `show servers state`; then the name server answers late,
then not at all. srv: a server-template of 1000 filled from SRV records which change. doresolve: each request resolves
the name in its Host header, from a few names and from many.
"""
import os, re, resource, select, shutil, socket, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from dns import A, SRV, Query, a, reply, srv  # noqa: E402

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
STALL = os.path.join(HERE, "../compare-http-exchanges/scripts/stall.py")
THREADS = int(os.environ.get("THREADS", 1))
SERVERS = int(os.environ.get("SERVERS", 5000))
SECONDS = int(os.environ.get("SECONDS", 8))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Names(threading.Thread):
    """The name server, in one thread so that it keeps up: `mode` is ok, late or mute."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.mode, self.asked, self.generation = "ok", 0, 0
        self.late = []
        self.start()

    def answer(self, q):
        if q.kind == SRV:
            g = self.generation
            targets = [("t%d.test" % i, i) for i in range(g % 7, 1000 + g % 7)]
            return reply(q, [srv(q.name, name, 80) for name, _ in targets],
                         additional=[a(name, "127.%d.%d.%d" % (1, i // 200, 1 + i % 200)) for name, i in targets])
        if q.kind == A:
            n = re.search(r"\d+", q.name)
            n = int(n[0]) if n else 0
            return reply(q, [a(q.name, "127.%d.%d.%d" % (1 + n // 40000, n // 200 % 200, 1 + n % 200))])
        return reply(q, [])

    def run(self):
        self.sock.settimeout(0.01)
        while True:
            while self.late and self.late[0][0] <= time.time():
                _, data, peer = self.late.pop(0)
                self.sock.sendto(data, peer)
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            self.asked += 1
            if self.mode == "mute":
                continue
            out = self.answer(Query(data))
            if self.mode == "late":
                self.late.append((time.time() + 1.5, out, peer))
            else:
                self.sock.sendto(out, peer)


class Proxy:
    def __init__(self, binary, backend, names, payload=512, hold="1s", front=""):
        self.d = tempfile.mkdtemp(prefix="resolvers-cost-")
        self.port, self.ready = free_port(), free_port()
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
resolvers dns
 nameserver ns 127.0.0.1:{names.port}
 accepted_payload_size {payload}
 resolve_retries 3
 timeout resolve 1s
 timeout retry 1s
 hold valid {hold}
frontend ready
 bind 127.0.0.1:{self.ready}
 http-request return status 200
frontend f
 bind 127.0.0.1:{self.port}
{front} default_backend be
backend be
{backend}""")
        self.proc = subprocess.Popen([binary, "-db", "-f", f"{self.d}/cfg"], stdout=subprocess.DEVNULL,
                                     stderr=open(f"{self.d}/err", "wb"))
        self.probe = None
        for _ in range(2000):
            try:
                socket.create_connection(("127.0.0.1", self.ready), 1).close()
                break
            except OSError:
                if self.proc.poll() is not None:
                    sys.exit(open(f"{self.d}/err").read()[-600:])
                time.sleep(0.01)
        if THREADS == 1:
            self.probe = subprocess.Popen([sys.executable, "-B", STALL, "probe"], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, env=dict(os.environ, PORT=str(self.ready)))

    def cpu(self):
        f = open(f"/proc/{self.proc.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

    def rss(self):
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{self.proc.pid}/status").read())[1]) // 1024

    def wait(self):
        if not self.probe:
            return "-"
        self.probe.stdin.write(b"r\nm\n")
        self.probe.stdin.flush()
        return "%.1f" % float(self.probe.stdout.readline())

    def cli(self, command):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(60)
        s.connect(f"{self.d}/sock")
        s.sendall(command.encode() + b"\n")
        out = b""
        while data := s.recv(1 << 18):
            out += data
        s.close()
        return out.decode("latin1")

    def addressed(self):
        return sum(1 for line in self.cli("show servers state be").split("\n") if re.search(r" 127\.[1-9]\.", line))

    def window(self, what, names, seconds=SECONDS):
        self.wait()
        before, asked = self.cpu(), names.asked
        time.sleep(seconds)
        print(f"  {what:12} cpu s per {seconds}s {self.cpu() - before:6.2f}  queries {names.asked - asked:6}  "
              f"wait ms {self.wait():>6}  rss MB {self.rss():4}", flush=True)

    def filled(self, count, limit=60):
        begin, before = time.time(), self.cpu()
        self.wait()
        while (got := self.addressed()) < count and time.time() - begin < limit:
            time.sleep(0.2)
        print(f"  {'filled':12} {got} of {count} after {time.time() - begin:.1f} s  cpu s {self.cpu() - before:.2f}  "
              f"wait ms {self.wait()}", flush=True)

    def state(self):
        self.wait()
        begin = time.time()
        text = self.cli("show servers state")
        took = time.time() - begin
        begin = time.time()
        self.cli("show resolvers")
        print(f"  state lines {text.count(chr(10))} in {took:.2f} s, show resolvers {time.time() - begin:.2f} s, "
              f"wait ms {self.wait()}", flush=True)

    def close(self):
        for p in (self.probe, self.proc):
            if p:
                p.kill()
                p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def names(binary):
    server = Names()
    backend = "".join(f" server s{i} h{i}.test:80 resolvers dns init-addr none\n" for i in range(SERVERS))
    proxy = Proxy(binary, backend, server)
    try:
        proxy.filled(SERVERS)
        proxy.window("asked again", server)
        proxy.state()
        server.mode = "late"
        proxy.window("late", server)
        server.mode = "mute"
        proxy.window("mute", server)
        print(f"  addressed {proxy.addressed()}")
    finally:
        proxy.close()


def srv_(binary):
    server = Names()
    proxy = Proxy(binary, " server-template s 1000 _x.test resolvers dns init-addr none\n", server, payload=65535,
                  hold="100ms")
    try:
        proxy.filled(1000)
        proxy.window("same", server)
        done = []

        def change():
            while not done:
                time.sleep(1)
                server.generation += 1
        threading.Thread(target=change, daemon=True).start()
        proxy.window("changing", server)
        done.append(1)
        proxy.state()
        server.mode = "mute"
        proxy.window("mute", server)
    finally:
        proxy.close()


def doresolve(binary):
    server = Names()
    proxy = Proxy(binary, "", server, front=" http-request do-resolve(txn.ip,dns,ipv4) hdr(x-name)\n"
                  " http-request return status 200 if { var(txn.ip) -m found }\n http-request return status 503\n")
    try:
        for count, mode, rate in ((1, "ok", 0), (10_000, "ok", 0), (10_000, "late", 0)):
            server.mode = mode
            # One name for all, or a name a request.
            before, asked = proxy.cpu(), server.asked
            proxy.wait()
            seconds = 5
            runs = []
            if count == 1:
                runs = [["-H", "x-name: h1.test"]]
            else:
                runs = [["-H", f"x-name: h{n}.test"] for n in range(2, 6)]
            procs = [subprocess.Popen(["h2load", "--h1", "-c", str(40 // len(runs)), "-D", str(seconds), *run,
                                       f"http://127.0.0.1:{proxy.port}/"], stdout=subprocess.PIPE, text=True)
                     for run in runs]
            outs = [p.communicate(timeout=60)[0] for p in procs]
            done = sum(int(re.search(r"(\d+) done", o)[1]) for o in outs)
            good = sum(int(re.search(r"status codes: (\d+) 2xx", o)[1]) for o in outs)
            print(f"  {f'{len(runs)} names {mode}':12} requests {done} (2xx {good})  "
                  f"cpu us/req {(proxy.cpu() - before) / max(done, 1) * 1e6:.1f}  queries {server.asked - asked}  "
                  f"wait ms {proxy.wait()}  rss MB {proxy.rss()}", flush=True)
    finally:
        proxy.close()


if __name__ == "__main__":
    kind = {"srv": srv_}.get(sys.argv[1]) or globals()[sys.argv[1]]
    for binary in sys.argv[2:]:
        print(f"== {sys.argv[1]} {binary}", flush=True)
        kind(os.path.abspath(binary))
