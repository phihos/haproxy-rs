#!/usr/bin/env python3
"""How a burst of requests is answered: every connection's requests are written while the proxy is stopped (SIGSTOP), so
all are there at once when it goes on, whatever the load generator or the handshakes do.

    .claude/skills/catch-up/quiet.sh python3 -B burst.py LABEL=BINARY [LABEL=BINARY...] [options]
    --proto h1,h1tls,clear,tls   --conns 1,10,40,200   --threads 1,4   --streams 1 (HTTP/2, per connection)
    --return (the proxy answers itself, no server)   --bursts 200   --runs 5   --cert FILE (certificate and key)
    --client-cost (what the client adds itself: it reads answers which are all there already)
    --strace DIR (order of the proxy's system calls in one burst of the first combination; see burstorder.py)

A line: the time from SIGCONT to an answer at the client, p50 and p99 over all answers, the median of the bursts' first
and last answer, the proxy's CPU per request and how often per answer the client and the server went to sleep (`woken`: a
send which finds its receiver asleep pays for waking it, 10 to 20 us here); the head says the machine's load before the combination. Builds take turns; medians of the runs. The lists are run as all their
combinations, a proxy of its own for each.
"""
import argparse, os, select, shutil, signal, socket, ssl, statistics, subprocess, sys, tempfile, time, struct
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument("binaries", nargs="+")
p.add_argument("--proto", default="clear")
p.add_argument("--conns", default="40")
p.add_argument("--streams", type=int, default=1)
p.add_argument("--bursts", type=int, default=200)
p.add_argument("--runs", type=int, default=5)
p.add_argument("--threads", default="1")
p.add_argument("--return", dest="returns", action="store_true")
p.add_argument("--client-cost", action="store_true")
p.add_argument("--cert")
p.add_argument("--strace")
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
CERT = os.path.abspath(a.cert) if a.cert else REF + "/reg-tests/ssl/certs/common.pem"
work = Path(tempfile.mkdtemp(prefix="burst-"))
SERVER = 24000 + os.getpid() % 900 * 4
PROXY = SERVER + 1
COMMON = "global\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
ANSWER = f"  http-request return status 200 content-type text/plain string {'x' * 100}\n"
(work / "server.cfg").write_text(COMMON % 1 + f"frontend s\n  bind 127.0.0.1:{SERVER}\n" + ANSWER)


def setup(proto, threads):
    """The proxy's configuration for one combination, and what the client speaks."""
    global H2, TLS, STREAMS
    H2 = proto in ("clear", "tls")
    TLS = proto in ("tls", "h1tls")
    STREAMS = a.streams if H2 else 1
    bind = {"tls": f"ssl crt {CERT} alpn h2", "clear": "proto h2", "h1": "", "h1tls": f"ssl crt {CERT} alpn http/1.1"}[proto]
    behind = ANSWER if a.returns else f"  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}\n"
    (work / "proxy.cfg").write_text(COMMON % threads + f"frontend f\n  bind 127.0.0.1:{PROXY} {bind}\n" + behind)


def start(args, port, cpus):
    process = subprocess.Popen(["taskset", "-c", cpus, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
    process.kill()
    sys.exit(f"{args} does not start")


def frame(kind, flags, sid, body=b""):
    return struct.pack(">I", len(body))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + body


class Conn:
    def __init__(self):
        s = socket.create_connection(("127.0.0.1", PROXY), 5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if TLS:
            context = ssl._create_unverified_context()
            context.set_alpn_protocols(["h2" if H2 else "http/1.1"])
            s = context.wrap_socket(s, server_hostname="localhost")
        self.s = s
        self.sid = 1
        self.buffer = b""
        if H2:
            # a large connection window: the answers of all bursts fit
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(8, 0, 0, struct.pack(">I", (1 << 31) - 65536)))
        s.setblocking(False)

    def request(self):
        if not H2:
            return b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n"
        out = b""
        for _ in range(STREAMS):
            block = bytes([0x82, 0x87 if TLS else 0x86, 0x84, 0x41, 9]) + b"localhost"
            out += frame(1, 5, self.sid, block)
            self.sid += 2
        return out

    def answers(self):
        """Reads what is there and returns how many answers ended in it."""
        n = 0
        while True:
            try:
                data = self.s.recv(65536)
            except (BlockingIOError, ssl.SSLWantReadError):
                break
            if not data:
                sys.exit("closed by the proxy")
            self.buffer += data
        if not H2:
            n = self.buffer.count(b"x" * 100)
            if n:
                self.buffer = self.buffer[self.buffer.rfind(b"x" * 100) + 100:]
            return n
        while len(self.buffer) >= 9:
            length = int.from_bytes(self.buffer[:3], "big")
            if len(self.buffer) < 9 + length:
                break
            kind, flags = self.buffer[3], self.buffer[4]
            if kind == 0 and flags & 1:
                n += 1
            if kind == 4 and not flags & 1:
                self.s.send(frame(4, 1, 0))
            if kind in (3, 7):
                sys.exit(f"frame {kind}: {self.buffer[9:9 + length]!r}")
            self.buffer = self.buffer[9 + length:]
        return n


def stopped(pid):
    for task in Path(f"/proc/{pid}/task").iterdir():
        if (task / "stat").read_text().rsplit(")", 1)[1].split()[0] not in "tT":
            return False
    return True


def cpu(pid):
    return sum(int((t / "schedstat").read_text().split()[0]) for t in Path(f"/proc/{pid}/task").iterdir()) / 1000


def ticks(pid):
    """User and system time of the process, in microseconds."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return [int(fields[i]) * 1e6 / os.sysconf("SC_CLK_TCK") for i in (11, 12)]


def switches(pid):
    """How often the threads of a process have gone to sleep: each time, what woke it again paid for that."""
    return sum(int(line.split()[1]) for t in Path(f"/proc/{pid}/task").iterdir()
               for line in (t / "status").read_text().splitlines() if line.startswith("voluntary_ctxt"))


def run(pid, n, bursts):
    conns = [Conn() for _ in range(n)]
    poll = select.epoll()
    by_fd = {}
    for c in conns:
        poll.register(c.s.fileno(), select.EPOLLIN)
        by_fd[c.s.fileno()] = c
    times, firsts, lasts = [], [], []

    def wait(want, since):
        got = []
        while len(got) < want:
            events = poll.poll(5)
            if not events:
                sys.exit(f"{len(got)} of {want} answered")
            for fd, _ in events:
                n = by_fd[fd].answers()
                got += [(time.monotonic() - since) * 1e6] * n
        return got

    want = n * STREAMS
    if a.client_cost:
        # Every answer is in the client's sockets when it starts to read: what is left is its own time.
        lasts, cpus_used = [], []
        for _ in range(min(bursts, 50)):
            for c in conns:
                c.s.sendall(c.request())
            time.sleep(0.02 + n * STREAMS * 1e-4)
            since, own = time.monotonic(), time.process_time()
            lasts.append(wait(want, since)[-1])
        for c in conns:
            c.s.close()
        return (0, 0, 0, statistics.median(lasts), 0, 0, 0, 0, 0)
    for i in range(bursts + 20):
        if i == 20:
            before, split = cpu(pid), ticks(pid)
            slept = switches("self"), switches(server.pid) if server else 0
        os.kill(pid, signal.SIGSTOP)
        while not stopped(pid):
            pass
        for c in conns:
            c.s.sendall(c.request())
        since = time.monotonic()
        os.kill(pid, signal.SIGCONT)
        got = wait(want, since)
        if i >= 20:
            times += got
            firsts.append(got[0])
            lasts.append(got[-1])
        time.sleep(0.003)
    used = (cpu(pid) - before) / (bursts * want)
    user, system = [(now - then) / (bursts * want) for now, then in zip(ticks(pid), split)]
    # The client also sleeps once between two bursts and may for the proxy to stop.
    woken = (switches("self") - slept[0] - bursts) / (bursts * want)
    origin = (switches(server.pid) - slept[1]) / (bursts * want) if server else 0
    for c in conns:
        c.s.close()
    times.sort()
    at = lambda q: times[min(len(times) - 1, int(len(times) * q))]
    return (at(0.5), at(0.99), statistics.median(firsts), statistics.median(lasts), used, user, system, woken, origin)


def main():
    global server
    binaries = [b.split("=", 1) for b in a.binaries]
    server = None if a.returns else start([REF + "/haproxy", "-db", "-f", str(work / "server.cfg")], SERVER, "1")
    combos = [(proto, int(t), int(n)) for proto in a.proto.split(",") for t in a.threads.split(",") for n in a.conns.split(",")]
    try:
        for proto, threads, n in combos:
            setup(proto, threads)
            cpus = "0" if threads == 1 else "0,3"
            if a.strace:
                for label, binary in binaries:
                    out = f"{a.strace}/{label}.{proto}.strace"
                    tracer = start(["strace", "-f", "--seccomp-bpf", "-tt", "-s", "0", "-o", out, "-e",
                                    "trace=accept4,connect,read,write,writev,recvfrom,sendto,recvmsg,sendmsg,epoll_wait,epoll_pwait,epoll_pwait2,close",
                                    binary, "-db", "-f", str(work / "proxy.cfg")], PROXY, cpus)
                    pid = int(subprocess.check_output(["pgrep", "-P", str(tracer.pid)], text=True).split()[0])
                    try:
                        run(pid, n, 5)
                    finally:
                        os.kill(pid, signal.SIGKILL)
                        tracer.wait()
                    print(out, "server port", SERVER)
                return
            kept = {label: [] for label, _ in binaries}
            load = os.getloadavg()[0]
            for r in range(a.runs):
                for label, binary in binaries if r % 2 == 0 else binaries[::-1]:
                    proxy = start([binary, "-db", "-f", str(work / "proxy.cfg")], PROXY, cpus)
                    try:
                        kept[label].append(run(proxy.pid, n, a.bursts))
                    finally:
                        proxy.send_signal(signal.SIGKILL)
                        proxy.wait()
            what = "return " if a.returns else ""
            print(f"== {what}{proto}, {n} connections x {STREAMS}, {threads} thread(s), load {load:.1f} before")
            for label, rows in kept.items():
                m = [statistics.median(x) for x in zip(*rows)]
                if a.client_cost:
                    print(f"{label:8} the client alone takes {m[3]:6.0f} us for the burst")
                else:
                    print(f"{label:8} p50 {m[0]:6.0f}  p99 {m[1]:6.0f}  first {m[2]:6.0f}  last {m[3]:6.0f} us  cpu {m[4]:5.1f} us (user {m[5]:4.1f}, sys {m[6]:4.1f})  woken: client {m[7]:4.2f} server {m[8]:4.2f}", flush=True)
    finally:
        if server:
            server.kill()
            server.wait()


os.sched_setaffinity(0, {2})
try:
    main()
finally:
    shutil.rmtree(work)
