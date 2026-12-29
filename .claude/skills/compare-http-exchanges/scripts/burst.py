#!/usr/bin/env python3
"""How a burst of requests is answered: every connection's requests are written while the proxy is stopped (SIGSTOP), so
all are there at once when it goes on, whatever the load generator or the handshakes do.

    .claude/skills/catch-up/quiet.sh python3 -B burst.py LABEL=BINARY [LABEL=BINARY...] [options]
    --proto clear|tls|h1|h1tls   --conns 40   --streams 10 (HTTP/2)   --bursts 200   --runs 5   --threads 1
    --cert FILE (certificate and key)   --strace DIR (order of the proxy's system calls, one burst; see burstorder.py)

A line: the time from SIGCONT to an answer at the client, p50 and p99 over all answers, the median of the bursts' first
and last answer, and the proxy's CPU per request. Builds take turns; medians of the runs.
"""
import argparse, os, select, signal, socket, ssl, statistics, subprocess, sys, tempfile, time, struct
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument("binaries", nargs="+")
p.add_argument("--proto", default="clear")
p.add_argument("--conns", type=int, default=40)
p.add_argument("--streams", type=int, default=10)
p.add_argument("--bursts", type=int, default=200)
p.add_argument("--runs", type=int, default=5)
p.add_argument("--threads", type=int, default=1)
p.add_argument("--cert")
p.add_argument("--strace")
a = p.parse_args()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
CERT = os.path.abspath(a.cert) if a.cert else REF + "/reg-tests/ssl/certs/common.pem"
H2 = a.proto in ("clear", "tls")
TLS = a.proto in ("tls", "h1tls")
STREAMS = a.streams if H2 else 1
work = Path(tempfile.mkdtemp(prefix="burst-"))
SERVER = 24000 + os.getpid() % 900 * 4
PROXY = SERVER + 1
COMMON = "global\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
(work / "server.cfg").write_text(COMMON % 1 + f"frontend s\n  bind 127.0.0.1:{SERVER}\n  http-request return status 200 content-type text/plain string {'x' * 100}\n")
bind = {"tls": f"ssl crt {CERT} alpn h2", "clear": "proto h2", "h1": "", "h1tls": f"ssl crt {CERT} alpn http/1.1"}[a.proto]
(work / "proxy.cfg").write_text(COMMON % a.threads + f"frontend f\n  bind 127.0.0.1:{PROXY} {bind}\n  default_backend b\nbackend b\n  server s 127.0.0.1:{SERVER}\n")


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


def run(pid, bursts):
    conns = [Conn() for _ in range(a.conns)]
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

    want = a.conns * STREAMS
    for i in range(bursts + 20):
        if i == 20:
            before, split = cpu(pid), ticks(pid)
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
    for c in conns:
        c.s.close()
    times.sort()
    at = lambda q: times[min(len(times) - 1, int(len(times) * q))]
    return (at(0.5), at(0.99), statistics.median(firsts), statistics.median(lasts), used, user, system)


def main():
    binaries = [b.split("=", 1) for b in a.binaries]
    server = start([REF + "/haproxy", "-db", "-f", str(work / "server.cfg")], SERVER, "1")
    cpus = "0" if a.threads == 1 else "0,3"
    try:
        if a.strace:
            for label, binary in binaries:
                out = f"{a.strace}/{label}.{a.proto}.strace"
                tracer = start(["strace", "-f", "--seccomp-bpf", "-tt", "-s", "0", "-o", out, "-e",
                                "trace=accept4,connect,read,write,writev,recvfrom,sendto,recvmsg,sendmsg,epoll_wait,epoll_pwait,epoll_pwait2,close",
                                binary, "-db", "-f", str(work / "proxy.cfg")], PROXY, cpus)
                pid = int(subprocess.check_output(["pgrep", "-P", str(tracer.pid)], text=True).split()[0])
                try:
                    run(pid, 5)
                finally:
                    os.kill(pid, signal.SIGKILL)
                    tracer.wait()
                print(out, "server port", SERVER)
            return
        kept = {label: [] for label, _ in binaries}
        for r in range(a.runs):
            for label, binary in binaries if r % 2 == 0 else binaries[::-1]:
                proxy = start([binary, "-db", "-f", str(work / "proxy.cfg")], PROXY, cpus)
                try:
                    kept[label].append(run(proxy.pid, a.bursts))
                finally:
                    proxy.send_signal(signal.SIGKILL)
                    proxy.wait()
        print(f"== {a.proto}, {a.conns} connections x {STREAMS}, {a.threads} thread(s)")
        for label, rows in kept.items():
            m = [statistics.median(x) for x in zip(*rows)]
            print(f"{label:8} p50 {m[0]:6.0f}  p99 {m[1]:6.0f}  first {m[2]:6.0f}  last {m[3]:6.0f} us  cpu {m[4]:5.1f} us (user {m[5]:4.1f}, sys {m[6]:4.1f})")
    finally:
        server.kill()
        server.wait()


os.sched_setaffinity(0, {2})
main()
