#!/usr/bin/env python3
"""What peers cost at size. Release builds, a quiet machine, the binaries in turns.

    cost.py KIND BINARY...      KIND: teach five reload rate2 rate5 slow many expiry idle
    ENTRIES=n (1000000, `many` n/10 a table)  SECONDS_RATE=n

A "wait" is that of a small request on a kept connection, one a millisecond, to a node of one thread: the longest one and
the 99th percentile of the window. `idle` is eight windows of a second and prints the median and the largest of their
longest ones. Other work on the machine makes waits of 4 to 6 ms in both programs: give C and ours in turns, each more
than once, and believe only what holds up. `chrt -r 5 cost.py ...` (root) keeps others mostly out.

expiry: entries which live 20 s; the newcomer asks while they expire: waits on each, and what is left.
idle: every binary's node filled at once, then asked in the same seconds: `teach`'s idle figure without the load
changing between the binaries. five: a filled node teaches four newcomers at once (CPU of the teacher).
teach: a filled node teaches a newcomer: time, CPU and memory of each, the longest wait of a small request on each
(one thread each). reload: the node is replaced with -sf and teaches its successor. rate2/rate5: 5000 updates a second
at one of 2 or 5 nodes. slow: a peer which asks for the table and reads nothing, then one which reads slowly. many: ten
tables with every data type, taught with `shards 2`.
"""
import os, random, re, resource, select, shutil, socket, statistics, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
ENTRIES = int(os.environ.get("ENTRIES", 1_000_000))
ALL = ("server_id,conn_cnt,conn_rate(10s),conn_cur,sess_cnt,sess_rate(10s),http_req_cnt,http_req_rate(10s),"
       "http_err_cnt,http_err_rate(10s),http_fail_cnt,http_fail_rate(10s),bytes_in_cnt,bytes_in_rate(10s),"
       "bytes_out_cnt,bytes_out_rate(10s),glitch_cnt,glitch_rate(10s),server_key,gpc(4),gpt(3),gpc_rate(2,10s)")


RESERVED = []


def free_port():
    """A port below those the kernel gives out, kept from other scripts until this one ends (haproxy shares ports)."""
    while True:
        port = random.SystemRandom().randrange(20000, 32000)
        name = socket.socket(socket.AF_UNIX)
        try:
            name.bind("\0haproxy-rs-port-%d" % port)
            with socket.socket() as s:
                s.bind(("127.0.0.1", port))
        except OSError:
            name.close()
            continue
        RESERVED.append(name)
        return port


def probe(port):
    """A process of its own: `m` on standard input starts a window, `r` says its count, p99 and longest wait in ms."""
    s = socket.create_connection(("127.0.0.1", port), 30)
    waits, buffer = [], b""
    while True:
        begin = time.perf_counter()
        s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        while b"\r\n\r\n" not in buffer:
            data = s.recv(4096)
            if not data:
                sys.exit("probe: closed")
            buffer += data
        buffer = buffer.split(b"\r\n\r\n", 1)[1]
        waits.append((time.perf_counter() - begin) * 1000)
        if select.select([0], [], [], max(0, begin + 0.001 - time.perf_counter()))[0]:
            for word in os.read(0, 100).split():
                if word == b"m":
                    waits = []
                else:
                    ordered = sorted(waits) or [0.0]
                    print(len(ordered), ordered[len(ordered) * 99 // 100], ordered[-1], flush=True)


class Nodes:
    def __init__(self, binary, names, tables, shards=False):
        self.binary, self.names = binary, names
        self.d = tempfile.mkdtemp(prefix="peers-cost-")
        self.port = {n: free_port() for n in names}
        self.front = {n: free_port() for n in names}
        self.proc, self.probes = {}, {}
        for n in names:
            if shards:
                peers = "peers p\n shards 2\n" + "".join(
                    f" peer {m} 127.0.0.1:{self.port[m]}\n" if m == n else
                    f" server {m} 127.0.0.1:{self.port[m]} shard {1 + i % 2}\n" for i, m in enumerate(names))
            else:
                peers = "peers p\n" + "".join(f" peer {m} 127.0.0.1:{self.port[m]}\n" for m in names)
            open(f"{self.d}/{n}.cfg", "w").write(
                f"global\n stats socket {self.d}/{n}.s level admin expose-fd listeners\n stats timeout 300s\n"
                f" nbthread 1\n maxconn 1000\ndefaults\n mode http\n timeout connect 5s\n timeout client 600s\n"
                f" timeout server 600s\n{peers}frontend ready\n bind 127.0.0.1:{self.front[n]}\n"
                f" http-request return status 200\n{tables}")

    def start(self, n, more=()):
        self.proc[n] = subprocess.Popen([self.binary, "-db", "-L", n, "-f", f"{self.d}/{n}.cfg", *more],
                                        stdout=subprocess.DEVNULL, stderr=open(f"{self.d}/{n}.err", "wb"))
        for _ in range(1000):
            try:
                socket.create_connection(("127.0.0.1", self.front[n]), 1).close()
                return self.proc[n]
            except OSError:
                if self.proc[n].poll() is not None:
                    sys.exit(open(f"{self.d}/{n}.err").read()[-800:])
                time.sleep(0.01)
        sys.exit("no start")

    def cli(self, n, command, limit=60):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(limit)
        s.connect(f"{self.d}/{n}.s")
        s.sendall(command.encode() + b"\n")
        out = b""
        while data := s.recv(1 << 18):
            out += data
        s.close()
        return out.decode("latin1")

    def used(self, n):
        try:
            return sum(int(x) for x in re.findall(r"used:(\d+)", self.cli(n, "show table")))
        except OSError:
            return 0

    def feed(self, n, lines):
        s = socket.socket(socket.AF_UNIX)
        s.connect(f"{self.d}/{n}.s")
        s.sendall(b"prompt i\n")
        s.setblocking(False)
        for start in range(0, len(lines), 1000):
            pending = b"".join(lines[start:start + 1000])
            while pending:
                r, w, _ = select.select([s], [s], [], 30)
                if r:
                    s.recv(1 << 18)
                if w:
                    pending = pending[s.send(pending[:1 << 16]):]
        s.setblocking(True)
        s.sendall(b"quit\n")
        while s.recv(1 << 18):
            pass
        s.close()

    def cpu(self, n):
        f = open(f"/proc/{self.proc[n].pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

    def rss(self, n):
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{self.proc[n].pid}/status").read())[1]) // 1024

    def probe(self, n):
        p = subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), "probe", str(self.front[n])],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.probes[n] = p
        time.sleep(0.5)
        self.tell(n, b"m")

    def tell(self, n, word):
        self.probes[n].stdin.write(word + b"\n")
        self.probes[n].stdin.flush()

    def window(self, n):
        """p99 and the longest wait since the last mark, in ms."""
        self.tell(n, b"r")
        _, p99, longest = self.probes[n].stdout.readline().split()
        self.tell(n, b"m")
        return float(p99), float(longest)

    def wait(self, n):
        """"longest/p99" since the last mark, in ms."""
        p99, longest = self.window(n)
        return f"{longest:.2f}/{p99:.2f}"

    def idle(self, n, windows=8):
        self.tell(n, b"m")
        seen = []
        for _ in range(windows):
            time.sleep(1)
            seen.append(self.window(n))
        longest = [s[1] for s in seen]
        return (f"{statistics.median(longest):.2f}/{statistics.median(s[0] for s in seen):.2f}"
                f" (largest {max(longest):.2f})")

    def close(self):
        for p in list(self.probes.values()) + list(self.proc.values()):
            p.kill()
            p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def table_of(name, data, size=2_000_000):
    return f"backend {name}\n stick-table type string len 32 size {size} expire 30m store {data} peers p\n"


def learn(nodes, n, want, limit=90):
    begin = time.time()
    while time.time() - begin < limit:
        used = nodes.used(n)
        if used >= want:
            return time.time() - begin, used
        time.sleep(0.05)
    return None, nodes.used(n)


def fill(nodes, n, tables, count):
    begin, used = time.time(), nodes.cpu(n)
    for t in tables:
        one = b"data.gpc[0]" if os.environ.get("ARRAYS") else b"data.gpc0"
        nodes.feed(n, [b"set table %s key key-%08d %s %d data.conn_cnt 3\n" % (t.encode(), i, one, i % 1000)
                       for i in range(count)])
    return time.time() - begin, nodes.cpu(n) - used


def report(**values):
    print("  " + "  ".join(f"{k.replace('_', ' ')} {v:.2f}" if isinstance(v, float) else f"{k.replace('_', ' ')} {v}"
                           for k, v in values.items()), flush=True)


def teach(binary, tables=("t",), data="gpc0,conn_cnt,http_req_rate(10s)", count=ENTRIES, shards=False):
    nodes = Nodes(binary, "AB", "".join(table_of(t, data) for t in tables), shards)
    try:
        nodes.start("A")
        took, cpu = fill(nodes, "A", tables, count)
        time.sleep(max(0, 11 - took))
        report(filled_s=took, cpu_s=cpu, rss_MB=nodes.rss("A"))
        nodes.probe("A")
        report(idle_wait_ms=nodes.idle("A"))
        before, begin = nodes.cpu("A"), time.time()
        nodes.start("B")
        nodes.probe("B")
        want = count * len(tables) // (2 if shards else 1) * (9 if shards else 10) // 10
        if not shards:
            want = count * len(tables)
        took, used = learn(nodes, "B", want)
        took = took and time.time() - begin
        if shards:
            time.sleep(2)
            used = nodes.used("B")
        time.sleep(0.5)
        report(taught_s=took or -1.0, entries=used, teacher_cpu_s=nodes.cpu("A") - before, learner_cpu_s=nodes.cpu("B"),
               teacher_wait_ms=nodes.wait("A"), learner_wait_ms=nodes.wait("B"), teacher_rss=nodes.rss("A"),
               learner_rss=nodes.rss("B"))
        before_a, before_b = nodes.cpu("A"), nodes.cpu("B")
        time.sleep(5)
        report(then_idle_5s_cpu=nodes.cpu("A") - before_a, learner=nodes.cpu("B") - before_b)
    finally:
        nodes.close()


def expiry(binary):
    nodes = Nodes(binary, "AB", table_of("t", "gpc0,conn_cnt,http_req_rate(10s)").replace("expire 30m", "expire 20s"))
    try:
        nodes.start("A")
        took, _ = fill(nodes, "A", ["t"], ENTRIES)
        nodes.probe("A")
        report(filled_s=took, idle_wait_ms=nodes.idle("A", 3))
        time.sleep(max(0, 19 - took - 3))
        nodes.window("A")
        before = nodes.cpu("A")
        nodes.start("B")
        nodes.probe("B")
        time.sleep(took + 4)
        report(left=f"{nodes.used('A')},{nodes.used('B')}", teacher_cpu_s=nodes.cpu("A") - before,
               teacher_wait_ms=nodes.wait("A"), learner_wait_ms=nodes.wait("B"))
    finally:
        nodes.close()


def idle(binaries):
    nodes = [Nodes(b, "AB", table_of("t", "gpc0,conn_cnt,http_req_rate(10s)")) for b in binaries]
    try:
        for n in nodes:
            n.start("A")
            fill(n, "A", ["t"], ENTRIES)
        time.sleep(11)
        for n in nodes:
            n.probe("A")
        seen = [[] for _ in nodes]
        for _ in range(30):
            time.sleep(1)
            for windows, n in zip(seen, nodes):
                windows.append(n.window("A"))
        for n, windows in zip(nodes, seen):
            print(f"  {n.binary}")
            report(p99_median=statistics.median(w[0] for w in windows),
                   longest_median=statistics.median(w[1] for w in windows), longest=max(w[1] for w in windows))
    finally:
        for n in nodes:
            n.close()


def five(binary):
    nodes = Nodes(binary, "ABCDE", table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"))
    try:
        nodes.start("A")
        took, _ = fill(nodes, "A", ["t"], ENTRIES)
        time.sleep(max(0, 11 - took))
        nodes.probe("A")
        nodes.window("A")
        before, begin = nodes.cpu("A"), time.time()
        for n in "BCDE":
            nodes.start(n)
        for n in "BCDE":
            learn(nodes, n, ENTRIES)
        took = time.time() - begin
        time.sleep(0.5)
        report(taught_s=took, entries=",".join(str(nodes.used(n)) for n in "BCDE"),
               teacher_cpu_s=nodes.cpu("A") - before, teacher_wait_ms=nodes.wait("A"))
    finally:
        nodes.close()


def many(binary):
    os.environ["ARRAYS"] = "1"
    teach(binary, [f"t{i}" for i in range(10)], ALL, ENTRIES // 10, True)


def reload(binary):
    nodes = Nodes(binary, "A", table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"))
    try:
        old = nodes.start("A")
        took, cpu = fill(nodes, "A", ["t"], ENTRIES)
        time.sleep(max(0, 8 - took))
        before = nodes.cpu("A")
        begin = time.time()
        nodes.start("A", ["-x", f"{nodes.d}/A.s", "-sf", str(old.pid)])
        nodes.probe("A")
        old_cpu = 0.0
        while old.poll() is None and time.time() - begin < 60:
            try:
                f = open(f"/proc/{old.pid}/stat").read().rsplit(")", 1)[1].split()
                old_cpu = (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK") - before
            except OSError:
                pass
            time.sleep(0.02)
        gone = time.time() - begin
        time.sleep(0.5)
        report(old_gone_s=gone, entries=nodes.used("A"), old_cpu_s=old_cpu, new_cpu_s=nodes.cpu("A"),
               new_wait_ms=nodes.wait("A"), new_rss=nodes.rss("A"))
        old.wait()
    finally:
        nodes.close()


def rate(binary, count):
    names = "ABCDE"[:count]
    seconds = int(os.environ.get("SECONDS_RATE", 10))
    nodes = Nodes(binary, names, table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"))
    try:
        for n in names:
            nodes.start(n)
        time.sleep(7)
        s = socket.socket(socket.AF_UNIX)
        s.connect(f"{nodes.d}/A.s")
        s.sendall(b"prompt i\n")
        s.setblocking(False)
        for n in "AB":
            nodes.probe(n)
        before = {n: nodes.cpu(n) for n in names}
        begin, sent = time.time(), 0
        while time.time() - begin < seconds:
            due = int((time.time() - begin) * 5000)
            if due > sent:
                data = b"".join(b"set table t key k%d data.gpc0 %d\n" % (i % 20000, i) for i in range(sent, due))
                sent = due
                s.setblocking(True)
                s.sendall(data)
                s.setblocking(False)
            try:
                while s.recv(1 << 18):
                    pass
            except OSError:
                pass
            time.sleep(0.002)
        used = {n: nodes.cpu(n) - before[n] for n in names}
        report(sent=sent, held=",".join(str(nodes.used(n)) for n in names),
               cpu_A_s=used["A"], cpu_others_s=",".join(f"{used[n]:.2f}" for n in names[1:]),
               wait_A_ms=nodes.wait("A"), wait_B_ms=nodes.wait("B"), rss=",".join(str(nodes.rss(n)) for n in names))
    finally:
        nodes.close()


def rate2(binary):
    rate(binary, 2)


def rate5(binary):
    rate(binary, 5)


def slow(binary):
    for how in ("nothing", "slowly"):
        nodes = Nodes(binary, "AB", table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"))
        try:
            nodes.start("A")
            took, _ = fill(nodes, "A", ["t"], ENTRIES)
            time.sleep(max(0, 11 - took))
            nodes.probe("A")
            before, held = nodes.cpu("A"), nodes.rss("A")
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            s.settimeout(10)
            s.connect(("127.0.0.1", nodes.port["A"]))
            s.sendall(b"HAProxyS 2.1\nA\nB 7 1\n")
            status = s.recv(4)
            s.sendall(b"\x00\x00")
            got, begin, most = 0, time.time(), held
            while time.time() - begin < 8:
                if how == "slowly":
                    try:
                        data = s.recv(16384)
                        got += len(data)
                        if not data:
                            break
                        s.sendall(b"\x00\x04")  # heartbeat
                    except OSError:
                        print(f"  ended after {time.time() - begin:.1f} s")
                        break
                time.sleep(0.1)
                most = max(most, nodes.rss("A"))
            report(reader=how, status=status.decode().strip(), read=got, cpu_s=nodes.cpu("A") - before,
                   wait_ms=nodes.wait("A"), rss_before=held, rss_most=most)
            s.close()
        finally:
            nodes.close()


if __name__ == "__main__" and sys.argv[1] == "probe":
    probe(int(sys.argv[2]))
elif __name__ == "__main__" and sys.argv[1] == "idle":
    idle([os.path.abspath(b) for b in sys.argv[2:]])
elif __name__ == "__main__":
    for binary in sys.argv[2:]:
        print(f"== {sys.argv[1]} {binary}", flush=True)
        globals()[sys.argv[1]](os.path.abspath(binary))
