#!/usr/bin/env python3
"""What peers cost at size. Release builds, a quiet machine, the binaries in turns.

    cost.py KIND BINARY...      KIND: teach reload rate2 rate5 slow many
    ENTRIES=n (1000000, `many` n/10 a table)  SECONDS_RATE=n

teach: a filled node teaches a newcomer: time, CPU and memory of each, the longest wait of a small request on each
(one thread each). reload: the node is replaced with -sf and teaches its successor. rate2/rate5: 5000 updates a second
at one of 2 or 5 nodes. slow: a peer which asks for the table and reads nothing, then one which reads slowly. many: ten
tables with every data type, taught with `shards 2`.
"""
import os, re, resource, select, shutil, signal, socket, subprocess, sys, tempfile, threading, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
STALL = os.path.join(HERE, "../compare-http-exchanges/scripts/stall.py")
ENTRIES = int(os.environ.get("ENTRIES", 1_000_000))
ALL = ("server_id,conn_cnt,conn_rate(10s),conn_cur,sess_cnt,sess_rate(10s),http_req_cnt,http_req_rate(10s),"
       "http_err_cnt,http_err_rate(10s),http_fail_cnt,http_fail_rate(10s),bytes_in_cnt,bytes_in_rate(10s),"
       "bytes_out_cnt,bytes_out_rate(10s),glitch_cnt,glitch_rate(10s),server_key,gpc(4),gpt(3),gpc_rate(2,10s)")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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
        p = subprocess.Popen([sys.executable, "-B", STALL, "probe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env=dict(os.environ, PORT=str(self.front[n])))
        self.probes[n] = p
        time.sleep(0.2)
        self.tell(n, b"m")

    def tell(self, n, word):
        self.probes[n].stdin.write(word + b"\n")
        self.probes[n].stdin.flush()

    def wait(self, n):
        """The longest wait since the last mark, in ms."""
        self.tell(n, b"r")
        longest = float(self.probes[n].stdout.readline())
        self.tell(n, b"m")
        return longest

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
        time.sleep(1)
        report(idle_wait_ms=nodes.wait("A"))
        before = nodes.cpu("A")
        nodes.start("B")
        nodes.probe("B")
        want = count * len(tables) // (2 if shards else 1) * (9 if shards else 10) // 10
        if not shards:
            want = count * len(tables)
        took, used = learn(nodes, "B", want)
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


if __name__ == "__main__":
    for binary in sys.argv[2:]:
        print(f"== {sys.argv[1]} {binary}", flush=True)
        globals()[sys.argv[1]](os.path.abspath(binary))
