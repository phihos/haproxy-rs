#!/usr/bin/env python3
"""How long a command keeps its thread from serving others: a client sends a small request on a kept connection
every millisecond to a proxy with one thread, while the command line (or the statistics page) is asked something large.

    stall.py KIND BINARY...        KIND: servers table sessions maps expiry
    ONLY=regex    only the commands which match
    RUNS=3        each command so often, the median of the longest waits is printed

Run it on a quiet machine, the binaries one after another. One line a command and binary: longest wait, time of the
command and size of the answer, CPU of the proxy. `idle` is the same without any command: the machine's own noise.
"""
import os, re, resource, select, shutil, socket, statistics, subprocess, sys, tempfile, time

PORT = int(os.environ.get("PORT", 22470))
RUNS = int(os.environ.get("RUNS", 3))
ONLY = re.compile(os.environ.get("ONLY", ""))


def probe():
    """Runs in a process of its own: `m` on standard input starts a window, `r` says its longest wait."""
    s = socket.create_connection(("127.0.0.1", PORT), 30)
    longest, buffer = 0.0, b""
    while True:
        begin = time.perf_counter()
        s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        while b"\r\n\r\n" not in buffer:
            data = s.recv(4096)
            if not data:
                sys.exit("probe: closed")
            buffer += data
        buffer = buffer.split(b"\r\n\r\n", 1)[1]
        longest = max(longest, time.perf_counter() - begin)
        if select.select([0], [], [], max(0, begin + 0.001 - time.perf_counter()))[0]:
            for word in os.read(0, 100).split():
                if word == b"m":
                    longest = 0.0
                elif word == b"r":
                    print(longest * 1000, flush=True)
                else:
                    return


if sys.argv[1] == "probe":
    probe()
    sys.exit()

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (40000, 40000))  # C wants two descriptors a connection of `maxconn`
except (OSError, ValueError):
    sys.exit("raise `ulimit -n` to 40000")
kind, binaries = sys.argv[1], sys.argv[2:]
folder = tempfile.mkdtemp(prefix="stall-")
BASE = f"""global
 nbthread 1
 maxconn 12000
 stats socket {folder}/sock level admin
 stats timeout 300s
 tune.idle-pool.shared off
defaults
 mode http
 timeout connect 30s
 timeout client 600s
 timeout server 600s
frontend ready
 bind 127.0.0.1:{PORT}
 http-request return status 200
"""


class Proxy:
    def __init__(self, binary, config):
        open(folder + "/cfg", "w").write(config)
        self.process = subprocess.Popen([binary, "-f", folder + "/cfg", "-db"], stdout=subprocess.DEVNULL, stderr=open(folder + "/err", "wb"))
        for _ in range(3000):
            try:
                socket.create_connection(("127.0.0.1", PORT), 1).close()
                break
            except OSError:
                if self.process.poll() is not None:
                    sys.exit(f"{binary}: {open(folder + '/err').read()[-500:]}")
                time.sleep(0.02)
        self.pid = self.process.pid
        time.sleep(1)
        self.probe = subprocess.Popen([sys.executable, __file__, "probe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, PORT=str(PORT)))

    def cpu(self):
        fields = open(f"/proc/{self.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def tell(self, word):
        self.probe.stdin.write(word + b"\n")
        self.probe.stdin.flush()

    def longest(self):
        self.tell(b"r")
        return float(self.probe.stdout.readline())

    def stop(self):
        self.probe.kill()
        self.probe.wait()
        self.process.kill()
        self.process.wait()

    def measure(self, name, ask, runs=None):
        if not ONLY.search(name):
            return
        waits, times, cpus = [], [], []
        size = 0
        for _ in range(runs or RUNS):
            time.sleep(0.2)
            self.tell(b"m")
            time.sleep(0.05)
            used, begin = self.cpu(), time.perf_counter()
            size = ask()
            times.append(time.perf_counter() - begin)
            cpus.append(self.cpu() - used)
            time.sleep(0.02)
            waits.append(self.longest())
        med = statistics.median
        print(f"{name:32} wait {med(waits):7.1f} ms   took {med(times) * 1000:7.0f} ms  cpu {med(cpus) * 1000:6.0f} ms  {size:>10} B", flush=True)


def connect():
    s = socket.socket(socket.AF_UNIX)
    s.connect(folder + "/sock")
    return s


def cli(command):
    def ask():
        s = connect()
        s.sendall(command.encode() + b"\n")
        size = 0
        while data := s.recv(1 << 18):
            size += len(data)
        s.close()
        return size
    return ask


def page(path):
    def ask():
        s = socket.create_connection(("127.0.0.1", PORT + 1), 60)
        s.sendall(b"GET %s HTTP/1.0\r\n\r\n" % path.encode())
        size = 0
        while data := s.recv(1 << 18):
            size += len(data)
        s.close()
        return size
    return ask


def idle():
    time.sleep(0.3)
    return 0


def feed(lines, group=1000):
    """Sends commands on one connection in prompt mode and reads what comes."""
    s = connect()
    s.sendall(b"prompt i\n")
    s.setblocking(False)
    pending = b""
    for start in range(0, len(lines), group):
        pending += b"".join(lines[start:start + group])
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


GENERAL = ["show info", "show info json", "show activity", "show pools", "show fd", "show threads", "show env", "help", "show schema json"]


def servers(binary):
    config = BASE + f"""frontend page
 bind 127.0.0.1:{PORT + 1}
 stats enable
 stats uri /stats
backend b
""" + "".join(f" server s{i} 127.0.{i // 250}.{1 + i % 250}:{1000 + i % 60000}\n" for i in range(10000))
    proxy = Proxy(binary, config)
    proxy.measure("idle", idle)
    for command in ["show stat", "show stat typed", "show stat json", "show servers state", "show servers conn", "show backend", "dump stats-file"] + GENERAL:
        proxy.measure(command, cli(command))
    proxy.measure("page csv", page("/stats;csv"))
    proxy.measure("page html", page("/stats"))
    proxy.measure("page json", page("/stats;json"))
    proxy.measure("page typed", page("/stats;typed"))
    return proxy


def table(binary, count=1_000_000):
    config = BASE + "backend t\n stick-table type string len 32 size 2m expire 30m store conn_cnt\n"
    proxy = Proxy(binary, config)
    begin, used = time.time(), proxy.cpu()
    feed([b"set table t key k%d data.conn_cnt 1\n" % i for i in range(count)])
    print(f"{'set table, a million':32} took {(time.time() - begin) * 1000:.0f} ms, cpu {(proxy.cpu() - used) * 1000:.0f} ms")
    proxy.measure("idle", idle)
    for command in ["show table", "show table t", "show table t data.conn_cnt gt 5", "show table t key k5"] + GENERAL:
        proxy.measure(command, cli(command))
    proxy.measure("clear table t data.conn_cnt gt 5", cli("clear table t data.conn_cnt gt 5"))
    proxy.measure("clear table t", cli("clear table t"), 1)
    return proxy


def expiry(binary, count=1_000_000):
    config = BASE + "backend t\n stick-table type string len 32 size 2m expire 20s store conn_cnt\n"
    proxy = Proxy(binary, config)
    begin = time.time()
    feed([b"set table t key k%d data.conn_cnt 1\n" % i for i in range(count)])
    took = time.time() - begin

    def ask():
        while True:
            s = connect()
            s.sendall(b"show table\n")
            answer = s.recv(4096)
            s.close()
            if b"used:0" in answer:
                return 0
            time.sleep(0.5)
    time.sleep(max(0, 19 - took))
    proxy.measure("expiry of a million", ask, 1)
    return proxy


def sessions(binary, count=10000):
    config = BASE + f"""frontend held
 bind 127.0.0.1:{PORT + 1}
 mode tcp
 tcp-request inspect-delay 600s
 tcp-request content accept if {{ req.len gt 100 }}
 default_backend b
backend b
 mode tcp
 server s 127.0.0.1:{PORT + 2}
"""
    proxy = Proxy(binary, config)
    held = [socket.create_connection(("127.0.0.1", PORT + 1), 30) for _ in range(count)]
    time.sleep(2)
    proxy.measure("idle", idle)
    for command in ["show sess", "show sess all"] + GENERAL:
        proxy.measure(command, cli(command))
    for s in held:
        s.close()
    return proxy


def maps(binary, count=300_000):
    path = folder + "/m"
    open(path, "w").write("".join(f"key{i} value{i}\n" for i in range(count)))
    addresses = folder + "/a"
    open(addresses, "w").write("".join(f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}\n" for i in range(count)))
    config = BASE + f"""frontend m
 bind 127.0.0.1:{PORT + 1}
 http-request return status 200 hdr x %[path,map({path})] if {{ src -f {addresses} }}
 http-request return status 201
"""
    proxy = Proxy(binary, config)
    proxy.measure("idle", idle)
    for command in [f"show map {path}", f"show acl {addresses}", "show map", "show acl", f"get map {path} key5", f"get acl {addresses} 10.0.0.1"] + GENERAL:
        proxy.measure(command, cli(command))

    def prepare():
        s = connect()
        s.sendall(f"prepare map {path}\n".encode())
        version = int(s.recv(4096).split()[-1])
        s.close()
        return version

    versions = []

    def add():
        versions.append(prepare())
        for start in range(0, 30000, 500):
            payload = "".join(f"new{i} v\n" for i in range(start, start + 500))
            cli(f"add map @{versions[-1]} {path} <<\n{payload}")()
        return 0
    proxy.measure("add map, 30000 in payloads", add, 1)
    proxy.measure("commit map", lambda: cli(f"commit map @{versions[-1] if versions else prepare()} {path}")(), 1)
    feed([f"add map {path} key{i} v\n".encode() for i in range(count)])
    proxy.measure("clear map", cli(f"clear map {path}"), 1)
    proxy.measure("clear acl", cli(f"clear acl {addresses}"), 1)
    return proxy


try:
    for binary in binaries:
        print(f"== {kind} {binary}", flush=True)
        globals()[kind](os.path.abspath(binary)).stop()
finally:
    subprocess.run(["pkill", "-f", folder], check=False)
    shutil.rmtree(folder, ignore_errors=True)
