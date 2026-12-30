#!/usr/bin/env python3
"""Other large sizes, one line a proxy and figure. Run one binary at a time, on a quiet machine.

    large_other.py KIND BINARY...
    certs       1000 certificates on a bind line: memory, start, CPU of a handshake by the place of its certificate
    table       a stick table of a million entries: memory, insertion over the CLI, `show table`, expiry
    cache       a cache of 100 MB, filled
    frontends   1000 frontends
    reload      5000 backends reloaded: both processes at once, the longest wait of a client
    stats       `show stat` and `show servers state` of 10000 servers: how long, and the longest a request waits meanwhile
"""
import os, re, resource, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time

PORT = int(os.environ.get("PORT", 21970))  # another for a second run beside it
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
kind, binaries = sys.argv[1], sys.argv[2:]
folder = tempfile.mkdtemp(prefix="large-")
BASE = "global\n maxconn 500\n stats socket %s/sock level admin\n stats timeout 300s\n" % folder
DEFAULTS = "defaults\n mode http\n timeout connect 5s\n timeout client 300s\n timeout server 300s\n"
READY = f"frontend ready\n bind 127.0.0.1:{PORT}\n http-request return status 200\n"


def rss(pid):
    return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1]) / 1024


def cpu(pid):
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def get(port=PORT, path="/", timeout=30):
    with socket.create_connection(("127.0.0.1", port), timeout) as s:
        s.sendall(b"GET %s HTTP/1.0\r\n\r\n" % path.encode())
        answer = s.recv(100)
        if not answer:
            raise OSError("closed")
        return answer


class Proxy:
    def __init__(self, binary, config, *args):
        path = folder + "/cfg"
        open(path, "w").write(config)
        begin = time.time()
        self.process = subprocess.Popen([binary, *args, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while True:
            if self.process.poll() is not None or time.time() - begin > 60:
                self.process.kill()
                sys.exit(f"{binary} did not start: exit {self.process.wait()}")
            try:
                get()
                break
            except OSError:
                time.sleep(0.01)
        self.ready = time.time() - begin
        self.pid = self.process.pid

    def stop(self):
        self.process.kill()
        self.process.wait()


def cli(command, path=None, chunk=1 << 16):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path or folder + "/sock")
    s.sendall(command.encode() + b"\n")
    size = 0
    while data := s.recv(chunk):
        size += len(data)
    return size


class Waits:
    """One request after another until stopped; the longest and how many failed."""

    def __init__(self):
        self.longest, self.failed, self.made, self.going = 0, 0, 0, True
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        while self.going:
            begin = time.time()
            try:
                get()
            except OSError:
                self.failed += 1
            self.made += 1
            self.longest = max(self.longest, time.time() - begin)
            time.sleep(0.002)

    def stop(self):
        self.going = False
        self.thread.join()
        return f"longest request {self.longest * 1000:.0f} ms, {self.failed} of {self.made} failed"


def certs(binary):
    crts = folder + "/crts"
    if not os.path.isdir(crts):
        os.mkdir(crts)
        key = folder + "/key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key], check=True, capture_output=True)
        for i in range(1000):
            pem = subprocess.run(["openssl", "req", "-x509", "-key", key, "-days", "3", "-subj", f"/CN=c{i:04}.test"], check=True, capture_output=True).stdout
            open(f"{crts}/c{i:04}.pem", "wb").write(pem + open(key, "rb").read())
    port = PORT + 1
    config = BASE + DEFAULTS + READY + f"frontend t\n bind 127.0.0.1:{port} ssl crt {crts}/\n http-request return status 200\n"
    proxy = Proxy(binary, config)
    out = f"ready {proxy.ready:.2f} s, memory {rss(proxy.pid):.0f} MB"
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    for name in ["c0000.test", "c0999.test", "no.such"] * 2:
        before = cpu(proxy.pid)
        for _ in range(1500):
            with socket.create_connection(("127.0.0.1", port), 10) as s:
                with context.wrap_socket(s, server_hostname=name):
                    pass
        out += f"; {name}: {(cpu(proxy.pid) - before) / 1500 * 1e6:.0f} us of CPU a handshake"
    proxy.stop()
    return out


def table(binary):
    count = 1_000_000
    config = BASE + DEFAULTS + READY + "backend t\n stick-table type string len 32 size 2m expire 60s store conn_cnt\n"
    proxy = Proxy(binary, config)
    empty = rss(proxy.pid)
    s = socket.socket(socket.AF_UNIX)
    s.connect(folder + "/sock")
    s.sendall(b"prompt i\n")

    def drain():
        while s.recv(1 << 16):
            pass

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    begin, used = time.time(), cpu(proxy.pid)
    for start in range(0, count, 1000):
        s.sendall(b"".join(b"set table t key k%d data.conn_cnt 1\n" % i for i in range(start, start + 1000)))
    s.sendall(b"quit\n")
    reader.join()
    inserted, used = time.time() - begin, cpu(proxy.pid) - used
    full = rss(proxy.pid)
    waits = Waits()
    begin, before = time.time(), cpu(proxy.pid)
    size = cli("show table t")
    shown = time.time() - begin
    shown_cpu = cpu(proxy.pid) - before
    meanwhile = waits.stop()
    time.sleep(max(0, 60 - (time.time() - begin) - inserted))
    waits = Waits()
    before = cpu(proxy.pid)
    while True:
        s = socket.socket(socket.AF_UNIX)
        s.connect(folder + "/sock")
        s.sendall(b"show table\n")
        if b"used:0" in s.recv(4096):
            break
        time.sleep(1)
    time.sleep(3)
    expiry_cpu = cpu(proxy.pid) - before
    after = waits.stop()
    out = (f"{(full - empty) * 1048576 / count:.0f} B an entry ({full:.0f} MB in all), inserted in {inserted:.1f} s ({used:.1f} s of CPU), "
           f"show table {shown:.1f} s ({shown_cpu:.1f} s of CPU, {size >> 20} MB; {meanwhile}), expiry {expiry_cpu:.1f} s of CPU, then {rss(proxy.pid):.0f} MB; {after}")
    proxy.stop()
    return out


def cache(binary):
    body = folder + "/body"
    open(body, "wb").write(b"x" * 16000)
    origin, front = PORT + 1, PORT + 2
    config = BASE + DEFAULTS + READY + f"""cache c
 total-max-size 100
 max-object-size 100000
 max-age 3600
frontend origin
 bind 127.0.0.1:{origin}
 http-request return status 200 content-type text/plain file {body} hdr cache-control max-age=3600
frontend f
 bind 127.0.0.1:{front}
 default_backend b
backend b
 filter cache c
 http-request cache-use c
 http-response cache-store c
 server s 127.0.0.1:{origin}
"""
    proxy = Proxy(binary, config)
    empty = rss(proxy.pid)

    def fetch(first, count):
        s = socket.create_connection(("127.0.0.1", front), 30)
        buffer = b""
        for i in range(first, first + count):
            s.sendall(b"GET /%d HTTP/1.1\r\nHost: a\r\n\r\n" % i)
            while (at := buffer.find(b"\r\n\r\n")) < 0 or len(buffer) < at + 4 + 16000:
                buffer += s.recv(1 << 16)
            buffer = buffer[at + 4 + 16000:]
        s.close()

    used = cpu(proxy.pid)
    fetch(0, 8000)
    used = cpu(proxy.pid) - used
    out = f"{empty:.0f} MB empty, {rss(proxy.pid):.0f} MB filled, {used:.1f} s of CPU for 8000 objects of 16 kB"
    proxy.stop()
    return out


def frontends(binary):
    # Room for the descriptors: ours has several for each listener.
    config = BASE.replace("maxconn 500", "maxconn 6000") + DEFAULTS + READY + "".join(f"frontend f{i}\n bind 127.0.0.1:{PORT + 10 + i}\n default_backend b\n" for i in range(1000)) + "backend b\n server s 127.0.0.1:1\n"
    proxy = Proxy(binary, config)
    time.sleep(2)
    out = f"ready {proxy.ready:.2f} s, memory {rss(proxy.pid):.0f} MB"
    proxy.stop()
    return out


def backends(count):
    return "".join(f"backend b{i}\n server s1 127.0.0.1:{1000 + i % 60000} check\n server s2 127.0.0.2:{1000 + i % 60000} check\n" for i in range(count))


def reload(binary):
    master = folder + "/master"
    proxy = Proxy(binary, BASE + DEFAULTS + READY + backends(5000), "-W", "-S", master)
    time.sleep(3)

    def processes():
        found = [proxy.pid]
        for pid in found:
            found += map(int, open(f"/proc/{pid}/task/{pid}/children").read().split())
        return found

    def total():
        sizes = []
        for pid in processes():
            try:
                sizes.append(rss(pid))
            except (OSError, TypeError):
                pass
        return sum(sizes)

    before, most, waits = total(), 0, Waits()
    begin = time.time()
    proxy.process.send_signal(signal.SIGUSR2)
    old = processes()[1:]
    while time.time() - begin < 8:
        try:
            most = max(most, total())
        except OSError:
            pass
        time.sleep(0.02)
    out = f"{before:.0f} MB before (both processes), at most {most:.0f} MB during the reload; {waits.stop()}; {len(processes()) - 1} workers after"
    for pid in processes()[1:] + old:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    proxy.stop()
    return out


def stats(binary):
    config = BASE + DEFAULTS + READY + "backend b\n" + "".join(f" server s{i} 127.0.{i // 250}.{1 + i % 250}:{1000 + i % 60000}\n" for i in range(10000))
    proxy = Proxy(binary, config)
    out = ""
    for command in ["show stat", "show servers state"]:
        waits = Waits()
        time.sleep(0.3)
        before, begin = cpu(proxy.pid), time.time()
        for _ in range(5):
            size = cli(command)
        took, used = (time.time() - begin) / 5, (cpu(proxy.pid) - before) / 5
        out += f"{command}: {took * 1000:.0f} ms ({used * 1000:.0f} of CPU, {size >> 10} kB; {waits.stop()}). "
    proxy.stop()
    return out


try:
    for binary in binaries:
        print(f"{kind} {binary}: {globals()[kind](os.path.abspath(binary))}", flush=True)
finally:
    shutil.rmtree(folder)
