#!/usr/bin/env python3
"""Hits over h2c, TLS (HTTP/1 and HTTP/2) and behind filters, many at once, with slow readers; every body is compared.

    hitmany.py BINARY          prints only what is wrong, then `alive` and the proxy's descriptors

GLOBAL= adds a `global` line, KEYS= picks of h1 h2 tls tls1 comp bw trace, ONLYLOAD=1 runs h2load alone."""
import hashlib, os, random, shutil, socket, subprocess, sys, tempfile, time, resource, gzip
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
REF = "/home/user/upstream/ref/haproxy"
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
binary = os.path.abspath(sys.argv[1]); d = os.path.abspath(tempfile.mkdtemp(prefix="hitmany-"))
sizes = [1000, 16383, 16385, 40000, 100000, 1000000, 5000000]
body = {n: random.Random(n).randbytes(n) for n in sizes}
for n in sizes: open(f"{d}/b{n}", "wb").write(body[n])
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/k -out {d}/c -days 2 -subj /CN=localhost 2>/dev/null; cat {d}/c {d}/k > {d}/all.pem", shell=True, check=True)
o = port(); ports = {k: port() for k in ("h1", "h2", "tls", "comp", "bw", "trace")}
rules = "".join(f" http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/b{n} if {{ path /{n} }}\n" for n in sizes)
open(f"{d}/origin.cfg", "w").write(f"global\n tune.bufsize 5100000\ndefaults\n mode http\n timeout client 30s\nfrontend o\n bind 127.0.0.1:{o}\n{rules}")
cfg = f"global\n nbthread 4\n stats socket {d}/sock\n {os.environ.get('GLOBAL', '')}\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
def front(name, bind, extra=""):
    return f"frontend {name}\n bind 127.0.0.1:{ports[name]}{bind}\n{extra} default_backend be\n"
cfg += front("h1", "") + front("h2", " proto h2") + front("tls", f" ssl crt {d}/all.pem alpn h2,http/1.1")
cfg += front("comp", " proto h2", " compression algo gzip\n compression type text/plain\n")
cfg += front("bw", " proto h2", " filter bwlim-out l default-limit 100m default-period 1s\n http-response set-bandwidth-limit l\n")
cfg += front("trace", " proto h2", " filter trace quiet\n")
cfg += f"backend be\n http-request cache-use c\n http-response cache-store c\n server s 127.0.0.1:{o}\ncache c\n total-max-size 64\n max-object-size 5100000\n max-age 600\n"
open(f"{d}/cfg", "w").write(cfg)
origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=open(f"{d}/log", "w"), stderr=subprocess.STDOUT)
try:
    time.sleep(0.5)
    def url(k, n): return f"{'https' if k == 'tls' else 'http'}://127.0.0.1:{ports[k]}/{n}"
    def opts(k):
        return {"h1": [], "tls": ["-k", "--http2"], "tls1": ["-k", "--http1.1"]}.get(k, ["--http2-prior-knowledge"])
    def check(k, n, count, extra=(), label=""):
        kk = "tls" if k == "tls1" else k
        out = f"{d}/out"; os.makedirs(out, exist_ok=True)
        args = ["curl", "-s", "--parallel", "--parallel-max", "40", "--compressed"] + opts(k) + list(extra)
        if k == "comp": args += ["-H", "accept-encoding: gzip"]
        for i in range(count): args += ["-o", f"{out}/{i}", url(kk, n)]
        r = subprocess.run(args, timeout=100, capture_output=True)
        bad = 0
        for i in range(count):
            try: got = open(f"{out}/{i}", "rb").read()
            except OSError: got = None
            bad += got != body[n]
        shutil.rmtree(out)
        if bad or r.returncode: print(k, n, count, label, "bad", bad, "status", r.returncode)
    def leave(k, n, count):
        """Clients which read slowly and then go: what they got is the beginning of the body."""
        kk = "tls" if k == "tls1" else k
        out = f"{d}/out"; os.makedirs(out, exist_ok=True)
        args = ["curl", "-s", "--parallel", "--parallel-max", "40", "--limit-rate", "100k", "--max-time", "2"] + opts(k)
        for i in range(count): args += ["-o", f"{out}/{i}", url(kk, n)]
        subprocess.run(args, timeout=100, capture_output=True)
        files = [open(f"{out}/{f}", "rb").read() for f in os.listdir(out)]
        bad = sum(not body[n].startswith(got) for got in files)
        shutil.rmtree(out)
        if bad: print(k, n, count, "leaving: bad", bad)
    keys = os.environ.get("KEYS", "h1 h2 tls tls1 comp bw trace").split()
    for k in keys if not os.environ.get("ONLYLOAD") else []:
        for n in sizes:
            check(k, n, 2)
            check(k, n, 40 if n < 2000000 else 10)
        check(k, 1000000, 8, ["--limit-rate", "3M"], "slow")
        if k != "comp":
            leave(k, 5000000, 20)
            check(k, 5000000, 4, label="after leavers")
        print("done", k, flush=True)
    for k, opt in (("h2", ["-c", "50", "-m", "10"]), ("tls", ["-c", "50", "-m", "10"]), ("h2", ["-c", "100", "-m", "1", "-w", "14", "-W", "15"])):
        for n in (40000, 1000000):
            count = 2000 if n < 100000 else 300
            r = subprocess.run(["h2load", "-n", str(count), "-t", "2"] + opt + [url(k, n)], timeout=100, capture_output=True, text=True).stdout
            line = [l for l in r.splitlines() if l.startswith("requests:")] + [l for l in r.splitlines() if l.startswith("traffic:")]
            ok = f"{count} succeeded" in line[0] if line else False
            data = int(__import__("re").search(r"\((\d+)\) data", line[1])[1]) if len(line) > 1 else -1
            if not ok or data != count * n: print("h2load", k, n, opt, line)
    print("alive", proxy.poll() is None)
    print("fds", len(os.listdir(f"/proc/{proxy.pid}/fd")))
    e = [l for l in open(f"{d}/log").read().splitlines() if "panic" in l.lower()]
    if e: print(e[:5])
finally:
    proxy.kill(); origin.kill(); proxy.wait(); origin.wait(); shutil.rmtree(d)
