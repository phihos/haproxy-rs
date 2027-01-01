#!/usr/bin/env python3
"""usage: download_sums.py BINARY

Responses of 1 MB, by length and in chunks of odd sizes, some read slowly, 16 at a time, through no filter, bwlim-out
(fast and slow), compression, both and a cache, over HTTP/1 and HTTP/2: every body is compared by its checksum.
Needs curl. `checked_load.py` does the same with many small ones."""
import hashlib, os, random, resource, shutil, socket, subprocess, sys, tempfile, threading, time, gzip
from concurrent.futures import ThreadPoolExecutor
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
threading.stack_size(1 << 19)
d = tempfile.mkdtemp(prefix="sums-")
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
body = random.Random(7).randbytes(1 << 19) + b"abcdefgh " * 60000
want = hashlib.sha256(body).hexdigest()
open(d + "/body", "wb").write(body)
S = free()
kinds = {"none": "", "bwlim": " filter bwlim-out o default-limit 1000m default-period 1s\n http-response set-bandwidth-limit o\n",
         "bwlim-slow": " filter bwlim-out o default-limit 8m default-period 100ms\n http-response set-bandwidth-limit o\n",
         "comp": " filter compression\n compression algo gzip\n compression type text/plain\n",
         "cache": " http-request cache-use c\n http-response cache-store c\n",
         "bwlim_comp": " filter bwlim-out o default-limit 1000m default-period 1s\n filter compression\n compression algo gzip\n http-response set-bandwidth-limit o\n"}
ports = {k: free() for k in kinds}
cfg = "global\n nbthread 2\n maxconn 500\ncache c\n total-max-size 64\n max-object-size 4000000\n max-age 600\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
for k, rules in kinds.items():
    cfg += f"frontend f{k}\n bind 127.0.0.1:{ports[k]}\n{rules} default_backend b\n"
    cfg += f"frontend h{k}\n bind 127.0.0.1:{ports[k] + 10000 if ports[k] + 10000 < 65000 else ports[k] - 10000} proto h2\n{rules} default_backend b\n"
cfg += f"backend b\n server s 127.0.0.1:{S}\n"
open(d + "/c.cfg", "w").write(cfg)
def serve():
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", S)); l.listen(100)
    def one(c):
        f = c.makefile("rb")
        while True:
            line = f.readline()
            if not line: return
            path = line.split()[1]
            while f.readline() not in (b"\r\n", b""): pass
            head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncache-control: max-age=60\r\n"
            if b"chunk" in path:
                c.sendall(head + b"transfer-encoding: chunked\r\n\r\n")
                at = 0; r = random.Random(line)
                while at < len(body):
                    n = r.choice([1, 100, 15000, 16384, 70000]); p = body[at:at + n]; at += n
                    c.sendall(b"%x\r\n%s\r\n" % (len(p), p))
                c.sendall(b"0\r\n\r\n")
            else:
                c.sendall(head + b"content-length: %d\r\n\r\n" % len(body) + body)
    while True:
        threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
p = subprocess.Popen([sys.argv[1], "-db", "-f", d + "/c.cfg"])
time.sleep(0.5)
bad = 0
try:
    for k, port in ports.items():
        for proto in ("h1", "h2"):
            prt = port if proto == "h1" else (port + 10000 if port + 10000 < 65000 else port - 10000)
            def get(i):
                out = d + f"/o{proto}{k}{i}"
                path = f"/{'chunk' if i % 2 else 'len'}{i % 7}"
                args = ["curl", "-s", "--max-time", "40", "--compressed", "-o", out, f"http://127.0.0.1:{prt}{path}"]
                if proto == "h2": args.insert(1, "--http2-prior-knowledge")
                if i % 5 == 4: args += ["--limit-rate", "4M"]
                rc = subprocess.run(args).returncode
                ok = rc == 0 and hashlib.sha256(open(out, "rb").read()).hexdigest() == want
                if not ok and os.path.exists(out): rc = (rc, os.path.getsize(out), len(body))
                os.path.exists(out) and os.unlink(out)
                return ok, rc
            with ThreadPoolExecutor(16) as pool:
                got = list(pool.map(get, range(64)))
            wrong = [rc for ok, rc in got if not ok]
            bad += len(wrong)
            print(f"{k:11} {proto} 64 requests, {len(wrong)} wrong {wrong[:5]}", flush=True)
    print("wrong in all:", bad, "alive:", p.poll() is None)
finally:
    p.kill(); p.wait(); shutil.rmtree(d)
