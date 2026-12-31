#!/usr/bin/env python3
"""thread_counts.py NAME=BINARY... : 4 threads (T=N for others), 100000 requests; counters of show stat against what the client and the origin
counted, connections opened and reused (also as the origin, a script, counted them), and the most requests a
`maxconn 8` server had at once. Needs h2load. Takes half a minute a binary."""
import asyncio, os, socket, subprocess, sys, tempfile, threading, time, shutil, csv, io, re
from pathlib import Path
N = 100000
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
class Origin:
    def __init__(self):
        self.conns = self.now = self.most = self.requests = 0
        self.port = port(); ready = threading.Event()
        def run():
            async def serve(r, w):
                self.conns += 1
                try:
                    while True:
                        await r.readuntil(b"\r\n\r\n")
                        self.requests += 1; self.now += 1; self.most = max(self.most, self.now)
                        await asyncio.sleep(0)
                        self.now -= 1
                        w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                except Exception:
                    pass
                w.close()
            async def main():
                await asyncio.start_server(serve, "127.0.0.1", self.port, backlog=512); ready.set()
                await asyncio.Event().wait()
            asyncio.run(main())
        threading.Thread(target=run, daemon=True).start(); ready.wait()
def run(binary, extra):
    d = Path(tempfile.mkdtemp(prefix="check-")); o = Origin(); k = port()
    (d / "p.cfg").write_text(f"global\n  maxconn 2000\n  nbthread {os.environ.get("T","4")}\n  stats socket {d}/s level admin\ndefaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n  timeout queue 30s\nfrontend f\n  bind 127.0.0.1:{k}\n  default_backend b\nbackend b\n  server s 127.0.0.1:{o.port} {extra}\n")
    p = subprocess.Popen([binary, "-db", "-f", str(d / "p.cfg")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if (d / "s").exists(): break
            time.sleep(0.05)
        out = subprocess.run(["h2load", "--h1", "-c40", "-t2", f"-n{N}", f"http://127.0.0.1:{k}/"], capture_output=True, text=True, timeout=200).stdout
        done = re.search(r"(\d+) succeeded", out)[1]
        time.sleep(1)
        s = socket.socket(socket.AF_UNIX); s.connect(str(d / "s")); s.sendall(b"show stat\n"); got = b""
        while (x := s.recv(65536)): got += x
        rows = list(csv.DictReader(io.StringIO(got.decode().lstrip("# "))))
        f = {}
        for r in rows:
            cols = {"FRONTEND": "stot req_tot hrsp_2xx bin bout scur conn_tot", "BACKEND": "stot lbtot hrsp_2xx bin bout econ eresp wretr connect reuse qcur qmax smax",
                    "s": "stot lbtot hrsp_2xx bin bout connect reuse smax scur qmax"}[r["svname"]]
            f[r["svname"]] = " ".join(f"{c}={r[c]}" for c in cols.split())
        print(f"  h2load succeeded={done} origin conns={o.conns} requests={o.requests} most at once={o.most}")
        for k_, v in f.items(): print(f"  {k_}: {v}")
    finally:
        p.kill(); p.wait(); shutil.rmtree(d)
for spec in sys.argv[1:]:
    name, binary = spec.split("=", 1)
    for extra in ("", "maxconn 8"):
        print(name, extra or "(no maxconn)"); run(binary, extra)
