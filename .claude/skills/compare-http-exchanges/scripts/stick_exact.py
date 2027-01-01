#!/usr/bin/env python3
"""Four threads, few keys, many requests at once: every request is tracked twice by a header and stored by `stick on`;
the counts and rates of `show table` at the end must be exact, and are to be compared between the builds.
  python3 -B stick_exact.py NAME=BINARY..."""
import os, re, socket, subprocess, sys, tempfile, time, shutil
N, KEYS, C = 40000, 5, 20
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
for arg in sys.argv[1:]:
    name, binary = arg.split("=")
    d = tempfile.mkdtemp(prefix="stick-exact-"); fe, be = free(), free()
    T = "type string len 16 size 100 expire 10m store http_req_cnt,http_req_rate(10m),conn_cur,conn_cnt,conn_rate(10m)"
    open(d + "/c.cfg", "w").write(f"""global
  nbthread 4
  stats socket {d}/s level admin
defaults
  mode http
  timeout client 30s
  timeout server 30s
  timeout connect 5s
frontend f
  bind 127.0.0.1:{fe}
  stick-table {T}
  http-request track-sc0 req.hdr(x-k)
  http-request track-sc1 req.hdr(x-k) table u
  default_backend b
backend u
  stick-table {T}
backend b
  stick-table type ip size 100 expire 10m
  stick on src
  server s 127.0.0.1:{be}
frontend srv
  bind 127.0.0.1:{be}
  http-request return status 200
""")
    p = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            if os.path.exists(d + "/s"): break
            time.sleep(0.05)
        time.sleep(0.2)
        hs = [subprocess.Popen(["h2load", "--h1", f"-c{C}", "-t1", f"-n{N}", "-H", f"x-k: key{k}", f"http://127.0.0.1:{fe}/"], stdout=subprocess.PIPE, text=True) for k in range(KEYS)]
        ok = sum(f"{N} succeeded" in h.communicate(timeout=90)[0] for h in hs)
        time.sleep(1.5)
        out = []
        for t in ("f", "u", "b"):
            s = socket.socket(socket.AF_UNIX); s.connect(d + "/s"); s.sendall(f"show table {t}\n".encode())
            data = b""
            while (r := s.recv(65536)): data += r
            lines = data.decode().split("\n")
            out.append(sorted(re.sub(r"^0x[0-9a-f]+: | exp=\d+| shard=\d+", "", l) for l in lines[1:] if l))
        print(name, "loads ok", ok, "of", KEYS)
        for t, rows in zip("fub", out):
            for row in rows: print(" ", t, row)
    finally:
        p.kill(); p.wait(); shutil.rmtree(d)
