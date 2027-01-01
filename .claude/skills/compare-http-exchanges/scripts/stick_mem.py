#!/usr/bin/env python3
"""Memory and time of an entry of a stick table: N entries (1,000,000) set over the CLI, by kind of table.
  python3 -B stick_mem.py NAME=BINARY..."""
import os, socket, subprocess, sys, time, tempfile, resource, struct, shutil
resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
N = int(os.environ.get("N", 1000000))
TABLES = {"ip": "type ip size 2m expire 30m store http_req_cnt,http_req_rate(10s),conn_cur",
          "str": "type string len 64 size 2m expire 30m store http_req_cnt,http_req_rate(10s),conn_cur",
          "stick": "type ip size 2m expire 30m store server_id"}
def key(kind, i):
    if kind == "str":
        return "user-%012d-session" % i
    return socket.inet_ntoa(struct.pack(">I", 0x0a000000 + i))
def rss(p):
    return int(open(f"/proc/{p.pid}/status").read().split("VmRSS:")[1].split()[0]) * 1024
for kind, table in TABLES.items():
    for arg in sys.argv[1:]:
        name, binary = arg.split("=")
        d = tempfile.mkdtemp(prefix="stick-mem-")
        open(d + "/c.cfg", "w").write(f"global\n  stats socket {d}/s level admin\n  stats timeout 10m\ndefaults\n  mode http\n  timeout client 10m\n  timeout server 10m\n  timeout connect 5s\nbackend t\n  stick-table {table}\n")
        p = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(200):
                if os.path.exists(d + "/s"): break
                time.sleep(0.05)
            s = socket.socket(socket.AF_UNIX); s.connect(d + "/s"); s.sendall(b"prompt\n")
            def ask(data, want):
                s.sendall(data); got = 0; tail = b""
                while got < want:
                    r = s.recv(1 << 16)
                    assert r, "closed"
                    got += (tail + r).count(b"\n> "); tail = (tail + r)[-2:]
                    if tail.endswith(b"\n> "): tail = b""
            ask(b"", 0); time.sleep(0.5)
            start = rss(p); t = time.time()
            field = "data.server_id" if kind == "stick" else "data.http_req_cnt"
            for at in range(0, N, 1000):
                cmd = "".join(f"set table t key {key(kind, i)} {field} 1\n" for i in range(at, min(at + 1000, N)))
                ask(cmd.encode(), min(1000, N - at))
            took = time.time() - t
            full = rss(p)
            s2 = socket.socket(socket.AF_UNIX); s2.connect(d + "/s"); s2.sendall(b"show table\n"); head = s2.recv(4096).decode().strip()
            print(f"{kind:6}{name:6} {(full - start) / N:7.1f} bytes an entry, {took / N * 1e6:5.2f} us to set one; {head}", flush=True)
        finally:
            p.kill(); p.wait()
            shutil.rmtree(d)
