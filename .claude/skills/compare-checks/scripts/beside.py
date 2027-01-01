#!/usr/bin/env python3
"""p50, p90 and p99 of light requests (a `return` on a kept connection) beside checked servers, the builds
in turn and in turned order:
  quiet.sh python3 -B beside.py SERVER NAME=BINARY... [--rounds=3] [--secs=8] [--servers=1000] [--inter=100ms]
        [--kind=tcp|agent] [--threads=1]
SERVER answers the checks (the reference). Give a second copy of a build as `twin`. At a load of 10 on four cores
the reference and ours both show p99 around 5 ms: the figures say something only on a quieter machine."""
import os, socket, subprocess, sys, tempfile, time, collections
import agent_server
server = sys.argv[1]
bins = dict(a.split("=", 1) for a in sys.argv[2:] if not a.startswith("--"))
o = dict(a[2:].split("=", 1) for a in sys.argv[2:] if a.startswith("--"))
secs, rounds = float(o.get("secs", 8)), int(o.get("rounds", 3))
servers, inter, kind = int(o.get("servers", 1000)), o.get("inter", "100ms"), o.get("kind", "tcp")
threads = int(o.get("threads", 1))
def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
with tempfile.TemporaryDirectory() as w:
    port, agent = free(), free()
    g, f = agent_server.sections(w, agent) if kind == "agent" else ("", "")
    open(w+"/s.cfg", "w").write(f"global\n{g}  maxconn 20000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port} backlog 4096\n  http-request return status 200\n{f}")
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    a = subprocess.Popen(["taskset", "-c", "3", server, "-db", "-f", w+"/s.cfg"], **q)
    res = collections.defaultdict(list)
    try:
        for r in range(rounds):
            names = list(bins) if r % 2 == 0 else list(bins)[::-1]
            for name in names:
                front = free()
                how = f"agent-check agent-port {agent} agent-inter {inter}" if kind == "agent" else f"check inter {inter}"
                lines = "".join(f"  server s{i} 127.0.0.1:{port} {how}\n" for i in range(servers))
                open(w+"/c.cfg", "w").write(f"global\n  maxconn 4000\n  nbthread {threads}\n{os.environ.get("G","")}defaults\n  mode http\n  timeout client 30s\n  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{front}\n  http-request return status 200\nbackend b\n{lines}")
                p = subprocess.Popen(["taskset", "-c", "0,2" if threads > 1 else "0", bins[name], "-db", "-f", w+"/c.cfg"], **q)
                time.sleep(3)
                c = socket.create_connection(("127.0.0.1", front))
                os.sched_setaffinity(0, {1})
                lat = []
                end = time.monotonic() + secs
                while time.monotonic() < end:
                    t = time.perf_counter()
                    c.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                    d = b""
                    while b"\r\n\r\n" not in d:
                        d += c.recv(4096)
                    lat.append((time.perf_counter() - t) * 1e3)
                    time.sleep(0.001)
                c.close(); p.kill(); p.wait()
                lat.sort()
                row = (lat[len(lat)//2], lat[int(len(lat)*.9)], lat[int(len(lat)*.99)], len(lat))
                res[name].append(row)
                print(f"{name}: p50 {row[0]:.3f} p90 {row[1]:.3f} p99 {row[2]:.3f} ms, {row[3]} requests", flush=True)
    finally:
        a.kill(); a.wait()
    for name, rows in res.items():
        m = lambda i: sorted(r[i] for r in rows)[len(rows)//2]
        print(f"median {name}: p50 {m(0):.3f} p90 {m(1):.3f} p99 {m(2):.3f}")
