#!/usr/bin/env python3
"""When the checks reach the servers: the builds side by side, each with servers of its own.
  python3 -B times.py NAME=BINARY... [--secs=60] [--spread=PERCENT] [--kinds=plain,fast,agent,many]
`plain`: 20 servers, `inter 2s`. `fast`: 6 servers with `fastinter 500ms downinter 3s` which answer wrongly from a
quarter to half of the run. `agent`: 6 servers with `agent-inter 1500ms`. `many`: 100 servers, `inter 100ms`.
Printed for each: when the first checks came after the first of all (the spread at the start), the gaps between
two checks of a server (median, p5, p95 and, for `fast`, by what the server said), and the checks a server had
in the run, from which a drift shows."""
import os, random, selectors, socket, subprocess, sys, tempfile, time

bins = dict(a.split("=", 1) for a in sys.argv[1:] if not a.startswith("--"))
opts = dict(a[2:].split("=", 1) for a in sys.argv[1:] if a.startswith("--"))
secs = float(opts.get("secs", 60))
kinds = opts.get("kinds", "plain,fast,agent,many").split(",")
GROUPS = {"plain": (20, "inter 2s"), "fast": (6, "inter 2s fastinter 500ms downinter 3s rise 2 fall 3"),
          "agent": (6, "agent-check agent-inter 1500ms"), "many": (100, "inter 100ms")}
now = time.monotonic
sel = selectors.DefaultSelector()
seen = {}  # (build, kind, server) -> [(time, what was said)]


def listen():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(512)
    s.setblocking(False)
    return s


with tempfile.TemporaryDirectory() as work:
    configs = {}
    for build in bins:
        text = "global\n  nbthread 1\n  maxconn 1000\n"
        if "spread" in opts:
            text += f"  spread-checks {opts['spread']}\n"
        text += "defaults\n  mode tcp\n  timeout client 5s\n  timeout server 5s\n  timeout connect 3s\n  timeout check 3s\n"
        for kind in kinds:
            count, how = GROUPS[kind]
            text += f"backend {kind}\n"
            if kind == "fast":
                text += "  option tcp-check\n  tcp-check expect string ok\n"
            elif kind != "agent":
                # One which only connects is reset before the server accepts it.
                text += "  option tcp-check\n  tcp-check connect\n  tcp-check send x\n"
            for i in range(count):
                s = listen()
                port = s.getsockname()[1]
                sel.register(s, selectors.EVENT_READ, (build, kind, i))
                seen[build, kind, i] = []
                if kind == "agent":
                    text += f"  server s{i} 127.0.0.1:1 check inter 600s {how} agent-port {port}\n"
                else:
                    text += f"  server s{i} 127.0.0.1:{port} check {how}\n"
        with socket.socket() as s:  # without a listener the proxy refuses to start
            s.bind(("127.0.0.1", 0))
            text += f"frontend f\n  bind 127.0.0.1:{s.getsockname()[1]}\n"
        configs[build] = f"{work}/{build}.cfg"
        open(configs[build], "w").write(text)
    order = list(bins)
    random.shuffle(order)
    procs = [subprocess.Popen([bins[n], "-db", "-f", configs[n]], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) for n in order]
    began, open_ = now(), {}
    try:
        while now() - began < secs:
            for key, _ in sel.select(0.05):
                if key.data is None:
                    conn = key.fileobj
                    try:
                        gone = not conn.recv(4096)
                    except OSError:
                        gone = True
                    if gone:
                        sel.unregister(conn)
                        conn.close()
                    continue
                t = now() - began
                while True:
                    try:
                        conn, _ = key.fileobj.accept()
                    except BlockingIOError:
                        break
                    build, kind, i = key.data
                    bad = kind == "fast" and secs / 4 <= t < secs / 2
                    seen[key.data].append((t, "bad" if bad else "ok"))
                    conn.setblocking(False)
                    try:
                        if kind == "agent":
                            conn.send(b"up\n")
                            conn.shutdown(socket.SHUT_WR)
                        elif kind == "fast":
                            conn.send(b"no\n" if bad else b"ok\n")
                    except OSError:
                        pass
                    sel.register(conn, selectors.EVENT_READ, None)
    finally:
        for p in procs:
            p.kill()
            p.wait()


def q(values, x):
    values = sorted(values)
    return values[int(x * (len(values) - 1))] if values else float("nan")


for kind in kinds:
    for build in bins:
        servers = [seen[build, kind, i] for i in range(GROUPS[kind][0])]
        if not all(servers):
            print(kind, build, "a server without a check")
            continue
        first = min(s[0][0] for s in servers)
        starts = [(s[0][0] - first) * 1000 for s in servers]
        line = f"{kind:<6} {build:<8} start spread ms: median {q(starts, .5):7.1f} max {max(starts):7.1f} |"
        for said in ("ok", "bad"):
            gaps = [(b[0] - a[0]) * 1000 for s in servers for a, b in zip(s, s[1:]) if a[1] == said]
            if gaps:
                line += f" gap {said}: p5 {q(gaps, .05):7.1f} median {q(gaps, .5):7.1f} p95 {q(gaps, .95):7.1f} |"
        counts = [len(s) for s in servers]
        last = [(s[-1][0] - s[0][0]) * 1000 / max(1, len(s) - 1) for s in servers]
        line += f" checks {sum(counts) / len(counts):8.1f} a server, mean gap {sum(last) / len(last):8.2f}"
        if build != order[0] or True:
            print(line, flush=True)
