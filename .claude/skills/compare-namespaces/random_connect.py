#!/usr/bin/env python3
"""random_connect.py <reference haproxy> <our haproxy> [seed [cases]]  (as root)
Servers which fail to be connected to in every way, mixed at random with those which answer: status, termination state,
retries, addresses in the log and the counters of `show stat`."""
import os, random, re, shutil, signal, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab

lab.enter()
TMP = tempfile.mkdtemp(prefix="connect-rnd-")
BINS = [shutil.copy(b, f"{TMP}/h{i}") for i, b in enumerate(sys.argv[1:3])]
for b in BINS:
    subprocess.run(["strip", b], check=True)
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
CASES = int(sys.argv[4]) if len(sys.argv) > 4 else 60
open("/run/netns/file", "w").close()
for ns in (None, "a"):
    lab.serve(ns, 9000, "in-" + str(ns))
SERVERS = [
    "127.0.0.1:9000", "127.0.0.1:9000 namespace a", "127.0.0.1:9000 namespace file", "127.0.0.1:9001",
    "unix@/nonexistent", "127.0.0.1:9000 source 10.9.9.9", "127.0.0.1:9000 source 127.0.0.1 usesrc hdr_ip(x-none)",
    "127.0.0.1:9001 namespace a", "127.0.0.1:9000 maxconn 1",
]
STATS = "scur smax stot econ eresp wretr wredis lbtot eint connect reuse lastsess rate_max".split()


def config(rng):
    mode = rng.choice(["http", "http", "tcp"])
    lines = ["global", "    nbthread 1", f"    stats socket {TMP}/cli level admin", "    log stdout format raw local0",
             "defaults", f"    mode {mode}", "    log global", "    timeout connect 100ms", "    timeout client 2s",
             "    timeout server 2s", '    log-format "%ST %ts %rc %sc %B %si:%sp %Tw/%Tc %s"',
             "frontend f", "    bind 127.0.0.1:8000", "    default_backend x", "backend x",
             f"    retries {rng.randrange(3)}", "    balance " + rng.choice(["first", "source"])]
    if rng.random() < 0.4:
        lines.append("    option redispatch" + rng.choice(["", " 1", " -1"]))
    for i in range(rng.randrange(1, 4)):
        server = rng.choice(SERVERS)
        if mode == "http" and rng.random() < 0.2 and "maxconn" not in server:
            server += " proto h2"
        lines.append(f"    server s{i} {server}")
    return "\n".join(lines) + "\n"


def one(binary, cfg):
    open(f"{TMP}/c.cfg", "w").write(cfg)
    out = open(f"{TMP}/out", "w+")
    p = subprocess.Popen([binary, "-f", f"{TMP}/c.cfg", "-db"], stdout=out, stderr=out)
    got = []
    try:
        time.sleep(0.25)
        for _ in range(3):
            # A server which speaks no HTTP/2 to an `h2` line is waited for.
            got.append(lab.ask(None, 8000).split(" <")[0])
            time.sleep(0.05)
        time.sleep(0.15)
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        s.connect(f"{TMP}/cli")
        s.sendall(b"show stat\n")
        data = b""
        while part := s.recv(65536):
            data += part
        rows = [l.split(",") for l in data.decode().splitlines() if "," in l]
        for row in rows[1:]:
            stat = dict(zip(rows[0], row))
            # Seconds since, which depend on when a second ends.
            stat["lastsess"] = "never" if stat.get("lastsess") == "-1" else "set"
            if row[1] in ("FRONTEND", "BACKEND"):
                # Whether one request's end has been seen before the next.
                stat["smax"] = stat["rate_max"] = "-"
            got.append(row[1] + " " + " ".join(f"{k}={stat.get(k)}" for k in STATS))
    except OSError as e:
        got.append(type(e).__name__)
    finally:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    out.seek(0)
    for line in out.read().splitlines():
        if re.match(r"\d|-1 ", line):
            # Times by the tenth of a second: a turn-around shows, noise not.
            got.append(re.sub(r" (\d+)/(-1|\d+) ", lambda m: " %d/%d " % tuple(round(int(t) / 100) for t in m.groups()), line))
        elif "ALERT" in line and ".main()" not in line or "server socket" in line or "Connect()" in line:
            got.append(re.sub(r"\(\d+\) ", "", line))
    return got


differing = []
try:
    rng = random.Random(SEED)
    for case in range(CASES):
        cfg = config(rng)
        # ONLY=n runs one case, ALL=1 prints all of both.
        if os.environ.get("ONLY") and case != int(os.environ["ONLY"]):
            continue
        a, b = one(BINS[0], cfg), one(BINS[1], cfg)
        if os.environ.get("ALL"):
            print(cfg, *[f"  R {l}" for l in a], *[f"  O {l}" for l in b], sep="\n")
        if a != b:
            differing.append(case)
            if os.environ.get("SHOW") or len(differing) <= int(os.environ.get("FIRST", "0")):
                print(f"-- case {case}", cfg[cfg.index("backend x"):], sep="\n")
                print(*[f"  R {l}" for l in a if l not in b], *[f"  O {l}" for l in b if l not in a], sep="\n")
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"seed {SEED}: {len(differing)} of {CASES} differ {differing}")
