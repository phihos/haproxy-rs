#!/usr/bin/env python3
"""Wake-ups (context switches) and CPU of idle proxies with many checked servers, all builds at once, so that the load
of the machine is the same for each; the median and range over rounds, each round with new processes:
  quiet.sh python3 -B wake_side.py SERVER NAME=BINARY... [--servers=100] [--inter=100ms] [--threads=4] [--rounds=8]
        [--secs=5] [--settle=15] [--client=idle]
SERVER is a haproxy which answers the checks (the reference), one for each build. Give a copy of one build as `twin`.
`--client=idle` holds a client connection which asks nothing. No strace, which changes the batches."""
import os, random, socket, statistics, subprocess, sys, tempfile, time

server = sys.argv[1]
bins = dict(a.split("=", 1) for a in sys.argv[2:] if not a.startswith("--"))
o = dict(a[2:].split("=", 1) for a in sys.argv[2:] if a.startswith("--"))
servers, inter, threads = int(o.get("servers", 100)), o.get("inter", "100ms"), int(o.get("threads", 4))
rounds, secs, settle = int(o.get("rounds", 8)), float(o.get("secs", 5)), float(o.get("settle", 15))
client = o.get("client")
TIMEOUTS = "  mode http\n  timeout client 5m\n  timeout server 10s\n  timeout connect 5s\n"


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pin(cpus):
    return ["taskset", "-c", cpus] if (os.cpu_count() or 1) >= 4 else []


def used(pid):
    cpu = switches = 0
    for task in os.listdir(f"/proc/{pid}/task"):
        cpu += int(open(f"/proc/{pid}/task/{task}/schedstat").read().split()[0])
        for line in open(f"/proc/{pid}/task/{task}/status"):
            if "ctxt_switches" in line:
                switches += int(line.split()[1])
    return cpu / 1e9, switches


results = {name: [] for name in bins}
quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with tempfile.TemporaryDirectory() as work:
    for _ in range(rounds):
        proxies, others, held = {}, [], []
        try:
            for name in random.sample(list(bins), len(bins)):
                port, front = free(), free()
                open(f"{work}/s.cfg", "w").write(
                    f"global\n  maxconn 4000\n  nbthread 1\ndefaults\n{TIMEOUTS}frontend f\n"
                    f"  bind 127.0.0.1:{port} backlog 4096\n  http-request return status 200\n")
                others.append(subprocess.Popen(pin("3") + [server, "-db", "-f", f"{work}/s.cfg"], **quiet))
                time.sleep(0.2)
                lines = "".join(f"  server s{i} 127.0.0.1:{port} check inter {inter}\n" for i in range(servers))
                open(f"{work}/{name}.cfg", "w").write(
                    f"global\n  maxconn 4000\n  nbthread {threads}\ndefaults\n{TIMEOUTS}frontend f\n"
                    f"  bind 127.0.0.1:{front}\n  http-request return status 200\nbackend b\n{lines}")
                proxies[name] = subprocess.Popen(
                    pin("0-2") + [bins[name], "-db", "-f", f"{work}/{name}.cfg"], **quiet)
                if client:
                    time.sleep(0.5)
                    held.append(socket.create_connection(("127.0.0.1", front)))
            time.sleep(settle)
            before = {n: used(p.pid) for n, p in proxies.items()}
            time.sleep(secs)
            for name, p in proxies.items():
                cpu, switches = used(p.pid)
                results[name].append(((switches - before[name][1]) / secs, (cpu - before[name][0]) / secs * 1e3))
        finally:
            for p in list(proxies.values()) + others:
                p.kill()
                p.wait()
            for c in held:
                c.close()
print(f"servers={servers} inter={inter} threads={threads} client={client} rounds={rounds}")
for name, rows in results.items():
    switches, cpu = sorted(r[0] for r in rows), sorted(r[1] for r in rows)
    print(f"{name:<8} switches/s {statistics.median(switches):7.1f} [{switches[0]:.0f}..{switches[-1]:.0f}]"
          f"  CPU ms/s {statistics.median(cpu):6.2f} [{cpu[0]:.1f}..{cpu[-1]:.1f}]")
