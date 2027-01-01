#!/usr/bin/env python3
"""What an idle proxy with many checked servers costs a second: returns from `epoll_wait`, wake-ups (context
switches) and CPU, the builds in turn.
  quiet.sh python3 -B wake.py SERVER NAME=BINARY... [--servers=100,1000] [--inter=100ms,2s] [--threads=1,4]
        [--secs=6] [--check=tcp|http|agent] [--settle=SECONDS] [--client=idle]
`--client=idle` holds a client connection which asks nothing open all the time.
SERVER is a haproxy which answers the checks (the reference). The counts settle only as checks fall into batches:
give `--settle` (default 4) more than a few intervals. CPU and switches are read from /proc without strace; the
calls of `epoll_wait` are counted with `strace -c` over as long again."""
import os, signal, socket, subprocess, sys, tempfile, time
import agent_server

server = sys.argv[1]
bins = dict(a.split("=", 1) for a in sys.argv[2:] if not a.startswith("--"))
opts = dict(a[2:].split("=", 1) for a in sys.argv[2:] if a.startswith("--"))
secs, settle = float(opts.get("secs", 6)), float(opts.get("settle", 4))
client = opts.get("client")
many = os.cpu_count() or 1


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pin(cpus):
    return ["taskset", "-c", cpus] if many >= 4 else []


def used(pid):
    cpu = switches = 0
    for task in os.listdir(f"/proc/{pid}/task"):
        try:
            cpu += int(open(f"/proc/{pid}/task/{task}/schedstat").read().split()[0])
            for line in open(f"/proc/{pid}/task/{task}/status"):
                if "ctxt_switches" in line:
                    switches += int(line.split()[1])
        except OSError:
            pass
    return cpu / 1e9, switches


with tempfile.TemporaryDirectory() as work:
    port = free()
    cfg = f"{work}/server.cfg"
    agent = free()
    agents = opts.get("check") == "agent"
    globals_, frontend = agent_server.sections(work, agent) if agents else ("", "")
    open(cfg, "w").write(f"global\n{globals_}  maxconn 20000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 10s\n"
                         f"  timeout server 10s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port} backlog 4096\n"
                         f"  http-request return status 200\n{frontend}")
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    answering = subprocess.Popen(pin("3") + [server, "-db", "-f", cfg], **quiet)
    try:
        print(f"{'servers':>7} {'inter':>6} {'thr':>3} {'build':<10} {'epoll_wait/s':>12} {'switches/s':>10} {'CPU ms/s':>9}")
        for servers in map(int, opts.get("servers", "100,1000").split(",")):
            for inter in opts.get("inter", "100ms,2s").split(","):
                for threads in map(int, opts.get("threads", "1,4").split(",")):
                    for name, binary in bins.items():
                        how = f"agent-check agent-port {agent} agent-inter {inter}" if agents else f"check inter {inter}"
                        lines = "".join(f"  server s{i} 127.0.0.1:{port} {how}\n" for i in range(servers))
                        check = "  option httpchk\n" if opts.get("check") == "http" else ""
                        cfg = f"{work}/{name}.cfg"
                        front = free()
                        open(cfg, "w").write(f"global\n  maxconn 4000\n  nbthread {threads}\ndefaults\n  mode http\n"
                                             "  timeout client 5m\n  timeout server 10s\n  timeout connect 5s\n"
                                             f"frontend f\n  bind 127.0.0.1:{front}\nbackend b\n{check}{lines}")
                        p = subprocess.Popen(pin("0-2" if threads > 1 else "0") + [binary, "-db", "-f", cfg], **quiet)
                        held = None
                        if client:
                            time.sleep(0.5)
                            held = socket.create_connection(("127.0.0.1", front))
                        time.sleep(settle)
                        if p.poll() is not None:
                            sys.exit(f"{name} ended: {p.returncode}")
                        cpu, switches = used(p.pid)
                        time.sleep(secs)
                        cpu2, switches2 = used(p.pid)
                        trace = f"{work}/strace"
                        t = subprocess.Popen(["strace", "-f", "-c", "-e", "trace=epoll_wait,epoll_pwait,epoll_pwait2",
                                              "-p", str(p.pid), "-o", trace], stderr=subprocess.DEVNULL)
                        time.sleep(secs)
                        t.send_signal(signal.SIGINT)
                        t.wait()
                        calls = sum(int(f[3]) for f in map(str.split, open(trace))
                                    if f and f[-1].startswith("epoll"))
                        p.kill()
                        p.wait()
                        if held:
                            held.close()
                        print(f"{servers:>7} {inter:>6} {threads:>3} {name:<10} {calls / secs:12.1f} "
                              f"{(switches2 - switches) / secs:10.1f} {(cpu2 - cpu) / secs * 1e3:9.2f}", flush=True)
    finally:
        answering.kill()
        answering.wait()
