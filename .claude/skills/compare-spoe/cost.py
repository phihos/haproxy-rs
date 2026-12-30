#!/usr/bin/env python3
"""What `filter spoe` costs a request, and many requests waiting for a late agent. Release builds, a quiet machine, the
binaries in turns. Needs h2load and rustc (the agent is fastagent.rs).

    cost.py BINARY...
    THREADS=1 (also the longest wait of a small request on the thread)  SECONDS=4  WAITING=1000  ONLY=regex

none/one/five: no filter, one message, five messages of one event, over 1 and 40 connections: rate, CPU a request.
late: WAITING clients, the agent answers after 500 ms. mute: it never answers in time (`timeout processing 1s`).
"""
import os, re, resource, shutil, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
STALL = os.path.join(HERE, "../compare-http-exchanges/scripts/stall.py")
THREADS = int(os.environ.get("THREADS", 1))
SECONDS = int(os.environ.get("SECONDS", 4))
WAITING = int(os.environ.get("WAITING", 1000))
ONLY = re.compile(os.environ.get("ONLY", ""))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(binary, d, what, messages, connections, delay=0):
    if not ONLY.search(what):
        return
    front, ready, agent = free_port(), free_port(), free_port()
    spoe = f"    filter spoe engine e config {d}/spoe.conf\n" if messages else ""
    open(f"{d}/c.cfg", "w").write(f"""global
    nbthread {THREADS}
    maxconn 3000
    stats socket {d}/sock level admin
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 5s
frontend ready
    bind 127.0.0.1:{ready}
    http-request return status 200
frontend fe
    bind 127.0.0.1:{front}
{spoe}    http-request return status 200 content-type text/plain string ok hdr x-score %[var(sess.spoe.score)]
backend agents
    mode spop
    server a 127.0.0.1:{agent}
""")
    names = " ".join(f"m{i}" for i in range(messages))
    open(f"{d}/spoe.conf", "w").write(f"""[e]
spoe-agent ag
    messages {names}
    use-backend agents
    option var-prefix spoe
    timeout processing {'1s' if what.startswith('mute') else '2s'}
""" + "".join(f"spoe-message m{i}\n    args src url=path ua=req.hdr(user-agent)\n    event on-frontend-http-request\n"
              for i in range(messages)))
    a = subprocess.Popen([f"{d}/fastagent", str(agent), str(delay)], env=dict(os.environ, MALLOC_ARENA_MAX="1"))
    p = subprocess.Popen([binary, "-db", "-f", f"{d}/c.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    probe = None
    try:
        for _ in range(500):
            try:
                socket.create_connection(("127.0.0.1", ready), 1).close()
                break
            except OSError:
                time.sleep(0.01)

        def cpu():
            f = open(f"/proc/{p.pid}/stat").read().rsplit(") ", 1)[1].split()
            return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

        def faults():
            return int(open(f"/proc/{p.pid}/stat").read().rsplit(") ", 1)[1].split()[7])

        def rss():
            return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{p.pid}/status").read())[1]) // 1024

        if THREADS == 1:
            probe = subprocess.Popen([sys.executable, "-B", STALL, "probe"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, env=dict(os.environ, PORT=str(ready)))
            time.sleep(0.3)
            probe.stdin.write(b"m\n")
            probe.stdin.flush()
        before, start, faulted = cpu(), rss(), faults()
        load = subprocess.Popen(["h2load", "--h1", "-c", str(connections), "-D", str(SECONDS),
                                 f"http://127.0.0.1:{front}/"], stdout=subprocess.PIPE, text=True)
        most = start
        while load.poll() is None:
            most = max(most, rss())
            time.sleep(0.2)
        out = load.stdout.read()
        used = cpu() - before
        faulted = faults() - faulted
        wait = "-"
        if probe:
            probe.stdin.write(b"r\n")
            probe.stdin.flush()
            wait = "%.1f" % float(probe.stdout.readline())
        done = int(re.search(r"(\d+) done", out)[1])
        good = int(re.search(r"status codes: (\d+) 2xx", out)[1])
        rate = float(re.search(r"([\d.]+) req/s", out)[1])
        longest = re.search(r"time for request:\s+\S+\s+(\S+)", out)[1]
        time.sleep(1)
        print(f"  {what:12} c={connections:<5} req/s {rate:7.0f}  cpu us/req {used / max(done, 1) * 1e6:6.1f}  "
              f"faults/req {faulted / max(done, 1):5.2f}  "
              f"longest {longest:>8}  wait ms {wait:>6}  rss MB {start}->{most}, {rss()} after  "
              f"fds {len(os.listdir(f'/proc/{p.pid}/fd'))}" + ("" if good == done else f"  NOT 2xx {done - good}"),
              flush=True)
    finally:
        for x in (probe, p, a):
            if x:
                x.kill()
                x.wait()


d = tempfile.mkdtemp(prefix="spoe-cost-")
try:
    subprocess.run(["rustc", "-O", "--edition", "2024", f"{HERE}/fastagent.rs", "-o", f"{d}/fastagent"], check=True)
    for binary in sys.argv[1:]:
        binary = os.path.abspath(binary)
        print(f"== {binary}", flush=True)
        for what, messages in (("none", 0), ("one", 1), ("five", 5)):
            for connections in (1, 40):
                run(binary, d, what, messages, connections)
        run(binary, d, "late", 1, WAITING, 500)
        run(binary, d, "mute", 1, WAITING, 1500)
finally:
    shutil.rmtree(d, ignore_errors=True)
