#!/usr/bin/env python3
"""Where the threads of a saturated proxy wait, for a long tail: latency, and for each thread its CPU, its wait for a
core and its switches; then the scheduler's tracepoints of one second.
  quiet.sh python3 -B thread_waits.py NAME=BINARY...
40 connections of h2load on cores 2 and 3, the proxy on all four, the origin on core 1. SCENARIO=cache (else `return`),
THREADS=4, UPSTREAM= the reference. Give a copy of one build as well (`twin=COPY`): which threads share a core with
h2load is luck, and changes from run to run.
Each build: what the scheduler did is printed before its header line. `preempt` and `wake` are the waits of a thread for
a core after it was thrown off one or woken, `stretches` how long a thread kept a core, `cpu-ms by core` where it ran."""
import collections, os, re, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

PERF = "/usr/lib/linux-tools/6.8.0-163-generic/perf"


def scheduler(data, tids):
    out = subprocess.run([PERF, "script", "-i", data, "-F", "comm,tid,cpu,time,event,trace"], capture_output=True, text=True).stdout
    ready, cur, waits = {}, {}, collections.defaultdict(list)
    runs, on_cpu, preempted = [], collections.Counter(), collections.Counter()
    for line in out.splitlines():
        m = re.search(r"\[(\d+)\]\s+([\d.]+):\s+sched:(\w+):\s+(.*)", line)
        if not m:
            continue
        cpu, t, event, rest = int(m[1]), float(m[2]), m[3], m[4]
        if event == "sched_waking":
            pid = int(re.search(r"pid=(\d+)", rest)[1])
            if pid in tids:
                ready.setdefault(pid, (t, "wake"))
            continue
        s = re.search(r"prev_pid=(\d+) .*?prev_state=(\S+) ==> next_comm=(.*?) next_pid=(\d+)", rest)
        if not s:
            continue
        prev, state, comm, new = int(s[1]), s[2], s[3], int(s[4])
        if prev in tids:
            if prev in cur:
                ran = (t - cur.pop(prev)) * 1e3
                runs.append(ran)
                on_cpu[cpu] += ran
            if state.startswith("R"):
                ready[prev] = (t, "preempt")
                preempted[comm.split("-")[0]] += 1
        if new in tids:
            cur[new] = t
            if new in ready:
                since, kind = ready.pop(new)
                waits[kind].append((t - since) * 1e3)
    for kind, v in waits.items():
        v.sort()
        print(f"   {kind:8} n {len(v)} p99 {v[len(v) * 99 // 100]:.3f}ms >1ms {sum(x > 1 for x in v)} total {sum(v):.0f}ms")
    runs.sort()
    if runs:
        print(f"   stretches n {len(runs)} p50 {runs[len(runs) // 2] * 1000:.0f}us p99 {runs[len(runs) * 99 // 100] * 1000:.0f}us"
              f"  cpu-ms by core {sorted((c, round(v)) for c, v in on_cpu.items())}")
    print("   preempted by:", preempted.most_common(5))


def tasks(pid):
    r = {}
    for t in Path(f"/proc/{pid}/task").iterdir():
        cpu, wait, slices = (int(x) for x in (t / "schedstat").read_text().split())
        status = (t / "status").read_text()
        switches = [int(status.split(f"\n{k}voluntary_ctxt_switches:")[1].split()[0]) for k in ("", "non")]
        r[t.name] = ((t / "comm").read_text().strip(), cpu, wait, slices, *switches)
    return r


def main():
    bins = dict(a.split("=", 1) for a in sys.argv[1:])
    threads, cache = int(os.environ.get("THREADS", "4")), os.environ.get("SCENARIO") == "cache"
    work = Path(tempfile.mkdtemp(prefix="waits-"))
    port = 24000 + os.getpid() % 300 * 4
    (work / "body").write_bytes(b"x" * 100)
    head = "global\n  maxconn 9000\n  nbthread %d\ndefaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
    answer = f"http-request return status 200 content-type text/plain hdr cache-control max-age=600 file {work}/body"
    (work / "server.cfg").write_text(head % 1 + f"frontend s\n  bind 127.0.0.1:{port}\n  {answer}\n")
    (work / "proxy.cfg").write_text(
        head % threads + ("cache c\n  total-max-size 4\n  max-age 600\n" if cache else "")
        + f"frontend f\n  bind 127.0.0.1:{port + 1}\n" + ("" if cache else f"  {answer}\n") + "  default_backend b\nbackend b\n"
        + ("  http-request cache-use c\n  http-response cache-store c\n" if cache else "") + f"  server s 127.0.0.1:{port}\n")

    def start(binary, cfg, at, cpus):
        p = subprocess.Popen(["taskset", "-c", cpus, binary, "-db", "-f", str(work / cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", at), 1).close()
                return p
            except OSError:
                time.sleep(0.05)
        p.kill()
        sys.exit(f"{binary} does not start")

    server = start(os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy", "server.cfg", port, "1")
    try:
        for name, binary in bins.items():
            p = start(binary, "proxy.cfg", port + 1, "0-3")
            load = None
            try:
                log = work / "log"
                load = subprocess.Popen(["taskset", "-c", "2,3", "h2load", "--h1", "-c40", "-t2", "-D8", "--log-file", str(log),
                                         f"http://127.0.0.1:{port + 1}/"], stdout=subprocess.PIPE, text=True)
                time.sleep(1)
                before, t0 = tasks(p.pid), time.time()
                time.sleep(2)
                after, dt = tasks(p.pid), time.time() - t0
                subprocess.run([PERF, "record", "-q", "-a", "-e", "sched:sched_switch,sched:sched_waking", "-o", str(work / "sched"),
                                "--", "sleep", "1"], capture_output=True)
                scheduler(str(work / "sched"), {int(t) for t in after})
                out = load.communicate(timeout=60)[0]
                times = sorted(int(l.split("\t")[2]) for l in log.read_text().splitlines())
                log.unlink()
                rate = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s", out)
                print(f"== {name}: req/s {rate and rate[1]} p50 {times[len(times) // 2]} p99 {times[len(times) * 99 // 100]}"
                      f" p999 {times[len(times) * 999 // 1000]} us")
                for tid, v in sorted(after.items(), key=lambda x: int(x[0])):
                    cpu, wait, slices, vol, invol = [v[i] - before.get(tid, v)[i] for i in range(1, 6)]
                    if cpu >= 1e7:
                        print(f"   {v[0]:12} cpu {cpu / 1e7 / dt:5.1f}% waiting for a core {wait / 1e7 / dt:5.1f}%"
                              f" slept {vol / dt:6.0f}/s thrown off {invol / dt:6.0f}/s")
            finally:
                for q in (load, p):
                    if q:
                        q.kill()
                        q.wait()
    finally:
        server.kill()
        server.wait()
        shutil.rmtree(work)


main()
