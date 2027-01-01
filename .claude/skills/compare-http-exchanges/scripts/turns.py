#!/usr/bin/env python3
"""Turns of the proxy's loop over a number of transfers of 1 MB, from `perf record` of its system calls.

    turns.py KIND N LABEL=BINARY...      KIND: h1-down h1-up h2be-down h2be-up tcp-down tcp-up; LIGHT=1 adds a light load

8 connections of h2load make N transfers through a proxy with one thread. A line per binary: how often each call was made,
the time from `epoll_wait` returning to the next one (us) and the reads in it, at the 50th, 90th and 99th percentile of
the time, and the sizes of the sends (`sendto`: ours; the reference writes with `sendmsg`). The figures move with the
load of the machine: compare the builds of one call, each twice."""
import os, socket, subprocess, sys, tempfile, time, shutil, collections, re, glob
d = tempfile.mkdtemp(prefix="calls-")
PERF = glob.glob("/usr/lib/linux-tools-*/perf")[0]
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
O, O2, F = port(), port(), port()
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
kind, N = sys.argv[1], int(sys.argv[2])
H = "global\n nbthread 1\n maxconn 500\ndefaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
open(d + "/o.cfg", "w").write(H + f"frontend o\n mode haterm\n bind 127.0.0.1:{O}\n bind 127.0.0.1:{O2} proto h2\n")
server = f"127.0.0.1:{O2} proto h2" if kind.startswith("h2be") else f"127.0.0.1:{O}"
mode = " mode tcp\n" if kind.startswith("tcp") else ""
open(d + "/p.cfg", "w").write(H + f"frontend f\n{mode} bind 127.0.0.1:{F}\n default_backend b\nbackend b\n{mode} server s {server}\n")
open(d + "/body", "wb").write(os.urandom(1 << 20))
def listens(p):
    for _ in range(200):
        try: socket.create_connection(("127.0.0.1", p), 1).close(); return
        except OSError: time.sleep(0.05)
    sys.exit("nothing listens")
null = subprocess.DEVNULL
o = subprocess.Popen(["taskset", "-c", "1", REF, "-db", "-f", d + "/o.cfg"], stdout=null, stderr=null)
try:
    listens(O)
    for nb in sys.argv[3:]:
        n, b = nb.split("=", 1)
        p = subprocess.Popen(["taskset", "-c", "0", b, "-db", "-f", d + "/p.cfg"], stdout=null, stderr=null)
        try:
            listens(F)
            time.sleep(0.3)
            data = d + "/perf.data"
            ev = "syscalls:sys_exit_epoll_wait,syscalls:sys_enter_epoll_wait,syscalls:sys_enter_epoll_ctl,syscalls:sys_enter_recvfrom,syscalls:sys_enter_recvmsg,syscalls:sys_enter_sendto,syscalls:sys_enter_sendmsg,syscalls:sys_enter_writev,syscalls:sys_enter_futex"
            rec = subprocess.Popen([PERF, "record", "-o", data, "-e", ev, "-p", str(p.pid)], stdout=null, stderr=null)
            time.sleep(0.5)
            url = f"http://127.0.0.1:{F}/?s="
            cmd = ["taskset", "-c", "2", "h2load", "--h1", "-c", "8", "-n", str(N)]
            cmd += ["-d", d + "/body", url + "100"] if kind.endswith("up") else [url + "1m"]
            t = time.time()
            light = None
            if os.environ.get("LIGHT"):
                light = subprocess.Popen(["taskset", "-c", "3", "h2load", "--h1", "-c", "20", "--rps", "25", "-D", "3", url + "100"], stdout=null, stderr=null)
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
            t = time.time() - t
            rec.send_signal(2); rec.wait()
            if light: light.wait()
            ev = subprocess.run([PERF, "script", "-i", data, "-F", "time,event,trace"], capture_output=True, text=True).stdout
            rows = [(float(l.split()[0].rstrip(":")), l.split()[1].split(":")[1]) for l in ev.splitlines() if l.strip()]
            c = collections.Counter(e.replace("sys_enter_", "") for t_, e in rows if "enter" in e)
            turns, since, reads = [], None, 0
            for t_, e in rows:
                if e == "sys_exit_epoll_wait": since, reads = t_, 0
                elif e == "sys_enter_epoll_wait" and since is not None: turns.append(((t_ - since) * 1e6, reads))
                elif "recv" in e: reads += 1
            turns.sort()
            total, acc, pct = sum(x for x, _ in turns), 0, {}
            for x, r in turns:
                acc += x
                for q in (50, 90, 99):
                    if q not in pct and acc >= total * q / 100: pct[q] = (round(x), r)
            c["turn us,reads (time-weighted)"] = pct
            import re as R
            L = collections.Counter()
            for l in ev.splitlines():
                m = R.search(r"sys_enter_sendto: fd: 0x([0-9a-f]+), buff: \S+ len: 0x([0-9a-f]+)", l)
                if m:
                    size = int(m[2], 16)
                    L["<50" if size < 50 else "<1000" if size < 1000 else "<16000" if size < 16000 else "<17000" if size < 17000 else ">"] += 1
            c["sendlen"] = dict(L)
            ok = re.search(r"(\d+) succeeded", out)
            print(n, "ok", ok and ok[1], "s %.2f" % t, dict(c))
        finally:
            p.kill(); p.wait()
finally:
    o.kill(); o.wait(); shutil.rmtree(d)
