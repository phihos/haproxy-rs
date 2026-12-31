#!/usr/bin/env python3
"""How often things run for one request, of one proxy (one thread) before an HTTP/1 origin.

    counts.py BINARY h1|h2|h3 CONNS [N=4000]     WHAT=sys,calls,c picks what is measured

sys    system calls a request by strace, those which failed (EAGAIN) beside them
c      `show activity` and `show profiling tasks` of the reference (BINARY must be it)
calls  callgrind of ours (a build with names): polls of tasks by task, wakes, timers made, moved, dropped
An HTTP/3 client is the reference with a `server quic4@` line before the proxy, one QUIC connection a client, and
`calls` of ours then wants a build made with VALGRIND_BUG_494162=1 (graviola panics at the handshake under valgrind).
SIZE=1m makes it a download: the origin is `mode haterm` with a body of that size, over h1 or h2; read the figures for a
frame as the figure a request by 64. TLS=1 puts the h2 client on TLS (`calls` wants the build above).
TOP=n lists so many callers, KEEP=FILE keeps the dump of the longer run and FILE.low that of the shorter:
`icount.py sum FILE N diff FILE.low` is what N requests cost without the start.."""
import collections, glob, os, re, shutil, signal, socket, subprocess, sys, tempfile, time
binary, proto, conns = sys.argv[1], sys.argv[2], int(sys.argv[3])
N = int(sys.argv[4]) if len(sys.argv) > 4 else 4000
SIZE = os.environ.get("SIZE")
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
d = tempfile.mkdtemp(prefix="counts-")
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
def udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
ORIGIN, FRONT, BRIDGE = port(), port() if proto != "h3" else udp_port(), port()
DFL = "defaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 50s\n"
open(d + "/o.cfg", "w").write("global\n nbthread 1\n" + DFL + (f"frontend o\n mode haterm\n bind 127.0.0.1:{ORIGIN}\n" if SIZE else
    f"frontend o\n bind 127.0.0.1:{ORIGIN}\n http-request return status 200 content-type text/plain string {'x'*100}\n"))
subprocess.run(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost -keyout {d}/key -out {d}/crt 2>/dev/null; cat {d}/crt {d}/key > {d}/pem", shell=True, check=True)
TLS = os.environ.get("TLS")
bind = {"h1": f"127.0.0.1:{FRONT}", "h2": f"127.0.0.1:{FRONT} " + (f"ssl crt {d}/pem alpn h2" if TLS else "proto h2"), "h3": f"quic4@127.0.0.1:{FRONT} ssl crt {d}/pem alpn h3"}[proto]
def cfg(extra=""):
    open(d + "/p.cfg", "w").write("global\n nbthread 1\n maxconn 1000\n chroot /\n warn-blocked-traffic-after 1000ms\n limited-quic\n" + extra + DFL +
        f"frontend fe\n bind {bind}\n default_backend b\nbackend b\n server s 127.0.0.1:{ORIGIN}\n")
if proto == "h3":
    open(d + "/b.cfg", "w").write("global\n nbthread 1\n expose-experimental-directives\n" + DFL +
        f"frontend br\n bind 127.0.0.1:{BRIDGE}\n default_backend q\nbackend q\n http-reuse never\n server q quic4@127.0.0.1:{FRONT} ssl verify none alpn h3\n")
procs = []
def start(args, wait=None, **kw):
    p = subprocess.Popen(args, stdout=open(d + "/out%d" % len(procs), "w"), stderr=subprocess.STDOUT, **kw); procs.append(p)
    if wait:
        for _ in range(900):
            try: socket.create_connection(("127.0.0.1", wait), 1).close(); return p
            except OSError: time.sleep(0.1)
        sys.exit("does not start: " + open(d + "/out%d" % (len(procs) - 1)).read()[-2000:])
    return p
def stop(p, sig=signal.SIGKILL):
    p.send_signal(sig)
    try: p.wait(30)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
client = BRIDGE if proto == "h3" else FRONT
def load(n):
    args = ["h2load", "-c%d" % conns, "-n%d" % n, "-t1", "%s://127.0.0.1:%d/%s" % ("https" if TLS else "http", client, "?s=" + SIZE if SIZE else "")]
    if proto != "h2": args.insert(1, "--h1")
    out = subprocess.run(args, capture_output=True, text=True, timeout=600).stdout
    assert " 0 failed" in out, out + open(d + "/out1").read()[-3000:]
def proxy(wrap=()):
    p = start([*wrap, binary, "-db", "-f", d + "/p.cfg"])
    br = None
    if proto == "h3":
        time.sleep(1.5 if not wrap else 20)
        br = start([REF, "-db", "-f", d + "/b.cfg"], BRIDGE)
    else:
        for _ in range(900):
            try: socket.create_connection(("127.0.0.1", FRONT), 1).close(); break
            except OSError: time.sleep(0.1)
    time.sleep(0.3)
    return p, br
def cli(cmd):
    s = socket.socket(socket.AF_UNIX); s.connect(d + "/cli"); s.sendall(cmd.encode() + b"\n"); got = b""
    while True:
        x = s.recv(65536)
        if not x: return got.decode()
        got += x
start([REF, "-db", "-f", d + "/o.cfg"], ORIGIN)
WHAT = os.environ.get("WHAT", "sys,calls,c").split(",")
try:
    if "sys" in WHAT:
        cfg(); p, br = proxy()
        load(max(400 if not SIZE else 40, 10 * conns))
        time.sleep(0.2)
        st = start(["strace", "-f", "-c", "-p", str(p.pid), "-o", d + "/st"]); time.sleep(0.8)
        load(N); time.sleep(0.2)
        stop(st, signal.SIGINT)
        print(f"-- {proto} conns={conns} system calls/req (failed)")
        for line in open(d + "/st"):
            x = line.split()
            if len(x) >= 5 and x[3].isdigit() and (int(x[3]) >= N // 100 or x[-1] == "total"):
                failed = int(x[4]) / N if len(x) == 6 else 0
                print("   %-16s %6.2f (%.2f)" % (x[-1], int(x[3]) / N, failed))
        for q in (p, br):
            if q: stop(q)
    if "c" in WHAT and os.path.realpath(binary) == os.path.realpath(REF):
        cfg(f" stats socket {d}/cli level admin\n profiling.tasks on\n"); p, br = proxy()
        load(max(400 if not SIZE else 40, 10 * conns)); time.sleep(0.2)
        def activity():
            return {l.split(":")[0]: int(l.split(":")[1].split()[0]) for l in cli("show activity").splitlines() if ":" in l and l.split(":")[1].split()[:1] and l.split(":")[1].split()[0].isdigit()}
        cli("set profiling tasks on")
        a = activity(); load(N); b = activity()
        prof = cli("show profiling tasks")
        print(f"-- {proto} conns={conns} C show activity /req")
        for k in b:
            v = (b[k] - a.get(k, 0)) / N
            if v >= 0.01: print("   %-16s %6.2f" % (k, v))
        print(f"-- C show profiling tasks (calls/req over {N} requests; set profiling zeroes)")
        for l in prof.splitlines():
            m = l.split()
            if len(m) > 2 and m[1].isdigit() and int(m[1]) >= N // 20:
                print("   %6.2f %s" % (int(m[1]) / N, m[0]))
        for q in (p, br):
            if q: stop(q)
    if "calls" in WHAT and os.path.realpath(binary) != os.path.realpath(REF):
        cfg()
        def under(n, tag):
            p, br = proxy(("valgrind", "--tool=callgrind", "--callgrind-out-file=" + d + "/cg." + tag, "--error-limit=no"))
            load(n); time.sleep(0.3)
            if br: stop(br)
            stop(p, signal.SIGTERM)
            names, calls, inc = {}, collections.Counter(), collections.Counter()
            def nm(s):
                m = re.match(r"\((\d+)\)\s*(.*)", s)
                if not m: return s
                if m[2]: names[m[1]] = m[2]
                return names[m[1]]
            fn = cfn = None
            for line in open(d + "/cg." + tag):
                if line.startswith("fn="): fn = nm(line[3:].rstrip("\n"))
                elif line.startswith("cfn="): cfn = nm(line[4:].rstrip("\n"))
                elif line.startswith("calls="):
                    calls[fn, cfn] += int(line[6:].split()[0])
            return calls
        low, high = under(N // 4, "low"), under(N // 4 + N, "high")
        if os.environ.get("KEEP"):
            shutil.copy(d + "/cg.high", os.environ["KEEP"])
            shutil.copy(d + "/cg.low", os.environ["KEEP"] + ".low")
        per = {k: (high[k] - low[k]) / N for k in high}
        def total(pattern, group=lambda f: f):
            found = collections.Counter()
            for (caller, callee), v in per.items():
                if re.search(pattern, callee) and not re.search(pattern, caller):
                    found[group(caller, callee)] += v
            return found
        def clean(s): return re.sub(r"'\d+$", "", s)
        def taskname(s):
            m = re.search(r"poll<(.*), alloc::sync::Arc", s)
            return re.sub(r"(::\{closure#\d+\})+", "", m[1])[:150] if m else s[:150]
        print(f"-- {proto} conns={conns} ours, calls/req")
        for label, pattern, group in (
                ("task polls", r"^tokio::runtime::task::raw::poll\b", lambda c, f: taskname(f)),
                ("wakes (schedule)", r"(Schedule>::schedule|::schedule\b.*current_thread|task::raw::schedule|wake_by_ref|wake_by_val|::Waker>::wake\b)", lambda c, f: clean(c)[:150]),
                ("timer set", r"TimerEntry>::reset", lambda c, f: clean(c)[:150]),
                ("timer registered", r"time::handle::Handle>::reregister", lambda c, f: clean(c)[:150]),
                ("timer polled", r"TimerEntry>::poll_elapsed", lambda c, f: clean(c)[:150]),
                ("timer dropped", r"TimerEntry as core::ops::drop::Drop>::drop", lambda c, f: clean(c)[:150]),
                ("timer cleared", r"Handle>::clear_entry", lambda c, f: clean(c)[:150]),
                ("clock read", r"clock_gettime", lambda c, f: clean(c)[:150]),
                ("epoll_wait", r"^epoll_wait", lambda c, f: ""),
                ):
            found = total(pattern, group)
            print("  %-18s %6.2f" % (label, sum(found.values())))
            for who, v in found.most_common(int(os.environ.get("TOP", "8"))):
                if v >= 0.05 and who: print("        %5.2f %s" % (v, who))
finally:
    for q in procs:
        if q.poll() is None: q.kill(); q.wait()
    shutil.rmtree(d, ignore_errors=True)
