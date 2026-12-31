#!/usr/bin/env python3
"""How long each kind of timer of the proxy takes, measured from outside: median, 10th and 90th percentile
and the shortest, in milliseconds, one row per kind and length, the builds side by side.
  quiet.sh python3 -B timers.py NAME=BINARY... [--load=REQUESTS_A_SECOND] [--kinds=pause,check] [--values=1,5,20,1000]
  python3 -B timers.py NAME=BINARY... --wakeups=SECONDS
`--wakeups` counts instead, with strace, how often the proxy comes back from `epoll_wait` in a second: at rest,
with 1000 idle client connections, and with 100 servers checked every 100 ms.
The proxy has one thread (core 0), the script core 1. `--load` runs h2load (cores 2 and 3) against a frontend of
the same proxy while it measures: give half of what `saturate.py` says the slower build does. Lengths of 100 ms and
more are measured eight at a time. `none` is the path without a timer. A timer of C counts from `now_ms`, the
clock cut to a millisecond, so what it takes may be up to 1 ms short of the length, never more."""
import os, random, shutil, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path

opts = dict(a[2:].split("=", 1) for a in sys.argv[1:] if a.startswith("--"))
bins = dict(a.split("=", 1) for a in sys.argv[1:] if not a.startswith("--"))
VALUES = [int(v) for v in opts.get("values", "1,5,20,1000").split(",")]
LOAD = int(opts.get("load", "0"))
work = Path(tempfile.mkdtemp(prefix="timers-"))
now = time.perf_counter
REQUEST = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"


def pin(cpu):
    return ["taskset", "-c", cpu] if (os.cpu_count() or 1) >= 4 else []


if (os.cpu_count() or 1) >= 4:
    os.sched_setaffinity(0, {1})


def listener(backlog=512):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(backlog)
    return s


def free_port():
    with listener() as s:
        return s.getsockname()[1]


# A server which accepts, reads and never answers.
silent = listener()
held = []


def hold():
    while True:
        held.append(silent.accept()[0])
        if len(held) > 600:
            for c in held[:300]:
                c.close()
            del held[:300]


threading.Thread(target=hold, daemon=True).start()
SILENT = silent.getsockname()[1]
# A server whose queue is full: a connection to it is never made.
full = listener(0)
FULL = full.getsockname()[1]
fillers = [socket.socket() for _ in range(4)]
for f in fillers:
    f.setblocking(False)
    f.connect_ex(("127.0.0.1", FULL))
REFUSED = free_port()


def connect(port):
    c = socket.create_connection(("127.0.0.1", port), 10)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return c


def until_closed(c):
    try:
        while c.recv(4096):
            pass
    except OSError:
        pass


# Each trial gives the milliseconds from what starts the timer to what it does.
def answer(c, what=REQUEST):
    t = now()
    c.sendall(what)
    c.recv(4096)
    return (now() - t) * 1e3


def fresh(port, _):
    with connect(port) as c:
        return answer(c)


def silence(port, _):
    with socket.socket() as c:
        c.settimeout(10)
        t = now()
        c.connect(("127.0.0.1", port))
        until_closed(c)
        return (now() - t) * 1e3


def partial(port, _):
    with connect(port) as c:
        t = now()
        c.sendall(b"GET / HT")
        until_closed(c)
        return (now() - t) * 1e3


def after_answer(port, _):
    with connect(port) as c:
        c.sendall(REQUEST)
        c.recv(4096)
        t = now()
        until_closed(c)
        return (now() - t) * 1e3


def echoed(port, _):
    with connect(port) as c:
        t = now()
        c.sendall(b"x")
        until_closed(c)
        return (now() - t) * 1e3


def half_closed(port, _):
    with connect(port) as c:
        c.sendall(b"x")
        t = now()
        c.shutdown(socket.SHUT_WR)
        until_closed(c)
        return (now() - t) * 1e3


def h2_silent(port, _):
    with connect(port) as c:
        t = now()
        c.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        until_closed(c)
        return (now() - t) * 1e3


DEF = "defaults\n  mode {mode}\n  timeout client 30s\n  timeout connect 5s\n  timeout server 30s\n"


def http(extra_front="", extra_defaults="", backend=None):
    def make(name, v, port):
        text = DEF.format(mode="http") + extra_defaults.format(v=v)
        text += f"frontend {name}\n  bind 127.0.0.1:{port}\n" + extra_front.format(v=v)
        if backend is None:
            return text + "  http-request return status 200\n"
        return text + f"  default_backend b_{name}\nbackend b_{name}\n" + backend.format(v=v)

    return make


def tcp(extra_defaults):
    def make(name, v, port):
        return (DEF.format(mode="tcp") + extra_defaults.format(v=v)
                + f"listen {name}\n  bind 127.0.0.1:{port}\n  server s 127.0.0.1:{SILENT}\n")

    return make


KINDS = {
    "none": (http(), "kept"),
    "pause": (http("  http-request pause {v}ms\n"), "kept"),
    "tarpit": (http("  http-request tarpit\n", "  timeout tarpit {v}ms\n"), fresh),
    "inspect-delay": (http("  tcp-request inspect-delay {v}ms\n  tcp-request content accept if WAIT_END\n"), fresh),
    "client": (http("", "  timeout client {v}ms\n"), silence),
    "http-request": (http("", "  timeout http-request {v}ms\n"), partial),
    "keep-alive": (http("", "  timeout http-keep-alive {v}ms\n"), after_answer),
    "h2-client": (http("", "  timeout client {v}ms\n"), h2_silent),
    "server": (http("", "  timeout server {v}ms\n", f"  server s 127.0.0.1:{SILENT}\n"), fresh),
    "connect": (http("", "  timeout connect {v}ms\n  retries 0\n", f"  server s 127.0.0.1:{FULL}\n"), fresh),
    "turnaround": (http("", "  timeout connect {v}ms\n  retries 1\n", f"  server s 127.0.0.1:{REFUSED}\n"), fresh),
    "queue": (http("", "  timeout queue {v}ms\n", f"  server s 127.0.0.1:{SILENT} maxconn 1\n"), "queue"),
    "tunnel": (tcp("  timeout tunnel {v}ms\n"), echoed),
    "server-fin": (tcp("  timeout server-fin {v}ms\n"), half_closed),
    "check": (None, "check"),
    "inter": (None, "inter"),
}


def count(v):
    return 100 if v <= 5 else 50 if v <= 20 else 16


def measure(kind, v, port):
    how = KINDS[kind][1]
    n = count(v)
    ways = 8 if v >= 100 else 1
    if how == "kept":
        def worker(many, out):
            with connect(port) as c:
                for _ in range(many):
                    time.sleep(random.uniform(0.0005, 0.0035))
                    out.append(answer(c))
    elif how == "queue":
        ways = 1
        n = 100 if v <= 5 else 40 if v <= 20 else 5
        holder = connect(port)
        holder.sendall(REQUEST)
        time.sleep(0.1)

        def worker(many, out):
            for _ in range(many):
                time.sleep(random.uniform(0.0005, 0.0035))
                out.append(fresh(port, v))
    else:
        def worker(many, out):
            for _ in range(many):
                time.sleep(random.uniform(0.0005, 0.0035))
                out.append(how(port, v))
    out = []
    threads = [threading.Thread(target=worker, args=(max(1, n // ways), out)) for _ in range(ways)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if how == "queue":
        holder.close()
    return out


def checks(kind, v, binary, name):
    """A server checked by the proxy: how long a check waits for its answer, or from check to check."""
    server = listener()
    server.settimeout(5)
    cfg = work / f"{kind}-{v}-{name}.cfg"
    if kind == "check":
        body = f"  timeout check {v}ms\n  option tcp-check\n  tcp-check connect\n  tcp-check expect string valid\n"
        inter = max(20, v // 2)
    else:
        # One which only connects is reset before the server accepts it.
        body = "  option tcp-check\n  tcp-check connect\n  tcp-check send x\n"
        inter = v
    ports = server.getsockname()[1]
    cfg.write_text(DEF.format(mode="tcp") + f"backend b\n{body}  server s 127.0.0.1:{ports} check inter {inter}ms\n"
                   + http()("load", 0, LOAD_PORT[name] + 1))
    p = subprocess.Popen(pin("0") + [binary, "-db", "-f", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    load = start_load(LOAD_PORT[name] + 1) if LOAD else None
    n = 100 if v <= 5 else 60 if v <= 20 else 5
    out, last = [], None
    try:
        server.accept()[0].close()
        end = now() + 30
        while len(out) < n and now() < end:
            c, _ = server.accept()
            t = now()
            if kind == "check":
                c.settimeout(5)
                until_closed(c)
                out.append((now() - t) * 1e3)
            else:
                if last is not None:
                    out.append((t - last) * 1e3)
                last = t
            c.close()
    except OSError:
        pass
    finally:
        stop(load)
        stop(p)
        server.close()
    return out


def start_load(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.02)
    load = subprocess.Popen(pin("2,3") + ["h2load", "--h1", "-t", "1", "-c", "8", "--rps", str(LOAD // 8),
                                          "-D", "600", f"http://127.0.0.1:{port}/"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    return load


def stop(p):
    if p is not None:
        p.kill()
        p.wait()


def wakeups(binary, seconds):
    out = []
    for what in ("rest", "idle", "checks"):
        port, server = free_port(), listener()
        cfg = work / "w.cfg"
        servers = "".join(f"  server s{i} 127.0.0.1:{server.getsockname()[1]} check inter 100ms\n" for i in range(100))
        cfg.write_text("global\n  nbthread 1\n  maxconn 4000\n" + DEF.format(mode="http").replace("30s", "600s")
                       + f"frontend f\n  bind 127.0.0.1:{port}\n  http-request return status 200\n"
                       + ("backend b\n" + servers if what == "checks" else ""))
        stopped = False

        def accept():
            while not stopped:
                try:
                    server.accept()[0].close()
                except OSError:
                    return

        threading.Thread(target=accept, daemon=True).start()
        p = subprocess.Popen([binary, "-db", "-f", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        idle = []
        if what == "idle":
            idle = [connect(port) for _ in range(1000)]
            for c in idle:
                c.sendall(REQUEST)
                c.recv(4096)
        time.sleep(1)
        trace = work / "strace"
        t = subprocess.Popen(["strace", "-f", "-c", "-e", "trace=epoll_wait,epoll_pwait,epoll_pwait2", "-p", str(p.pid),
                              "-o", str(trace)], stderr=subprocess.DEVNULL)
        time.sleep(seconds)
        t.send_signal(2)
        t.wait()
        calls = sum(int(f[3]) for f in (line.split() for line in trace.read_text().splitlines())
                    if f and f[-1].startswith("epoll"))
        out.append((what, calls / seconds))
        stopped = True
        stop(p)
        for c in idle:
            c.close()
        server.close()
    return out


if "wakeups" in opts:
    for name, binary in bins.items():
        got = wakeups(binary, int(opts["wakeups"]))
        print(f"{name:<12}" + "".join(f"  {what} {n:8.1f}/s" for what, n in got), flush=True)
    shutil.rmtree(work, ignore_errors=True)
    sys.exit()

kinds = opts["kinds"].split(",") if "kinds" in opts else list(KINDS)
LOAD_PORT = {name: free_port() for name in bins}
ports, procs = {}, {}
try:
    for name in bins:
        for kind in kinds:
            for v in VALUES:
                ports[kind, v, name] = free_port()
    for name, binary in bins.items():
        sections = []
        for kind in kinds:
            make = KINDS[kind][0]
            if make is None:
                continue
            for v in VALUES:
                text = make(f"{kind.replace('-', '_')}_{v}", v, ports[kind, v, name])
                sections.append(text)
        if not sections:
            continue
        if LOAD:
            sections.append(http()("load", 0, LOAD_PORT[name]))
        cfg = work / f"{name}.cfg"
        cfg.write_text("global\n  nbthread 1\n  maxconn 4000\n" + "".join(sections))
        procs[name] = subprocess.Popen(pin("0") + [binary, "-db", "-f", str(cfg)], stdout=subprocess.DEVNULL,
                                       stderr=(work / f"{name}.err").open("w"))
    time.sleep(0.5)
    for name, p in procs.items():
        if p.poll() is not None:
            sys.exit(f"{name}: {(work / f'{name}.err').read_text()[-2000:]}")
    head = "".join(f"| {name:>28} " for name in bins)
    print(f"{'timer':<14}{'ms':>5} {head}   (p10 median p90, shortest)")
    for kind in kinds:
        for v in VALUES:
            if kind == "none" and v != VALUES[0]:
                continue
            line = f"{kind:<14}{v:>5} "
            for name, binary in bins.items():
                if KINDS[kind][0] is None:
                    got = checks(kind, v, binary, name)
                else:
                    load = start_load(LOAD_PORT[name]) if LOAD else None
                    try:
                        got = measure(kind, v, ports[kind, v, name])
                    finally:
                        stop(load)
                got.sort()
                q = lambda x: got[int(x * (len(got) - 1))]
                line += f"| {q(.1):6.2f} {q(.5):6.2f} {q(.9):6.2f} {got[0]:6.2f} " if got else f"| {'nothing':>28} "
            print(line, flush=True)
finally:
    for p in procs.values():
        stop(p)
    shutil.rmtree(work, ignore_errors=True)
