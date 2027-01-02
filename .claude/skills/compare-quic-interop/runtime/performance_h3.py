#!/usr/bin/env python3
"""What an HTTP/3 listener costs: CPU, rate, latency, system calls and datagrams, the reference beside ours.

    .claude/skills/catch-up/quiet.sh python3 -B performance_h3.py REF OURS [TWIN] [--rows "a;b"] [--threads 1,4]
        [--rounds 1] [--scale 1.0] [--no-strace] [--out FILE.jsonl] [--perf DIR]

OURS and TWIN (a second copy of another build, or of the same, to show the noise) are builds with the profile. With no
--rows the main rows run in about two minutes (MAIN below); --rows all has every row, some minutes a thread count.

The load: `load.rs` (one thread a connection, HTTP/1) drives the reference as client, whose `server quic4@` lines speak
HTTP/3 to the binary under test; the origin is `load.rs serve`. The same for every column. `gen` is the share of the
full-load run in which a thread of the generator's haproxy was busy (90% of a core and more), `busy` the CPU of the
binary under test in cores, `beside` the MB/s of the large downloads beside the small requests (by the bytes on `lo`;
the row's `cpu` is then in cores): a rate says nothing of a binary whose `busy` is far below its threads while `gen` is high.
Figures: `cpu` in us a request (ms a MB in the rows with large bodies), `rate` requests/s (MB/s), `lost` the requests which failed
in all rounds, p50/p99/p999 in ms at a
fixed rate which is half of what the first binary does flat out, `sys` system calls a request (a MB), `sent` datagrams and `dg` datagrams a
sending call, both from a shorter run under strace. A loss is made by `load relay`, per datagram, seeded.
With --out each run appends one JSON line with {row: {"ref": {...}, "ours": {...}, "twin": {...}}}, as performance.py
of compare-http-exchanges writes it.
"""
import argparse, collections, glob, json, os, re, resource, socket, statistics, subprocess, sys, tempfile, threading, time

parser = argparse.ArgumentParser()
parser.add_argument("ref")
parser.add_argument("ours")
parser.add_argument("twin", nargs="?")
parser.add_argument("--rows", default="")
parser.add_argument("--threads", default="1")
parser.add_argument("--rounds", type=int, default=1)
parser.add_argument("--scale", type=float, default=1.0)
parser.add_argument("--client-threads", type=int, default=2)
parser.add_argument("--no-strace", action="store_true")
# Binaries which serve the downloads beside small requests at different rates have different
# p50 for that alone: this holds them to one rate (requests a second).
parser.add_argument("--beside-rate", type=float, default=0.0)
# Where the processes run decides what a lightly loaded proxy's requests cost (a wake-up on
# another core): one build has given 25 and 47 us a request.
parser.add_argument("--pin", default="", help="cores of proxy, client and load with origin, as 1,2,3")
parser.add_argument("--out")
# Samples of the proxy under the full load, one file a row and binary: where its CPU goes, which
# counting instructions does not show. Nothing else is measured then.
parser.add_argument("--perf", default="", help="directory for `perf record -e cpu-clock` of the binary under test")
args = parser.parse_args()

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
TICK = os.sysconf("SC_CLK_TCK")
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-perf-")
if args.perf:
    os.makedirs(args.perf, exist_ok=True)
CERTS = HERE + "/../../../../crates/hap-tls/src/client/testdata"
open(W + "/s.pem", "w").write(open(CERTS + "/server.crt").read() + open(CERTS + "/server.key").read())
LOAD = W + "/load"
subprocess.run(["rustc", "-O", "--edition", "2021", "-o", LOAD, HERE + "/load.rs"], check=True)
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
B = int(os.environ.get("BASE", "0")) or 20000 + os.getpid() % 600 * 16
QUIC, ORIGIN, NEVER, ALWAYS, RELAY, BULK, BULK2 = range(B, B + 7)

# size and up: bytes of the response and request body; n: requests at --scale 1; how: which frontend of the client.
def row(conns, n, size=100, up=0, how="never", srv="", close=False, loss=0, beside=0):
    return dict(conns=conns, n=n, size=size, up=up, how=how, srv=srv, close=close, loss=loss, beside=beside)

ROWS = {
    "kept, 1 stream": row(1, 10000, how="always"),
    "kept, 8 streams": row(8, 20000, how="always"),
    "kept, 8 conns": row(8, 20000),
    "kept, 64 streams": row(64, 30000, how="always"),
    # More streams than one connection is allowed by default: both sides are told.
    "kept, 256 streams": row(256, 60000, how="always"),
    "kept, 500 conns": row(500, 20000),
    "new, full": row(8, 2000, srv="no-ssl-reuse", close=True),
    "new, resumed": row(8, 2500, close=True),
    "new, 0-RTT": row(8, 2500, srv="allow-0rtt", close=True),
    "down 100k": row(8, 3000, size=100_000),
    "down 1M": row(8, 400, size=1_000_000),
    "down 10M": row(4, 40, size=10_000_000),
    "up 100k": row(8, 3000, up=100_000),
    "up 1M": row(8, 400, up=1_000_000),
    "up 10M": row(4, 40, up=10_000_000),
    "small beside 10M": row(8, 5000, beside=10_000_000),
    "1% loss, small": row(64, 10000, how="always", loss=1),
    "1% loss, down 1M": row(8, 200, size=1_000_000, loss=1),
}
MAIN = ["kept, 8 conns", "kept, 64 streams", "new, full", "new, resumed", "down 1M", "up 1M"]
rows = MAIN if not args.rows else list(ROWS) if args.rows == "all" else args.rows.split(";")


def configs(r, n):
    body = f"  default_backend o\nbackend o\n  http-reuse safe\n  server o 127.0.0.1:{ORIGIN}\n"
    many = r["conns"] if r["how"] == "always" and r["conns"] > 100 else 0
    lis = f"""global
{f"  tune.quic.fe.stream.max-concurrent {many}" if many else ""}
  nbthread {n}
  limited-quic
  maxconn 9000
defaults
  mode http
  timeout client 30s
  timeout server 30s
  timeout connect 5s
frontend f
  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3 {"allow-0rtt" if "allow-0rtt" in r["srv"] else ""}
{body}"""
    port = RELAY if r["loss"] else QUIC
    srv = f"server s quic4@127.0.0.1:{port} ssl verify none alpn h3 sni str(a.example) {r['srv']}"
    retry = "  retry-on 0rtt-rejected conn-failure\n" if "allow-0rtt" in r["srv"] else ""
    cli = f"""global
{f"  tune.quic.be.stream.max-concurrent {many}" if many else ""}
  nbthread {args.client_threads}
  tune.rcvbuf.backend 4m
  tune.rcvbuf.server 4m
  limited-quic
  expose-experimental-directives
  maxconn 9000
defaults
  mode http
  timeout client 30s
  timeout server 5s
  timeout connect 5s
  log stdout format raw local0
  option httplog
  option dontlog-normal
frontend n
  bind 127.0.0.1:{NEVER}
  default_backend bn
backend bn
  http-reuse never
{retry}  {srv}
frontend a
  bind 127.0.0.1:{ALWAYS}
  default_backend ba
backend ba
  http-reuse always
  {srv}
"""
    return lis, cli


procs = []


def pin(core):
    """Puts the process to be started on the core of `--pin` for its kind."""
    if not args.pin:
        return None
    cores = [int(c) for c in args.pin.split(",")]
    return lambda: os.sched_setaffinity(0, {cores[core]})


def start(binary, text, name):
    open(f"{W}/{name}.cfg", "w").write(text)
    p = subprocess.Popen([binary, "-f", f"{W}/{name}.cfg", "-db"], stdout=open(f"{W}/{name}.log", "w"), stderr=subprocess.STDOUT,
                         preexec_fn=pin(0 if name == "test" else 1))
    procs.append(p)
    return p


def stop_all():
    errors = [l for l in open(W + "/client.log").read().splitlines() if " bn/" in l or " ba/" in l] if os.path.exists(W + "/client.log") else []
    for l in errors[:3]:
        print("    client:", l, file=sys.stderr)
    for p in reversed(procs):
        p.kill()
        p.wait()
    procs.clear()


def ticks(pid):
    """CPU seconds of each thread."""
    out = {}
    for t in os.listdir(f"/proc/{pid}/task"):
        try:
            f = open(f"/proc/{pid}/task/{t}/stat").read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        out[t] = (int(f[11]) + int(f[12])) / TICK
    return out


def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / TICK


def loopback():
    """Bytes which have left over `lo`."""
    return int(next(l for l in open("/proc/net/dev") if l.strip().startswith("lo:")).split(":")[1].split()[8])


def load(r, n, rate=0.0, path=None, conns=None, up=None):
    up = r["up"] if up is None else up
    conns = conns or r["conns"]
    env = dict(os.environ)
    env.pop("UP", None)
    env.pop("CLOSE", None)
    if up:
        env["UP"] = str(up)
    if r["close"]:
        env["CLOSE"] = "1"
    port = ALWAYS if r["how"] == "always" else NEVER
    return [LOAD, "load", str(port), path or "/%d" % (100 if up else r["size"]), str(conns), str(max(conns, n)), str(rate)], env


def run(cmd_env):
    out = subprocess.run(cmd_env[0], env=cmd_env[1], capture_output=True, text=True, timeout=300, preexec_fn=pin(2)).stdout
    got = json.loads(out)
    if got["bad"]:
        print(f"    ({got['bad']} requests failed)", file=sys.stderr)
    return got


def sampled(r, n, proxy, label):
    """`perf record` of the proxy while the full load runs: perf is not in the path under its name."""
    perf = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
    data = os.path.join(args.perf, re.sub(r"\W+", "-", label) + ".data")
    recorder = subprocess.Popen([perf, "record", "-e", "cpu-clock", "-F", "25000", *os.environ.get("PERF_ARGS", "").split(), "-o", data, "-p", str(proxy.pid)],
                                stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    before = cpu(proxy.pid)
    got = run(load(r, n))
    used = cpu(proxy.pid) - before
    recorder.send_signal(2)
    recorder.wait()
    print(f"    {data}: {got['ok']} requests, {got['bad']} failed, {used / got['ok'] * 1e6:.2f} us each", flush=True)
    return {"cpu": used / got["ok"] * 1e6, "lost": got["bad"]}


def full_load(r, n, gen, proxy):
    """The run at full load, with the generator and the binary under test sampled."""
    done = threading.Event()
    busy, samples = [0], [0]

    def sample():
        last, then = ticks(gen.pid), time.monotonic()
        while not done.wait(0.2):
            now, at = ticks(gen.pid), time.monotonic()
            top = max((now[t] - last.get(t, 0) for t in now), default=0) / (at - then)
            busy[0] += top >= 0.9
            samples[0] += 1
            last, then = now, at

    thread = threading.Thread(target=sample)
    thread.start()
    before = cpu(proxy.pid)
    got = run(load(r, n))
    used = cpu(proxy.pid) - before
    done.set()
    thread.join()
    return got, used, busy[0] / max(samples[0], 1)


def traced(r, n, proxy):
    """System calls and datagrams a sending call, of a run under strace."""
    out = W + "/strace"
    tracer = subprocess.Popen(["strace", "-f", "-yy", "-s", "0", "-o", out, "-p", str(proxy.pid)], stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    got = run(load(r, n))
    tracer.send_signal(2)
    tracer.wait()
    calls = sends = datagrams = 0
    pending = {}
    names = collections.Counter()
    for line in open(out):
        pid, _, rest = line.partition(" ")
        rest = rest.strip()
        if rest.startswith("<..."):
            rest = pending.pop(pid, "") + rest
        elif rest.endswith("<unfinished ...>"):
            pending[pid] = rest
            continue
        if not re.match(r"\w+\(", rest):
            continue
        calls += 1
        # Which calls, on what, and how they ended: `CALLS=1` prints them.
        seen = re.match(r"(\w+)\((?:\d+<(\w+))?", rest)
        names[seen[1], seen[2], "failed" if " = -1 " in rest else ""] += 1
        m = re.match(r"(sendto|sendmsg|sendmmsg)\(\d+<UDP", rest)
        if not m:
            continue
        sends += 1
        size = re.findall(r"= (\d+)", rest)
        gso = re.search(r"cmsg_level=SOL_UDP, cmsg_type=(?:0x67|UDP_SEGMENT)[^}]*?cmsg_data=([^,}\]]+)", rest)
        if gso and size:
            raw = gso[1].strip().strip('"')
            seg = int.from_bytes(bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-f]{2})", raw)), "little") if "\\x" in raw else int(re.sub(r"\D", "", raw) or 0)
            datagrams += -(-int(size[-1]) // seg) if seg else 1
        else:
            datagrams += int(size[-1]) if m[1] == "sendmmsg" and size else 1
    os.unlink(out)
    if os.environ.get("CALLS"):
        print("   ", " ".join("%s:%s%s=%.3f" % (a, b, " " + c if c else "", v / max(got["ok"], 1)) for (a, b, c), v in names.most_common(14)))
    return calls, datagrams, sends, got


def measure(r, binary, nthreads, rate, label):
    big = max(r["size"], r["up"]) >= 100_000
    lis, cli = configs(r, nthreads)
    n = max(r["conns"], int(r["n"] * args.scale))
    try:
        procs.append(subprocess.Popen([LOAD, "serve", str(ORIGIN)], preexec_fn=pin(2)))
        proxy = start(binary, lis, "test")
        time.sleep(0.2)
        if r["loss"]:
            procs.append(subprocess.Popen([LOAD, "relay", str(RELAY), str(QUIC), str(r["loss"]), "1"]))
        gen = start(REF, cli, "client")
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", ALWAYS), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        beside = None
        if r["beside"]:
            # A client of their own: sharing one, the small requests wait in it behind the large
            # downloads, and it, not the binary under test, sets the downloads' rate.
            start(REF, cli.replace(":%d\n" % NEVER, ":%d\n" % BULK).replace(":%d\n" % ALWAYS, ":%d\n" % BULK2), "client2")
            time.sleep(0.5)
            cmd, env = load(dict(r, close=False, how="never"), 100000, path="/%d" % r["beside"], conns=4, up=0)
            cmd[2] = str(BULK)
            cmd[-1] = str(args.beside_rate)
            beside = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL)
            procs.append(beside)
            time.sleep(0.5)
        run(load(r, max(r["conns"], n // 10)))
        if args.perf:
            return sampled(r, n, proxy, label), 0
        wire = loopback()
        got, used, at_limit = full_load(r, n, gen, proxy)
        wire = loopback() - wire
        unit = got["bytes"] / 1e6 if big else got["ok"]
        out = {"cpu": used / max(unit, 1e-9) * (1e3 if big else 1e6), "rate": got["ok"] / got["s"] * (max(r["size"], r["up"]) / 1e6 if big else 1),
               "busy": used / got["s"], "gen": at_limit}
        if r["beside"]:
            # The CPU is both loads': per request of the light one it says little.
            out["cpu"] = used / got["s"]
            # Origin to proxy, proxy to client, client to load: about a third is the large downloads' own.
            out["beside"] = wire / 3e6 / got["s"]
        pace = rate or got["ok"] / got["s"] / 2
        paced = run(load(r, int(min(n, max(r["conns"] * 2, pace * 2))), rate=pace))
        out.update(p50=paced["p50"], p99=paced["p99"], p999=paced["p999"], lost=got["bad"] + paced["bad"])
        if not args.no_strace:
            k = max(r["conns"], n // 10)
            calls, datagrams, sends, traced_got = traced(r, k, proxy)
            out["sys"] = calls / max(traced_got["bytes"] / 1e6 if big else traced_got["ok"], 1e-9)
            out["dg"] = datagrams / max(sends, 1)
            # Datagrams of the binary under test, a request (a MB).
            out["sent"] = datagrams / max(traced_got["bytes"] / 1e6 if big else traced_got["ok"], 1e-9)
        return out, got["ok"] / got["s"] / 2
    finally:
        stop_all()


binaries = {"ref": args.ref, "ours": args.ours}
if args.twin:
    binaries["twin"] = args.twin
for port, proto in ((QUIC, "udp"), (NEVER, "tcp"), (ALWAYS, "tcp"), (ORIGIN, "tcp"), (RELAY, "udp"), (BULK, "tcp"), (BULK2, "tcp")):
    if any(l.split()[1].endswith(":%04X" % port) and (proto == "udp" or l.split()[3] == "0A") for l in open("/proc/net/" + proto).readlines()[1:]):
        sys.exit("port %d is taken" % port)
print("load %.1f at the start; columns: %s" % (os.getloadavg()[0], " ".join(binaries)), flush=True)
result = {"time": time.strftime("%Y-%m-%dT%H:%M", time.gmtime()), "load": os.getloadavg()[0]}
for nthreads in [int(t) for t in args.threads.split(",")]:
    for name in rows:
        r = ROWS[name]
        label = name if nthreads == 1 else f"{name}, {nthreads} threads"
        got = {b: [] for b in binaries}
        rate = 0
        for _ in range(args.rounds):
            for b, binary in binaries.items():
                try:
                    out, half = measure(r, os.path.abspath(binary), nthreads, rate, f"{label} {b}")
                except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
                    print(f"{label}: {b}: {type(e).__name__}", flush=True)
                    continue
                rate = rate or half
                got[b].append(out)
        if not all(got.values()):
            continue
        med = {b: {k: round(statistics.median(x[k] for x in v), 3) for k in v[0]} for b, v in got.items()}
        for b, v in got.items():
            med[b]["lost"] = sum(x["lost"] for x in v)
        result[label] = med
        print(f"{label:28}" + "  ".join(f"{k} " + "/".join(("%.0f" if abs(med['ref'][k]) >= 20 else "%.2f") % med[b][k] for b in binaries) for k in med["ref"]), flush=True)
print("load %.1f at the end" % os.getloadavg()[0])
if args.out:
    open(args.out, "a").write(json.dumps(result) + "\n")
