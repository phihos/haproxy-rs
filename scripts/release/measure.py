#!/usr/bin/env python3
"""CPU per request of any number of builds under a row of loads, to judge a way of building. The first one is the base.

    .claude/skills/catch-up/quiet.sh python3 -B scripts/release/measure.py ROUNDS NAME=BINARY... [--only load,load]

The proxy is on core 0 (all cores for the load with four threads), the origin (the reference) on core 1, the client on
2 and 3. The builds take turns within each round, and the order turns about. Needs h2load, rustc and the reference
(UPSTREAM). The last loads use what training/main.rs never does. TLS bulk and QUIC: compare-tls-handshakes' bulk.py and
compare-quic-interop's speed.py. Figures are CPU microseconds of the proxy per request: the median of the rounds, and
its ratio to the base."""
import argparse, os, resource, shutil, socket, statistics, subprocess, sys, tempfile, time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("rounds", type=int)
parser.add_argument("binary", nargs="+", help="NAME=PATH")
parser.add_argument("--only", default="")
args = parser.parse_args()
bins = dict(a.split("=", 1) for a in args.binary)
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
ROOT = Path(__file__).resolve().parents[2]
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
work = Path(tempfile.mkdtemp(prefix="measure-"))
loader = work / "load"
subprocess.run(["rustc", "-O", "--edition", "2021", "-o", loader,
                ROOT / ".claude/skills/compare-quic-interop/runtime/load.rs"], check=True)
certs = ROOT / "crates/hap-tls/src/client/testdata"
(work / "pem").write_text((certs / "server.crt").read_text() + (certs / "server.key").read_text())
(work / "map").write_text("/a alpha\n/b beta\n")
BASE = 22000 + os.getpid() % 300 * 16
ORIGIN, ORIGIN2, FRONT = BASE, BASE + 1, BASE + 2
DEFAULTS = "defaults\n  mode http\n  timeout client 60s\n  timeout server 60s\n  timeout connect 5s\n"
GLOBAL = "global\n  maxconn 9000\n  chroot /\n  nbthread %d\n"
BROWSER = ["user-agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
           "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
           'sec-ch-ua: "Chromium";v="130", "Not?A_Brand";v="99"', "sec-ch-ua-mobile: ?0", "sec-fetch-site: same-origin",
           "sec-fetch-mode: navigate", "sec-fetch-dest: document", "referer: https://a.example/index.html",
           "accept-encoding: gzip, deflate, br", "accept-language: en-GB,en-US;q=0.9",
           "cookie: session=0123456789abcdef0123456789abcdef; theme=dark"]
# Converters, fetches and actions the training has no rule with.
UNTRAINED = """  http-request set-header x-a %[req.hdr(host),sha1,hex,lower]
  http-request set-header x-b %[path,regsub(/,_,g),base64]
  http-request set-header x-c %[url_param(q),url_dec,crc32,mul(3),add(1)]
  http-request set-header x-d %[req.hdrs,length] if { req.fhdr_cnt(host) 1 } { path -m end / }
  http-request replace-header host ([^.]*)\\.(.*) \\2.\\1
  http-response set-header x-e %[date,http_date] if { status 200:299 }
  http-response replace-value cache-control max-age=(.*) s-maxage=\\1
"""


def proxy(threads=1, bind="", server="", mode="http", extra="", glob=""):
    text = GLOBAL % threads + glob + DEFAULTS.replace("mode http", "mode " + mode)
    return text + f"frontend f\n  bind 127.0.0.1:{FRONT} {bind}\n{extra}  default_backend b\nbackend b\n  server s 127.0.0.1:{ORIGIN} {server}\n"


def h2load(scheme="http", *extra):
    return lambda n, warm: ["h2load", "-t2", "-c40", f"-n{n}", *extra, f"{scheme}://127.0.0.1:{FRONT}/a?q=%31"]


H1 = h2load("http", "--h1")
TLS = f"ssl crt {work}/pem alpn h2,http/1.1"
# name: (configuration, client, requests, cores of the proxy)
LOADS = {
    "h1": (proxy(), H1, 100000, "0"),
    "h1-4threads": (proxy(4), H1, 100000, "0-3"),
    "browser": (proxy(), h2load("http", "--h1", *(x for h in BROWSER for x in ("-H", h))), 100000, "0"),
    "closed": (proxy(), lambda n, warm: [str(loader), "load", str(FRONT), "/a", "32", str(n), "0"], 20000, "0"),
    "h2": (proxy(bind="proto h2"), h2load("http", "-m10"), 100000, "0"),
    "h2-server": (proxy(server="proto h2"), H1, 100000, "0"),
    "tls-h1": (proxy(bind=TLS), h2load("https", "--h1"), 100000, "0"),
    "tls-h2": (proxy(bind=TLS), h2load("https", "-m10"), 100000, "0"),
    "tcp": (proxy(mode="tcp"), H1, 100000, "0"),
    "log": (proxy(extra="  log 127.0.0.1:9 local0\n  option httplog\n"), H1, 100000, "0"),
    "untrained-rules": (proxy(extra=UNTRAINED), h2load("http", "--h1", "-H", "cache-control: max-age=5"), 100000, "0"),
    # A whole service the training never calls: all of its code is cold to the profile.
    "untrained-service": (proxy(extra="  http-request use-service prometheus-exporter\n"), h2load("http", "--h1"), 4000, "0"),
}
only = [name for name in args.only.split(",") if name]
assert all(name in LOADS for name in only), "loads: " + " ".join(LOADS)


def start(binary, text, name, cores, port, env=None):
    (work / f"{name}.cfg").write_text(text)
    process = subprocess.Popen(["taskset", "-c", cores, binary, "-db", "-f", str(work / f"{name}.cfg")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
    sys.exit(f"{binary} does not start with {name}.cfg")


def stop(process):
    process.kill()
    process.wait()


def on_cpu(process):
    return sum(int((t / "schedstat").read_text().split()[0]) for t in Path(f"/proc/{process.pid}/task").iterdir()) / 1000


def send(command):
    out = subprocess.run(["taskset", "-c", "2,3", *command], capture_output=True, text=True, timeout=300).stdout
    assert " 0 failed" in out or '"bad": 0' in out, out


HTX = "  http-request return status 200 content-type text/plain hdr cache-control max-age=60 string %s\n" % ("x" * 100)
ORIGINS = {"": GLOBAL % 1 + DEFAULTS + f"frontend s\n  bind 127.0.0.1:{ORIGIN}\n" + HTX,
           "h2": GLOBAL % 1 + DEFAULTS + f"frontend s\n  bind 127.0.0.1:{ORIGIN} proto h2\n" + HTX}
results = {(load, name): [] for load in LOADS for name in bins}
try:
    for load, (config, client, requests, cores) in LOADS.items():
        if only and load not in only:
            continue
        origin = start(REF, ORIGINS["h2" if load == "h2-server" else ""], "origin", "1", ORIGIN)
        try:
            for i in range(args.rounds):
                for name in (list(bins) if i % 2 == 0 else list(bins)[::-1]):
                    process = start(bins[name], config, "proxy", cores, FRONT)
                    try:
                        send(client(4000, True))
                        before = on_cpu(process)
                        send(client(requests, False))
                        results[load, name].append((on_cpu(process) - before) / requests)
                    finally:
                        stop(process)
        finally:
            stop(origin)
        base = statistics.median(results[load, next(iter(bins))])
        row = [f"{n} {statistics.median(results[load, n]):.1f} ({statistics.median(results[load, n]) / base:.2f})" for n in bins]
        spread = max((max(r) - min(r)) / statistics.median(r) for r in (results[load, n] for n in bins))
        print(f"{load:16}" + "  ".join(row) + f"  spread {spread:.0%}", flush=True)
finally:
    shutil.rmtree(work)
print(f"load average {os.getloadavg()[0]:.1f}; {args.rounds} rounds; CPU us per request, median")
