#!/usr/bin/env python3
"""What waits: light requests beside large ones, FastCGI connections multiplexed or not, the reference and others in turns.

    .claude/skills/catch-up/quiet.sh python3 -B mixed.py WORK NAME=BINARY... [--rounds 3] [--large 1048576] [--busy 40]
        [--clients 20] [--rps 500] [--seconds 4] [--conns mpx,one] [--threads 1]

Two h2load processes: `--busy` clients ask for `--large` bytes as fast as they are served (0 for none), `--clients` clients ask
for 1 kB at `--rps` together. The application is fcgi_app.rs with an `m:` port. Per binary, the median of the rounds: p50, p99 and
the longest of the light requests in us, the large answers and the light ones a second, CPU per request of both together, and
the application connections used. `--front` puts TLS or HTTP/2 clients before the same."""
import argparse, os, resource, statistics, subprocess, sys, time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("work")
parser.add_argument("binaries", nargs="+")
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--large", type=int, default=1 << 20)
parser.add_argument("--record", type=int, default=8184)
parser.add_argument("--busy", type=int, default=40)
parser.add_argument("--clients", type=int, default=20)
parser.add_argument("--rps", type=int, default=500)
parser.add_argument("--seconds", type=int, default=4)
parser.add_argument("--conns", default="mpx,own")
parser.add_argument("--threads", type=int, default=1)
parser.add_argument("--front", default="h1", choices=("h1", "tls", "h2"), help="what the clients speak: tls is HTTP/1.1 over TLS")
args = parser.parse_args()
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
TICK = os.sysconf("SC_CLK_TCK")
work = Path(args.work)
work.mkdir(parents=True, exist_ok=True)
source = Path(__file__).with_name("fcgi_app.rs")
app_binary = work / "fcgi_app"
if not app_binary.exists() or app_binary.stat().st_mtime < source.stat().st_mtime:
    subprocess.run(["rustc", "-O", "--edition", "2021", str(source), "-o", str(app_binary)], check=True)
PEM = work / "front.pem"
if args.front != "h1" and not PEM.exists():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
                    "-subj", "/CN=h", "-keyout", str(work / "key.pem"), "-out", str(work / "crt.pem")], check=True, capture_output=True)
    PEM.write_text((work / "crt.pem").read_text() + (work / "key.pem").read_text())
BASE = 24000 + os.getpid() % 500 * 4
APP, FRONT = BASE, BASE + 1


def config(mpx):
    options = "  option mpxs-conns\n  option get-values\n  option max-reqs 65535\n" if mpx else ""
    path = work / f"mixed-{mpx}.cfg"
    path.write_text(f"""global
  maxconn 8000
  log stderr len 2048 local0
  nbthread {args.threads}
defaults
  mode http
  timeout client 60s
  timeout server 60s
  timeout connect 5s
  log global
  option httplog
fcgi-app app
  docroot /srv/www
  option keep-conn
{options}frontend f
  bind 127.0.0.1:{FRONT}{f" ssl crt {PEM} alpn {'h2' if args.front == 'h2' else 'http/1.1'}" if args.front != "h1" else ""}
  default_backend b
backend b
  http-reuse always
  use-fcgi-app app
  server s 127.0.0.1:{APP} proto fcgi
""")
    return path


def cpu(process):
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def start(name, clients, extra):
    log = work / f"{name}.log"
    log.unlink(missing_ok=True)
    return log, subprocess.Popen(["timeout", "90", "h2load", *([] if args.front == "h2" else ["--h1"]), f"-c{clients}", f"--log-file={log}", *extra],
                                 stdout=open(work / f"{name}.out", "w"), stderr=subprocess.STDOUT)


def rows(log):
    return [line.split("\t") for line in log.read_text().splitlines()]


def measure(binary, mpx):
    errors = open(work / "app.log", "w")
    app = subprocess.Popen([str(app_binary), f"m:{APP}=1024/{args.record}"], stderr=errors)
    proxy = subprocess.Popen([binary, "-db", "-f", str(config(mpx))], stdout=subprocess.DEVNULL, stderr=open(work / "proxy.log", "w"))
    try:
        time.sleep(0.3)
        url = f"{'http' if args.front == 'h1' else 'https'}://127.0.0.1:{FRONT}/a.php"
        warm = start("warm", args.clients, [f"-n{args.clients * 20}", url])
        warm[1].wait()
        before = cpu(proxy)
        busy = None
        if args.busy:
            busy = start("busy", args.busy, [f"-D{args.seconds + 1}", f"{url}?n={args.large}"])
            time.sleep(0.3)
        light = start("light", args.clients, [f"--rps={args.rps / args.clients:g}", f"-n{args.rps * args.seconds}", url])
        light[1].wait()
        if busy:
            busy[1].wait()
        used = cpu(proxy) - before
        done = rows(light[0])
        times = sorted(int(r[2]) for r in done if r[1] == "200")
        big = [r for r in rows(busy[0]) if r[1] == "200"] if busy else []
        at = lambda share: times[min(len(times) - 1, int(len(times) * share))]
        return {"p50": at(0.5), "p99": at(0.99), "max": times[-1], "light/s": len(times) / args.seconds,
                "large/s": len(big) / (args.seconds + 1), "cpu": used / max(len(times) + len(big), 1) * 1e6,
                "failed": args.rps * args.seconds - len(times),
                "conns": (work / "app.log").read_text().count("\n")}
    finally:
        for process in (proxy, app):
            process.kill()
            process.wait()


binaries = [b.split("=", 1) for b in args.binaries]
print(f"load {os.getloadavg()[0]:.1f}; {args.front} clients; large {args.large} x {args.busy}, light {args.clients} clients at {args.rps}/s")
for conns in args.conns.split(","):
    found = {name: [] for name, _ in binaries}
    for round_ in range(args.rounds):
        for name, binary in binaries if round_ % 2 == 0 else binaries[::-1]:
            found[name].append(measure(binary, conns == "mpx"))
    for name, results in found.items():
        m = {key: statistics.median(r[key] for r in results) for key in results[0]}
        print(conns, f"{name:8}", " ".join(f"{key} {value:.0f}" for key, value in m.items()), flush=True)
