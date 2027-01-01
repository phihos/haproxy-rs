#!/usr/bin/env python3
"""Transfers over HTTP/3 which stop: many at once, every byte checked, and the state of both ends when one stands still.

    stall.py SERVER SEED [SECONDS=50]
Client: HTTP/1 threads (stall.rs) -> a gateway haproxy (`server quic4@`, CLIENT=, default SERVER) -> [relay with loss and
reordering] -> SERVER's `quic4@` bind -> origin (stall.rs). The seed draws the case; each of these overrides it:
G= connections, S= streams on each, LOSS=, REORDER= (percent), THREADS= (server), CTHREADS= (gateway),
REUSE=never (a QUIC connection for every request), SMALL=0|1 (small flow control windows), CC=, PAUSE= (percent of transfers whose client or origin stops reading for up to
5 s), CUT= (percent the client abandons), SIZES=a,b, KINDS=dux (down, up, both), STALL= seconds without progress which
are reported (6). TRACE=1 keeps `trace quic`/`qmux`/`h3` of both ends in ring files of W (last 60 MB).
A report is a STALL or FAIL line; W (printed, kept when there is one) then has `show quic full`, `show sess all`."""
import os, sys, random, socket, subprocess, tempfile, time, shutil, signal
binary = os.path.abspath(sys.argv[1])
seed = int(sys.argv[2])
seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 50
client = os.path.abspath(os.environ.get("CLIENT", binary))
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(HERE + "/../../../..")
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-stall-")
os.makedirs(W, exist_ok=True)
R = random.Random(seed)
def pick(name, choices):
    drawn = R.choice(choices)
    return type(drawn)(os.environ[name]) if name in os.environ else drawn
c = dict(
    G=pick("G", [1, 1, 8]), S=pick("S", [1, 8, 50]), LOSS=pick("LOSS", [0.0, 0.0, 1.0, 5.0]),
    REORDER=pick("REORDER", [0.0, 0.0, 10.0]), THREADS=pick("THREADS", [1, 4]), CTHREADS=pick("CTHREADS", [1, 2]),
    REUSE=pick("REUSE", ["always", "always", "never"]), SMALL=pick("SMALL", [0, 0, 1]), CC=pick("CC", ["cubic", "cubic", "newreno", "bbr"]), PAUSE=pick("PAUSE", [0.0, 5.0, 20.0]),
    CUT=pick("CUT", [0.0, 0.0, 5.0]), SIZES=pick("SIZES", ["100000,1000000,10000000", "100000,1000000,1000000,10000000", "1000000"]),
    KINDS=pick("KINDS", ["du", "du", "dux", "d", "u"]), STALL=pick("STALL", [6.0]))
base = int(os.environ.get("BASE", "0")) or 20000 + (os.getpid() % 700) * 16
ORIGIN, QUIC, RELAY, GW, DIRECT = range(base, base + 5)
exe = W + "/stall"
if not os.path.exists(exe):
    subprocess.run(["rustc", "-O", "--edition", "2021", "-o", exe, HERE + "/stall.rs"], check=True)
certs = REPO + "/crates/hap-tls/src/client/testdata"
open(W + "/s.pem", "w").write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
def glob(side, threads, small, extra=""):
    o = f"global\n  nbthread {threads}\n  limited-quic\n  stats socket {W}/{side}.sock level admin\n  maxconn 4000\n{extra}"
    if small:
        o += f"  tune.quic.{side}.stream.rxbuf 16k\n  tune.quic.{side}.stream.data-ratio 90\n"
    if os.environ.get("TRACE"):
        o += f"  expose-experimental-directives\nring t\n  format timed\n  size 60m\n  maxlen 1000\n  backing-file {W}/{side}.ring\n"
        o += "traces\n" + "".join(f"  trace {s} sink t level developer verbosity clean start now\n" for s in ("quic", "qmux", "h3"))
    return o
DFLT = "defaults\n  mode http\n  log stdout format raw local0\n  option httplog\n  option dontlog-normal\n  timeout client 120s\n  timeout server 120s\n  timeout connect 5s\n  timeout queue 60s\n"
small = c["SMALL"]
server = glob("fe", c["THREADS"], small) + DFLT + f"""listen l
  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3 quic-cc-algo {c['CC']}
  server s 127.0.0.1:{ORIGIN}
"""
port = RELAY if c["LOSS"] or c["REORDER"] else QUIC
extra = "  tune.rcvbuf.backend 4m\n  tune.rcvbuf.server 4m\n"
if not os.environ.get("TRACE"):
    extra += "  expose-experimental-directives\n"
gateway = glob("be", c["CTHREADS"], small, extra) + DFLT + f"frontend g\n  bind 127.0.0.1:{GW}\n"
gateway += "".join(f"  use_backend b{g} if {{ path_beg /g{g}/ }}\n" for g in range(c["G"]))
for g in range(c["G"]):
    gateway += f"backend b{g}\n  http-reuse {c['REUSE']}\n  server s quic4@127.0.0.1:{port} ssl verify none alpn h3 sni str(a.example) quic-cc-algo {c['CC']}\n"
procs = []
def start(args, name):
    p = subprocess.Popen(args, stdout=open(f"{W}/{name}.log", "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p
def cli(side, command):
    try:
        k = socket.socket(socket.AF_UNIX)
        k.settimeout(5)
        k.connect(f"{W}/{side}.sock")
        k.sendall(command.encode() + b"\n")
        out = b""
        while True:
            d = k.recv(1 << 20)
            if not d:
                return out.decode(errors="replace")
            out += d
    except OSError as e:
        return f"{command}: {e}\n"
reports = 0
def dump(line):
    global reports
    reports += 1
    if reports > 3:
        return
    text = line + "\n"
    for turn in range(2):
        for side, what in (("fe", "show quic full"), ("fe", "show stat"), ("fe", "show info"), ("be", "show stat"), ("fe", "show sess all"), ("be", "show sess all"), ("be", "show quic full"), ("be", "show fd")):
            text += f"######## {time.time():.1f} {side}: {what}\n" + cli(side, what)
        text += open("/proc/net/udp").read()
        time.sleep(1.5)
    open(f"{W}/report{reports}.txt", "w").write(text)
    print(f"state in {W}/report{reports}.txt", flush=True)
bad = 0
shown = {}
try:
    for name, text in (("server", server), ("gateway", gateway)):
        open(f"{W}/{name}.cfg", "w").write(text)
    start([exe, "serve", str(ORIGIN)], "origin")
    start([binary, "-f", W + "/server.cfg", "-db"], "server")
    if port == RELAY:
        start([exe, "relay", str(RELAY), str(QUIC), str(c["LOSS"]), str(c["REORDER"]), str(seed)], "relay")
    time.sleep(0.2)
    start([client, "-f", W + "/gateway.cfg", "-db"], "gateway")
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", GW), timeout=1).close()
            break
        except OSError:
            time.sleep(0.05)
    time.sleep(0.2)
    # A request first, so that the others find a connection to share.
    for g in range(c["G"]):
        s = socket.create_connection(("127.0.0.1", GW), timeout=20)
        s.sendall(f"GET /g{g}/warm HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n".encode())
        while s.recv(65536):
            pass
        s.close()
    print(f"seed {seed} {' '.join(f'{k}={v}' for k, v in c.items())} W={W}", flush=True)
    load = subprocess.Popen([exe, "run", str(GW), str(seconds), str(seed), str(c["G"]), str(c["S"]), str(c["STALL"]),
        c["SIZES"], c["KINDS"], str(c["PAUSE"]), str(c["CUT"])], stdout=subprocess.PIPE, text=True)
    procs.append(load)
    for line in load.stdout:
        line = line.rstrip()
        if line.startswith(("STALL", "FAIL")):
            bad += 1
            # The first of each kind: starved ones must not hide the failed.
            kind = line.split()[0]
            shown[kind] = shown.get(kind, 0) + 1
            if shown[kind] <= 20:
                print(line, flush=True)
            dump(line)
        else:
            print(line, flush=True)
    for side in ("fe", "be"):
        rows = [l.split(",") for l in cli(side, "show stat").splitlines() if l]
        seen = {k: v for row in rows[1:] for k, v in zip(rows[0], row) if k.startswith("quic_") and v not in ("", "0")
                and any(w in k for w in ("gap", "lost", "dropped_parsing", "bufoverrun", "reordered", "transp_err", "glitch"))}
        print(side, seen)
    for name in ("origin", "server", "gateway"):
        for line in open(f"{W}/{name}.log").read().splitlines():
            if "BAD" in line or "panic" in line or ("ALERT" in line):
                print(name, line[:200])
                break
    for p in procs[:3]:
        if p.poll() is not None:
            print("DIED", p.args[0], p.returncode)
            bad += 1
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.kill()
            p.wait()
    if not bad and not os.environ.get("W"):
        shutil.rmtree(W, ignore_errors=True)
if bad:
    print(f"{bad} reports {shown}, kept in {W}")
