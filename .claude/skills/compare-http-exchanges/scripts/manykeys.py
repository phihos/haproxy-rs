#!/usr/bin/env python3
"""manykeys.py BINARY KEYS THREADS REQUESTS [h2]: the proxy's CPU a request with KEYS idle server connections
of different `pool-conn-name`, the cost of finding one by its key. All are made at once and kept, then 4 client
connections ask for random ones in turn. h2: the server speaks h2c. The reference is the server; 9000 keys are
near what its descriptor limit here allows. Also prints requests which failed and the connections made.
HELD=1 (with h2) holds one stream on each key's connection during the load.
ATTACH="strace -c -f -o FILE" or "perf stat -o FILE -e instructions,cycles" counts the load alone."""
import os, random, re, shutil, signal, socket, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reuse

REF = reuse.reference()
binary, keys, threads, total = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
h2 = len(sys.argv) > 5 and sys.argv[5] == "h2"

def port():
    while True:
        p = random.randint(10000, 30000)
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p)); return p
        except OSError:
            pass
        finally:
            s.close()

d = tempfile.mkdtemp(prefix="manykeys-")
fe, fe2, org = port(), port(), port()
common = "defaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 30s\n timeout http-keep-alive 300s\n"
open(d + "/org.cfg", "w").write(f"""global
 nbthread 1
 maxconn 9900
 tune.h2.be.glitches-threshold 0
 tune.h2.fe.max-total-streams 0
{common}
frontend o
 bind 127.0.0.1:{org} {"proto h2" if h2 else ""}
 http-request pause {"600s" if os.environ.get("HELD") else "6s"} if {{ req.hdr(x-warm) -m found }}
 http-request return status 200 content-type text/plain string hello
""")
open(d + "/p.cfg", "w").write(f"""global
 nbthread {threads}
 maxconn {os.environ.get("MAXC", 9000)}
 {os.environ.get("GLOBAL", "")}
 tune.h2.fe.max-concurrent-streams 20000
 tune.pool-high-fd-ratio 100
 tune.pool-low-fd-ratio 100
 stats socket {d}/s level admin
{common}
frontend fe
 bind 127.0.0.1:{fe}
 bind 127.0.0.1:{fe2} proto h2
 default_backend be
backend be
 http-reuse always
 server s 127.0.0.1:{org} pool-conn-name path pool-purge-delay 3600s {"proto h2" if h2 else ""}
""")

def cli(cmd):
    s = socket.socket(socket.AF_UNIX); s.connect(d + "/s"); s.sendall(cmd.encode() + b"\n")
    out = b""
    while True:
        got = s.recv(65536)
        if not got: return out.decode()
        out += got

def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

# PIN=1: the proxy on core 0, the origin on 1, the load on 2 and 3; without it a figure moves by half with
# where the scheduler puts them.
def pin(core):
    return ["taskset", "-c", core] if os.environ.get("PIN") else []

procs = [subprocess.Popen(pin("1") + [REF, "-f", d + "/org.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=open(d + "/o.err", "w"))]
try:
    procs.append(subprocess.Popen(pin("0") + [binary, "-f", d + "/p.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=open(d + "/p.err", "w")))
    proxy = procs[1]
    for _ in range(600):  # valgrind takes seconds to start
        try:
            socket.create_connection(("127.0.0.1", fe2)).close()
            break
        except OSError:
            time.sleep(0.1)
    time.sleep(0.3)
    url = lambda port, k: f"http://127.0.0.1:{port}/k{k}"
    open(d + "/warm", "w").write("".join(url(fe2, k) + "\n" for k in range(keys)))
    warm = ["h2load", "-n", str(keys), "-c", "1", "-m", str(keys), "-H", "x-warm: 1", "-i", d + "/warm"]
    if os.environ.get("HELD"):
        # HELD=1: the warming streams stay, so that every key has a connection with streams (h2 only).
        procs.append(subprocess.Popen(warm, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(300):
            time.sleep(0.2)
            rows = [l.split(",") for l in cli("show stat").splitlines()]
            if any(r[:2] == ["be", "s"] and int(r[rows[0].index("scur")]) >= keys for r in rows):
                break
        else:
            sys.exit("warm failed: not all streams arrived")
    else:
        w = subprocess.run(warm, capture_output=True, text=True, timeout=120)
        ok = re.search(r"(\d+) succeeded, (\d+) failed", w.stdout)
        if not ok or int(ok.group(1)) != keys:
            sys.exit("warm failed: " + w.stdout[-600:] + open(d + "/p.err").read()[-500:])
    # CLIENTS=64 keeps the proxy busy, so that what it costs to wake it does not blur the figure.
    clients = int(os.environ.get("CLIENTS", "4"))
    files = []
    for c in range(clients):
        order = list(range(keys))
        random.Random(c).shuffle(order)
        order = (order * (total // clients // keys + 1))[: max(total // clients, 1)]
        open(d + f"/u{c}", "w").write("".join(url(fe, k) + "\n" for k in order))
    attached = os.environ.get("ATTACH")  # e.g. "strace -c -f -o FILE": run on the proxy during the load
    tool = subprocess.Popen(attached.split() + ["-p", str(proxy.pid)]) if attached else None
    if tool:
        time.sleep(0.5)
    before = cli("show stat").splitlines()
    c0, t0 = cpu(proxy.pid), time.time()
    loads = [subprocess.Popen(pin("2,3") + ["h2load", "--h1", "-n", str(total // clients), "-c", "1", "-i", d + f"/u{c}"],
                              stdout=subprocess.PIPE, text=True) for c in range(clients)]
    good = bad = 0
    for l in loads:
        out = l.communicate(timeout=300)[0]
        m = re.search(r"(\d+) succeeded, (\d+) failed", out)
        good += int(m.group(1)); bad += int(m.group(2))
        bad += total // clients - sum(map(int, re.findall(r"(\d+) 2xx", out))) - int(m.group(2))
    c1, t1 = cpu(proxy.pid), time.time()
    if tool:
        tool.send_signal(signal.SIGINT)
        tool.wait(timeout=60)
    stat = cli("show stat").splitlines()
    cols = stat[0].lstrip("# ").split(",")
    s = dict(zip(cols, [l for l in stat if l.startswith("be,s,")][0].split(",")))
    b = dict(zip(cols, [l for l in before if l.startswith("be,s,")][0].split(",")))
    print(f"{binary} keys={keys} threads={threads}{' h2' if h2 else ''} "
          f"cpu_us/req={(c1 - c0) * 1e6 / total:.1f} req/s={total / (t1 - t0):.0f} ok={good} failed={bad} "
          f"connect={s['connect']} reuse={s['reuse']} load_connect={int(s['connect']) - int(b['connect'])} idle_cur={s.get('idle_conn_cur')} safe={s.get('safe_conn_cur')} "
          f"rss={open(f'/proc/{proxy.pid}/status').read().split('VmRSS:')[1].split()[0]}kB")
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
    shutil.rmtree(d, ignore_errors=True)
