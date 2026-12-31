#!/usr/bin/env python3
"""What a filter costs a request: one kept connection through a proxy with one thread.
  quiet.sh python3 -B cost.py time ROUNDS NAME=BINARY... [-- CASE...]    CPU us of the proxy, median us and its page faults, a request
  python3 -B cost.py ir NAME=BINARY... [-- CASE...]                      instructions a request (callgrind)
  python3 -B cost.py strace NAME=BINARY... [-- CASE...]                  system calls a request
  python3 -B cost.py dump BINARY CASE OUT [N]                            keeps the dump for `icount.py sum OUT N`
Cases are `<filter>-<get|post>`; post is 60 kB of request body. Default: all of CASES. SIZE=1048576: the response's body."""
import glob, os, random, re, shutil, signal, socket, subprocess, sys, tempfile, time, statistics, resource
from concurrent.futures import ThreadPoolExecutor
resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
# glibc copies what is long with `rep movsb`, which callgrind counts once per byte.
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")
CASES = ["none-get", "none-post", "lua-get", "lua-post", "spoe-get", "comp-get", "bwlim-get", "bwlim-post", "rule-get"]
LUA = """local F = {flags = filter.FLT_CFG_FL_HTX}
F.__index = F
function F:new() return setmetatable({}, F) end
function F:start_analyze(txn, chn) filter.register_data_filter(self, chn) return filter.CONTINUE end
function F:http_headers(txn, msg) return filter.CONTINUE end
function F:http_payload(txn, msg) end
function F:http_end(txn, msg) return filter.CONTINUE end
core.register_filter("pass", F, function(f) return f end)
core.register_action("noop", {"http-req"}, function(txn) end)
"""
SPOE = """[e]
spoe-agent ag
    messages m
    use-backend agents
    option var-prefix spoe
    timeout processing 2s
spoe-message m
    args src
    event on-frontend-http-request
"""

def free_port():
    while True:
        n = random.randrange(20000, 30000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", n))
            except OSError:
                continue
        return n

def config(d, kind, fe, be, agent):
    top, rules, extra = "", "", ""
    if kind in ("lua", "rule"):
        open(d + "/f.lua", "w").write(LUA)
        top = "  lua-load %s/f.lua\n" % d
    if kind == "lua":
        rules = "  filter lua.pass\n"
    elif kind == "rule":
        rules = "  http-request lua.noop\n"
    elif kind == "spoe":
        open(d + "/spoe.conf", "w").write(SPOE)
        rules = "  filter spoe engine e config %s/spoe.conf\n" % d
        extra = "backend agents\n  mode spop\n  server a 127.0.0.1:%d\n" % agent
    elif kind == "comp":
        rules = "  filter compression\n  compression algo gzip\n  compression type text/plain\n"
    elif kind == "bwlim":
        rules = ("  filter bwlim-out down default-limit 1000m default-period 1s\n"
                 "  filter bwlim-in up default-limit 1000m default-period 1s\n"
                 "  http-response set-bandwidth-limit down\n  http-request set-bandwidth-limit up\n")
    open(d + "/c.cfg", "w").write(
        "global\n  nbthread 1\n  maxconn 100\n  chroot /\n" + top +
        "defaults\n  mode http\n  timeout client 300s\n  timeout server 300s\n  timeout connect 50s\n"
        "frontend fe\n  bind 127.0.0.1:%d\n%s  default_backend be\n" % (fe, rules) +
        "backend be\n  server s1 127.0.0.1:%d\n%s" % (be, extra))
    return d + "/c.cfg"

def cpu_us(p):
    tasks = "/proc/%d/task" % p.pid
    return sum(int(open(os.path.join(tasks, t, "schedstat")).read().split()[0]) for t in os.listdir(tasks)) / 1000

def faults(p):
    return int(open("/proc/%d/stat" % p.pid).read().rsplit(")", 1)[1].split()[7])

def run(tools, binary, case, mode, out=None, n=None):
    kind, method = case.rsplit("-", 1)
    body = 60000 if method == "post" else 0
    d = tempfile.mkdtemp(dir=tools)
    fe, be, agent = free_port(), free_port(), free_port()
    procs = []
    try:
        procs.append(subprocess.Popen([tools + "/cost", "serve", str(be), os.environ.get("SIZE", "20000" if kind == "comp" else "100")]))
        if kind == "spoe":
            procs.append(subprocess.Popen([tools + "/fastagent", str(agent)]))
        cmd = [binary, "-db", "-f", config(d, kind, fe, be, agent)]
        if mode == "ir":
            cmd = ["valgrind", "--tool=callgrind", "--callgrind-out-file=" + d + "/cg", "--vgdb-prefix=" + d + "/vgdb"] + cmd
        err = open(d + "/err", "w")
        p = subprocess.Popen(cmd, stdout=err, stderr=err)
        procs.append(p)
        for _ in range(600):
            try:
                socket.create_connection(("127.0.0.1", fe), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.3)
        def load(count):
            r = subprocess.run([tools + "/cost", "load", str(fe), method.upper(), str(body), str(count)],
                               capture_output=True, text=True, timeout=600)
            assert r.returncode == 0, (case, r.stderr, open(d + "/err").read())
            return float(r.stdout)
        if mode == "ir":
            n = n or 1000
            load(300)
            time.sleep(0.3)
            ctl = lambda *a: subprocess.run(["callgrind_control", "--vgdb-prefix=" + d + "/vgdb", *a, str(p.pid)],
                                            capture_output=True, text=True, timeout=60)
            ctl("-z")
            load(n)
            time.sleep(0.3)
            r = ctl("-d")
            for _ in range(100):
                if glob.glob(d + "/cg.*"):
                    break
                time.sleep(0.1)
            time.sleep(0.5)
            f = sorted(glob.glob(d + "/cg.*"))[0]
            total = int(re.search(r"^summary: (\d+)", open(f).read(), re.M).group(1))
            if out:
                shutil.move(f, out)
            return total // n
        load(2000)
        if mode == "strace":
            n = n or 1000
            st = subprocess.Popen(["strace", "-f", "-c", "-p", str(p.pid), "-o", d + "/st"], stderr=subprocess.DEVNULL)
            time.sleep(0.5)
            load(n)
            st.send_signal(signal.SIGINT)
            st.wait()
            rows = [line.split() for line in open(d + "/st")]
            return " ".join("%s=%.1f" % (x[-1], int(x[3]) / n) for x in rows
                            if len(x) >= 5 and x[3].isdigit() and (int(x[3]) >= n // 2 or x[-1] == "total"))
        before, faulted = cpu_us(p), faults(p)
        n = n or 20000
        median = load(n)
        return (cpu_us(p) - before) / n, median, (faults(p) - faulted) / n
    finally:
        for q in procs:
            q.kill()
            q.wait()
        shutil.rmtree(d, ignore_errors=True)

def main():
    args = sys.argv[1:]
    mode = args.pop(0)
    cases = CASES
    if "--" in args:
        cases = args[args.index("--") + 1:]
        args = args[:args.index("--")]
    tools = tempfile.mkdtemp(prefix="filter-cost-")
    try:
        subprocess.run(["rustc", "-O", "--edition", "2024", "-o", tools + "/cost", HERE + "/cost.rs"], check=True)
        subprocess.run(["rustc", "-O", "--edition", "2024", "-o", tools + "/fastagent",
                        HERE + "/../compare-spoe/fastagent.rs"], check=True)
        if mode == "dump":
            binary, case, out = args[:3]
            n = int(args[3]) if len(args) > 3 else 1000
            print(case, run(tools, binary, case, "ir", out, n), "instr/req")
        elif mode == "strace":
            for c in cases:
                for a in args:
                    name, binary = a.split("=", 1)
                    print("%-12s %-6s" % (c, name), run(tools, binary, c, "strace"))
        elif mode == "ir":
            bins = dict(a.split("=", 1) for a in args)
            with ThreadPoolExecutor(3) as pool:
                got = {(c, b): pool.submit(run, tools, bins[b], c, "ir") for c in cases for b in bins}
                print("%-12s" % "instr/req" + "".join("%10s" % b for b in bins))
                for c in cases:
                    print("%-12s" % c + "".join("%10d" % got[c, b].result() for b in bins))
        else:
            rounds = int(args.pop(0))
            bins = dict(a.split("=", 1) for a in args)
            print("%-12s" % "cpu/p50 us" + "".join("%22s" % b for b in bins))
            for c in cases:
                got = {b: [] for b in bins}
                for i in range(rounds):
                    for b in list(bins)[::1 if i % 2 == 0 else -1]:
                        got[b].append(run(tools, bins[b], c, "time"))
                print("%-12s" % c + "".join("%8.1f /%6.1f /%5.1f" % tuple(map(statistics.median, zip(*got[b]))) for b in bins))
    finally:
        shutil.rmtree(tools, ignore_errors=True)

main()
