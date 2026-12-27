#!/usr/bin/env python3
"""Requests a second with an agent which answers at once: one proxy, one agent, a load.

  speed.py <haproxy> <threads> <connections> <seconds> [close]

SRV holds options of the agent's server line. Prints the rate, the proxy's CPU time, memory, descriptors and the
counters of the agent's server. fastagent.rs and load.rs are built into a temporary directory, removed at the end.
"""
import atexit, os, resource, shutil, socket, subprocess, sys, tempfile, time
resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
HERE = os.path.dirname(os.path.abspath(__file__))
D = tempfile.mkdtemp(prefix="spoe-speed-")
atexit.register(shutil.rmtree, D, True)
for tool in ["fastagent", "load"]:
    subprocess.run(["rustc", "-O", "--edition", "2024", os.path.join(HERE, tool + ".rs"), "-o", D + "/" + tool], check=True)
def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
binary, threads, conns, secs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
close = ["close"] if "close" in sys.argv[5:] else []
extra = os.environ.get("SRV", "")
fe, ag = port(), port()
open(D + "/c.cfg", "w").write("""global
    nbthread %s
    stats socket %s/cli level admin
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:%d
    filter spoe engine e config %s/spoe.conf
    http-request return status 200 content-type text/plain string ok hdr x-score %%[var(sess.spoe.score)]
backend agents
    mode spop
    server a 127.0.0.1:%d %s
""" % (threads, D, fe, D, ag, extra))
open(D + "/spoe.conf", "w").write("""[e]
spoe-agent ag
    messages m
    use-backend agents
    option var-prefix spoe
    timeout processing 2s
spoe-message m
    args src
    event on-frontend-http-request
""")
a = subprocess.Popen([D + "/fastagent", str(ag)])
p = subprocess.Popen([binary, "-db", "-f", D + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.5)
    def rss():
        return [int(l.split()[1]) for l in open("/proc/%d/status" % p.pid) if l.startswith("VmRSS")][0]
    def cpu():
        f = open("/proc/%d/stat" % p.pid).read().rsplit(") ", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    def fds(): return len(os.listdir("/proc/%d/fd" % p.pid))
    before = rss()
    l = subprocess.Popen([D + "/load", "127.0.0.1:%d" % fe, conns, secs] + close, stdout=subprocess.PIPE, text=True)
    time.sleep(int(secs) / 2)
    mid = rss(), fds()
    out = l.communicate()[0].strip()
    s = socket.socket(socket.AF_UNIX); s.connect(D + "/cli"); s.sendall(b"show stat\n"); got = b""
    while True:
        c = s.recv(65536)
        if not c: break
        got += c
    rows = got.decode().split("\n"); names = rows[0].lstrip("# ").split(",")
    for r in rows[1:]:
        c = r.split(",")
        if c[0] == "agents" and c[1] == "a":
            d = dict(zip(names, c))
            stat = " ".join("%s=%s" % (n, d[n]) for n in ["smax", "stot", "connect", "reuse", "econ", "eresp", "wretr", "idle_conn_cur"])
    time.sleep(1)
    print(out, "| cpu %.1fs rss %d -> %d mid, %d after; fds %d mid %d after |" % (cpu(), before, mid[0], rss(), mid[1], fds()), stat)
finally:
    p.kill(); a.kill(); p.wait(); a.wait()
