#!/usr/bin/env python3
# `shards`, `thread` and thread groups on a QUIC bind line: sockets, listeners and statistics, then many short
# connections through them, also over a reload (-sf with -x). The client is the reference.
#   shards.py BIN [CASE...]      BASE moves the ports; N requests per case (400)
import concurrent.futures, os, re, signal, socket, subprocess, sys, time
sys.dont_write_bytecode = True
from common import *

BIN = sys.argv[1]
N = int(os.environ.get("N", "400"))
CASES = {
    "plain":        ("nbthread 4", ""),
    "by-thread":    ("nbthread 4", "shards by-thread"),
    "by-group":     ("nbthread 4", "shards by-group"),
    "three":        ("nbthread 4", "shards 3"),
    "nine":         ("nbthread 4", "shards 9"),
    "groups":       ("nbthread 4\n  thread-groups 2", ""),
    "groups-one":   ("nbthread 4\n  thread-groups 2", "shards 1"),
    "groups-thread": ("nbthread 4\n  thread-groups 2", "shards by-thread"),
    "groups-three": ("nbthread 4\n  thread-groups 2", "shards 3"),
    "groups-some":  ("nbthread 4\n  thread-groups 2", "thread 1/2,2/1- shards by-thread"),
    "some":         ("nbthread 4", "thread 2-3 shards by-thread"),
    "lstnr":        ("nbthread 4\n  thread-groups 2", "shards by-thread quic-socket listener"),
    "default":      ("nbthread 4\n  tune.listener.default-shards by-thread", ""),
    "process":      ("nbthread 4\n  thread-groups 2\n  tune.listener.default-shards by-process", ""),
    "noreuse":      ("nbthread 4\n  noreuseport", "shards by-thread"),
}

def cli(sock, command):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sock)
    s.sendall(command.encode() + b"\n"); out = b""
    while True:
        b = s.recv(65536)
        if not b: return out.decode()
        out += b

def udp(port):
    want = ":%04X" % port
    lines = [l.split() for l in open("/proc/net/udp").readlines()[1:]]
    mine = [l for l in lines if l[1].endswith(want) and l[2] == "00000000:0000"]
    return len(mine), len({l[9] for l in mine}), sum(int(l[12]) for l in mine)

def load(http, count):
    def one(i):
        return exchange(http, req("/%d" % i), timeout=15).split(b"\r\n", 1)[0]
    got = {}
    with concurrent.futures.ThreadPoolExecutor(24) as pool:
        for line in pool.map(one, range(count)):
            got[line.decode("latin1")] = got.get(line.decode("latin1"), 0) + 1
    return got

def run(name):
    glob, bind = CASES[name]
    base = BASE + 10 * list(CASES).index(name)
    quic, back, http = base, base + 1, base + 2
    sock = f"{W}/s{quic}.sock"
    cfg = server_cfg(quic, back, "  " + glob + "\n  stats socket %s.x expose-fd listeners" % sock, "  option socket-stats", bind)
    cfg = cfg.replace("  log stdout format raw local0\n", "").replace("b\n  server s", "b\n  server s")
    cfg += f"frontend origin\n  bind 127.0.0.1:{back}\n  http-request return status 200 content-type text/plain string ok\n"
    procs = []
    try:
        server = start(BIN, cfg, name); procs.append(server)
        client = start(REF, client_cfg(http, quic, reuse="  http-reuse never"), name + "-c"); procs.append(client)
        time.sleep(0.5)
        if server.poll() is not None:
            print(name, "start", server.returncode); print(re.sub(W, "W", open(f"{W}/{name}.log").read())); return
        wait_port(http)
        for l in open(f"{W}/{name}.log"):
            print(name, "says", re.sub(r"\(\d+\) :|" + W, "", l).rstrip())
        print(name, "sockets=%d inodes=%d" % udp(quic)[:2])
        info = dict(l.split(": ", 1) for l in cli(sock, "show info").splitlines() if ": " in l)
        print(name, "Maxsock", info.get("Maxsock"), "Maxconn", info.get("Maxconn"), "Listeners", info.get("Listeners"))
        fds = sorted(re.sub(r"^.*?(gid=\S+ tmask=\S+ umask=\S+).*?(\(\w+\)) (l\S+).*$", r"\1 \2 \3", l) for l in cli(sock, "show fd -l").splitlines() if re.search(r"lport=%d\b" % quic, l) and "iocb" in l and "back=" not in l)
        print(name, "fd", fds)
        print(name, "load", load(http, N))
        print(name, "drops", udp(quic)[2])
        stat = [l.split(",") for l in cli(sock, "show stat").splitlines() if l.startswith("f,")]
        head = cli(sock, "show stat").splitlines()[0].lstrip("# ").split(",")
        for row in stat:
            r = dict(zip(head, row))
            # How many each listener had is the kernel's doing.
            print(name, "stat", r["svname"], r["iid"], r["sid"], "used" if r["stot"] not in ("0", "") else "idle")
        # A reload which takes the sockets over, under load.
        with concurrent.futures.ThreadPoolExecutor(1) as side:
            running = side.submit(load, http, N * 3)
            time.sleep(0.15)
            path = f"{W}/{name}.cfg"
            log = open(f"{W}/{name}-new.log", "w")
            new = subprocess.Popen([BIN, "-f", path, "-db", "-sf", str(server.pid), "-x", sock + ".x"], stdout=log, stderr=subprocess.STDOUT)
            procs.append(new)
            print(name, "reload load", running.result())
        time.sleep(0.3)
        print(name, "after sockets=%d inodes=%d" % udp(quic)[:2], "load", load(http, N // 4))
    finally:
        for p in procs:
            p.kill(); p.wait()

for name in sys.argv[2:] or CASES:
    run(name)
