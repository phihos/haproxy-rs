#!/usr/bin/env python3
"""Soft stop and stick tables: random tables (with `expire`, `nopurge`, `disabled`, a peers section with
and without a remote peer), entries set and streams held, then SIGUSR1, and `show table` on a command line
connection made before, at several times.

  softstop.py <reference haproxy> <our haproxy> <first seed> <cases>

`shutdown frontend g` wakes the proxy's task: with the signal right behind it, C's task runs after the stop and empties
g in about two of three runs (and never with 0.2 s between them), so the script waits."""
import os, socket, subprocess, sys, time, random, signal, threading, tempfile, shutil, re
REF, OURS = sys.argv[1], sys.argv[2]

def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class CLI:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX); self.s.settimeout(3); self.s.connect(path)
        self.s.sendall(b"prompt\n"); self.read()
    def read(self):
        b = b""
        while not b.endswith(b"> "):
            d = self.s.recv(65536)
            if not d: return b + b"<closed>"
            b += d
        return b[:-2]
    def cmd(self, c):
        try:
            self.s.sendall(c.encode() + b"\n"); return self.read()
        except OSError as e:
            return repr(type(e)).encode()

def norm(b):
    out = []
    for l in b.decode(errors="replace").split("\n"):
        l = re.sub(r"^0x[0-9a-f]+: ", "", l)
        l = re.sub(r"exp=-?\d+", "exp=E", l)
        if l: out.append(l)
    head = [l for l in out if l.startswith("#")]
    return head + sorted(l for l in out if not l.startswith("#"))

def run(binary, case):
    d = tempfile.mkdtemp(prefix="pr")
    a, b, local, remote = free(), free(), free(), free()
    hold = socket.socket(); hold.bind(("127.0.0.1", b)); hold.listen(50)
    peers = ""
    tp = ""
    if case["peers"]:
        peers = f"peers ps\n  peer me 127.0.0.1:{local}\n" + (f"  peer other 127.0.0.1:{remote}\n" if case["peers"] == 2 else "") + "  table pt type ip size 100\n"
        tp = " peers ps"
    nop = " nopurge" if case["nopurge"] else ""
    exp = " expire 1h" if case["expire"] else ""
    disabled = "  disabled\n" if case["disabled"] else ""
    cfg = f"""global
  stats socket {d}/s level admin
defaults
  mode http
  timeout connect 5s
  timeout client 60s
  timeout server 60s
{peers}frontend f
  bind 127.0.0.1:{a}
  stick-table type string len 20 size 100{exp}{nop}{tp} store gpc0
  http-request track-sc0 req.hdr(x) if {{ req.hdr(x) -m found }}
  default_backend be
backend be
  server s 127.0.0.1:{b}
backend tb
{disabled}  stick-table type string len 20 size 100{exp}{nop}{tp} store gpc0
frontend g
  bind 127.0.0.1:{free()}
  stick-table type string len 20 size 100{exp}{nop} store gpc0
  default_backend be
"""
    open(f"{d}/c", "w").write(cfg)
    p = subprocess.Popen([binary, "-db", "-L", "me", "-f", f"{d}/c"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    out = []
    try:
        for _ in range(100):
            if os.path.exists(f"{d}/s"): break
            time.sleep(0.02)
        for _ in range(100):
            try:
                cli = CLI(f"{d}/s")
                break
            except OSError:
                time.sleep(0.05)
        if not os.path.exists(f"{d}/s"):
            raise OSError("no socket")
        tables = ["f", "g"] + ([] if case["disabled"] else ["tb"]) + (["ps/pt"] if case["peers"] else [])
        for t in case["fill"]:
            for i in range(case["n"]):
                cli.cmd(f"set table {t} key k{i} data.gpc0 {i}")
        conns = []
        for i in range(case["streams"]):
            for _ in range(100):
                try:
                    c = socket.create_connection(("127.0.0.1", a))
                    break
                except OSError:
                    time.sleep(0.05)
            c.sendall(f"GET / HTTP/1.1\r\nx: h{i}\r\n\r\n".encode())
            conns.append(c)
        time.sleep(0.2)
        if case["shut"]:
            out.append(("shut", cli.cmd("shutdown frontend g").strip()))
            time.sleep(0.2)
        p.send_signal(signal.SIGUSR1)
        start = time.time()
        def show(tag):
            for t in tables:
                out.append((tag, t, norm(cli.cmd(f"show table {t}"))))
        for at in case["at"]:
            time.sleep(max(0, start + at - time.time()))
            show(f"t{at}")
            if at == case["refill"]:
                for t in tables:
                    cli.cmd(f"set table {t} key late data.gpc0 7")
                out.append(("refill",))
            if at == case["close"]:
                for c in conns: c.close()
                for x in conns: pass
                hold.settimeout(0.1)
        if case["peers"]:
            out.append(("peers", [re.sub(r"table:0x[0-9a-f]+ ", "", l.strip()).split(" update")[0] + " " + l.split()[-1] for l in cli.cmd("show peers").decode().split("\n") if "refcnt" in l]))
    finally:
        p.kill(); err = p.communicate()[1]
        hold.close(); shutil.rmtree(d)
    return out

def gen(seed):
    r = random.Random(seed)
    peers = r.choice([0, 0, 1, 2])
    fill = r.sample(["f", "tb", "g"] + (["ps/pt"] if peers else []), r.randint(1, 3))
    at = [0.3, 1.5, 2.6, 3.6]
    if peers: at += [r.choice([5.8, 7.2, 8.4])]
    case = dict(peers=peers, nopurge=r.random() < .5, expire=r.random() < .7, disabled=r.random() < .1,
                fill=fill, n=r.choice([0, 1, 5, 40]), streams=r.choice([0, 1, 1, 3]), shut=r.random() < .2,
                at=at, refill=r.choice([0.3, 1.5, None]), close=r.choice([0.3, 1.5, None]))
    # A held entry which is the oldest of its bucket stops a round, and the
    # round starts in a random bucket: nothing else may wait with it.
    if case["streams"] and case["n"]:
        if r.random() < .5:
            case["streams"] = 0
        else:
            case["n"] = 0
    if case["disabled"]:
        case["fill"] = [t for t in case["fill"] if t != "tb"] or ["f"]
    return case

def one(seed):
    case = gen(seed)
    def tried(binary):
        for _ in range(3):
            try:
                return run(binary, case)
            except OSError as e:
                last = [("harness", repr(e))]
        return last
    a = tried(REF); b = tried(OURS)
    return seed, case, a, b

if __name__ == "__main__":
    from concurrent.futures import ThreadPoolExecutor
    base, n = int(sys.argv[3]), int(sys.argv[4])
    bad = 0
    with ThreadPoolExecutor(8) as ex:
        for seed, case, a, b in ex.map(one, range(base, base + n)):
            if a != b:
                bad += 1
                if bad <= 3:
                    print("seed", seed, case)
                    for x, y in zip(a, b):
                        if x != y: print("  A", x, "\n  B", y); break
                    else: print(" len", len(a), len(b))
    print(f"{bad} of {n} differ")
