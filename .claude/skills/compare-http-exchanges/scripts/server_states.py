#!/usr/bin/env python3
"""Random sequences of server state changes against `mode http`, `mode tcp` and `mode log` backends of
every algorithm: who gets each request or message, and what `show stat` and the CLI say after each command.

    server_states.py REF OURS FIRST SECONDS [http|tcp|log] [--algo NAME]
    server_states.py REF OURS SEED reduce        # the shortest commands which still differ
    server_states.py REF OURS SEED show

Nothing waits but where a server has a check or an agent, so some hundred sequences a minute.
`random` and `leastconn` are compared by whether anything was reached, not by which server."""
import json, multiprocessing, os, random, re, resource, selectors, shutil, signal, socket, subprocess
import sys, tempfile, threading, time
sys.dont_write_bytecode = True
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))

def bound(kind=socket.SOCK_STREAM, port=0):
    """A socket below the ephemeral range."""
    while True:
        s = socket.socket(socket.AF_INET, kind)
        if kind == socket.SOCK_STREAM: s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port or random.SystemRandom().randrange(10000, 32000))); return s
        except OSError:
            s.close()
            if port: raise

def free(kind=socket.SOCK_STREAM):
    s = bound(kind); p = s.getsockname()[1]; s.close(); return p

class Servers(threading.Thread):
    """All servers, check ports and agents of a run, on one thread."""
    def __init__(self):
        super().__init__(daemon=True)
        self.sel = selectors.DefaultSelector(); self.lock = threading.Lock()
        self.socks = {}; self.replies = {}; self.stop = False; self.got = []
    def add(self, key, kind="server", port=0, udp=False):
        s = bound(socket.SOCK_DGRAM if udp else socket.SOCK_STREAM, port)
        if udp: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        else: s.listen(64)
        s.setblocking(False)
        with self.lock:
            self.socks[key] = s
            self.sel.register(s, selectors.EVENT_READ, ("udp" if udp else kind, key))
        return s.getsockname()[1]
    def close(self, key):
        with self.lock:
            s = self.socks.pop(key, None)
            if s: self.sel.unregister(s); s.close()
    def run(self):
        while not self.stop:
            for k, _ in self.sel.select(0.005):
                what, key = k.data
                with self.lock:
                    try:
                        if what == "udp": self.got.append((key, k.fileobj.recv(9000)))
                        elif what == "conn":
                            data = k.fileobj.recv(9000)
                            if data:
                                body = key.encode()
                                if data.startswith(b"GET"):
                                    body = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)
                                k.fileobj.sendall(body)
                            self.sel.unregister(k.fileobj); k.fileobj.close()
                        else:
                            c, _ = k.fileobj.accept()
                            if what == "check": c.close()
                            elif what == "agent": c.sendall(self.replies.get(key, b"\n")); c.close()
                            else: self.sel.register(c, selectors.EVENT_READ, ("conn", key))
                    except (OSError, ValueError, KeyError):
                        pass

def cli(path, cmd):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5); r = b""
    try:
        s.connect(path); s.sendall(cmd.encode() + b"\n"); s.shutdown(socket.SHUT_WR)
        while True:
            d = s.recv(65536)
            if not d: break
            r += d
    except OSError as e: r += b"<%s>" % type(e).__name__.encode()
    s.close(); return r

HTTP_ALGOS = ["roundrobin", "static-rr", "leastconn", "first", "random", "random(3)", "source", "uri", "url_param q",
              "hdr(x-h)", "hash path", "sticky", "sticky", "sticky"]
TCP_ALGOS = ["roundrobin", "static-rr", "leastconn", "first", "random", "source", "rdp-cookie", "sticky", "sticky"]
LOG_ALGOS = ["roundrobin", "sticky", "sticky", "log-hash 'field(1,\" \")'", "log-hash sdbm", "random"]

def generate(seed, want_mode=None, want_algo=None):
    r = random.Random(seed)
    mode = want_mode or r.choice(["http", "http", "tcp", "log", "log"])
    algo = want_algo or r.choice({"http": HTTP_ALGOS, "tcp": TCP_ALGOS, "log": LOG_ALGOS}[mode])
    n = r.choice([1, 2, 2, 2, 3, 3, 4])
    checked = r.random() < 0.08
    agent = not checked and r.random() < 0.06
    servers = []
    for i in range(n):
        o = {}
        if r.random() < 0.45: o["weight"] = r.choice([0, 0, 1, 2, 3, 7, 256])
        if r.random() < 0.3: o["backup"] = True
        if r.random() < 0.08: o["disabled"] = True
        if checked and r.random() < 0.7: o["check"] = True
        if agent and r.random() < 0.7: o["agent"] = True
        servers.append(o)
    hashtype = r.choice(["", "", "", "consistent", "consistent sdbm avalanche", "map-based djb2"])
    options = [x for x in ["option allbackups"] if r.random() < 0.25]
    if "map-based" in hashtype and algo.startswith("log-hash"): hashtype = "map-based djb2"
    if algo.startswith("log-hash") and "consistent" in hashtype: hashtype = ""
    names = [f"s{i}" for i in range(n)]
    steps = []
    dynamic = algo != "static-rr" and mode != "log" and r.random() < 0.15
    for _ in range(r.randrange(4, 22)):
        if dynamic and r.random() < 0.08:
            names_now = names + ["d0", "d1"]
        else:
            names_now = names
        s = r.choice(names_now)
        k = r.random()
        if dynamic and r.random() < 0.12:
            steps.append(r.choice([("add", "d0"), ("add", "d1"), ("del", r.choice(["d0", "d1"]))]))
        elif checked and k < 0.2:
            steps.append(("checkport", r.choice(names), r.choice(["open", "closed"])))
        elif agent and k < 0.25:
            steps.append(("agentsays", r.choice(names), r.choice(["up", "down", "drain", "ready", "maint", "0%", "50%", "100%", "up 0%", "stopped", "fail"])))
        else:
            cmd = r.choice(["disable server be/{s}", "enable server be/{s}", "set server be/{s} state drain",
                "set server be/{s} state ready", "set server be/{s} state maint",
                "set weight be/{s} " + r.choice(["0", "0", "1", "2", "3", "7", "50%", "100%", "256"]),
                "set server be/{s} weight " + r.choice(["0", "1", "5", "200%"]),
                "set server be/{s} health down", "set server be/{s} health down", "set server be/{s} health up",
                "set server be/{s} health stopping", "set server be/{s} addr {a}",
                "set server be/{s} agent down", "set server be/{s} agent up"]
                + (["disable health be/{s}", "enable health be/{s}"] if checked else []))
            steps.append(("cli", s, cmd.replace("{s}", s)))
    return {"seed": seed, "mode": mode, "algo": algo, "servers": servers, "hashtype": hashtype,
            "options": options, "steps": steps, "checked": checked, "agent": agent,
            "lf": r.choice(["", "format rfc5424 "])}

def run(binary, case, keep=None):
    d = tempfile.mkdtemp(prefix="sst.")
    mode, algo = case["mode"], case["algo"]
    srv = Servers(); srv.start()
    udp = mode == "log"
    ports = {}
    lines = [f"mode {mode}", f"balance {algo}"]
    if case["hashtype"]: lines.append("hash-type " + case["hashtype"])
    lines += case["options"]
    if mode == "http":
        lines += ["http-reuse never", "http-response set-header x-nb %[nbsrv(be)]"]
    if algo == "rdp-cookie": lines += ["tcp-request inspect-delay 1s", "tcp-request content accept if RDP_COOKIE"]
    lines += ["timeout connect 1s", "timeout server 2s"]
    spare = srv.add("spare", udp=udp)
    names = [f"s{i}" for i in range(len(case["servers"]))]
    for name, o in zip(names, case["servers"]):
        ports[name] = srv.add(name, udp=udp)
        line = f"server {name} {'udp@' if udp else ''}127.0.0.1:{ports[name]}"
        if "weight" in o: line += f" weight {o['weight']}"
        if o.get("backup"): line += " backup"
        if o.get("disabled"): line += " disabled"
        if o.get("check"):
            ports["check " + name] = srv.add("check " + name, "check")
            line += f" check port {ports['check ' + name]} inter 20 rise 1 fall 1"
        if o.get("agent"):
            ports["agent " + name] = srv.add("agent " + name, "agent")
            line += f" agent-check agent-port {ports['agent ' + name]} agent-inter 20"
        lines.append(line)
    for name in ("d0", "d1"):
        ports[name] = srv.add(name, udp=udp)
    fe = free(socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    cfg = f"global\n    stats socket {d}/s level admin\n    nbthread 1\n"
    if mode == "log":
        cfg += f"log-forward f\n    dgram-bind 127.0.0.1:{fe}\n    log backend@be {case['lf']}local0\n"
    else:
        cfg += f"defaults\n    mode {mode}\n    timeout client 2s\n    timeout connect 1s\n    timeout server 2s\n"
        cfg += f"frontend fe\n    bind 127.0.0.1:{fe}\n    default_backend be\n"
    cfg += "backend be\n    " + "\n    ".join(lines) + "\n"
    open(d + "/h.cfg", "w").write(cfg)
    p = subprocess.Popen([binary, "-db", "-f", d + "/h.cfg"], stdout=open(d + "/err", "wb"), stderr=subprocess.STDOUT)
    out = []
    back = {str(v): "#" + k for k, v in ports.items()}
    back[str(spare)] = "#spare"
    def norm(b):
        return re.sub(r"\b\d{4,5}\b", lambda m: back.get(m[0], m[0]), b.decode("latin-1").replace(d, "D"))
    try:
        for _ in range(200):
            if os.path.exists(d + "/s"):
                if b"<" not in cli(d + "/s", "show info")[:1]: break
            if p.poll() is not None: break
            time.sleep(0.01)
        if p.poll() is not None:
            return [("start", norm(b"\n".join(l for l in open(d + "/err", "rb").read().split(b"\n") if b"NOTICE" not in l)))]
        settle = (lambda: time.sleep(0.08)) if case["checked"] or case["agent"] else (lambda: None)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sent = [0, 0]
        def probe(step):
            got = []
            if mode == "log":
                for i in range(4):
                    with srv.lock: srv.got.clear()
                    u.sendto(b"<13>Jan  1 00:00:00 h t: w%d.%d m%d" % (i, step, i), ("127.0.0.1", fe))
                    sent[0] += 1
                    # Where it went: a server has it, or it is counted as dropped.
                    end, who, looks = time.time() + 1, None, 0
                    while time.time() < end:
                        with srv.lock:
                            if srv.got: who = srv.got[0][0]
                        if who: break
                        looks += 1
                        if looks % 8 == 0:
                            m = re.search(rb"DroppedLogs: (\d+)", cli(d + "/s", "show info"))
                            if m and int(m[1]) > sent[1]: sent[1] = int(m[1]); who = "dropped"; break
                        time.sleep(0.0002)
                    got.append(who or "nothing")
                return got
            began = time.time()
            for i in range(4):
                # Without a server C answers after a second: once is enough.
                if time.time() - began > 0.5: break
                s = socket.socket(); s.settimeout(3); r = b""
                try:
                    s.bind((f"127.0.0.{2 + i * 3}", 0)); s.connect(("127.0.0.1", fe))
                    if mode == "http":
                        s.sendall(b"GET /p%d?q=v%d HTTP/1.1\r\nHost: h\r\nx-h: h%d\r\nConnection: close\r\n\r\n" % (i, i * 7, i * 5))
                    elif algo == "rdp-cookie":
                        c = b"Cookie: mstshash=u%d\r\n" % i
                        s.sendall(b"\x03\x00" + (len(c) + 11).to_bytes(2, "big") + bytes([len(c) + 6, 0xe0, 0, 0, 0, 0, 0]) + c)
                    else:
                        s.sendall(b"x%d\r\n" % i)
                    while True:
                        b = s.recv(9000)
                        if not b: break
                        r += b
                except OSError as e:
                    r += b"<%s>" % type(e).__name__.encode()
                s.close()
                if mode == "http":
                    head, _, body = r.partition(b"\r\n\r\n")
                    status = head.split(b" ")[1:2]
                    nb = re.search(rb"x-nb: (\d+)", head)
                    got.append((body.decode() if status == [b"200"] else head[9:12].decode()) + (f" nb{nb[1].decode()}" if nb else ""))
                else:
                    got.append(r.decode("latin-1") or "closed")
            return got
        def state():
            rows = []
            for l in cli(d + "/s", "show stat be 6 -1").split(b"\n"):
                f = l.split(b",")
                if len(f) > 22 and f[0] == b"be":
                    cols = [1, 17, 18, 19, 20] + ([] if case["checked"] or case["agent"] else [22])
                    rows.append(",".join(f[i].decode() for i in cols))
            return rows
        def mask(who):
            if algo.startswith(("random", "leastconn")):
                return [re.sub(r"^(s\d|d\d|spare)\b", "some", x) for x in who]
            return who
        settle()
        out.append(("start", mask(probe(0)), state()))
        for n, step in enumerate(case["steps"], 1):
            answer = ""
            if step[0] == "cli":
                name, cmd = step[1], step[2]
                to = ports["spare"] if "spare" in ports else spare
                cmd = cmd.replace("{a}", f"127.0.0.1 port {[spare, ports.get(name, spare)][n % 2]}")
                answer = norm(cli(d + "/s", cmd))
            elif step[0] == "add":
                name = step[1]
                cmd = f"add server be/{name} {'udp@' if udp else ''}127.0.0.1:{ports[name]} weight {2 if name == 'd0' else 1}"
                if name == "d1" and case["seed"] % 3 == 0: cmd += " backup"
                answer = norm(cli(d + "/s", cmd))
            elif step[0] == "del":
                name = step[1]
                answer = norm(cli(d + "/s", f"set server be/{name} state maint") + cli(d + "/s", f"del server be/{name}"))
            elif step[0] == "checkport":
                key = "check " + step[1]
                if key in ports:
                    if step[2] == "closed": srv.close(key)
                    elif key not in srv.socks: srv.add(key, "check", ports[key])
            elif step[0] == "agentsays":
                srv.replies["agent " + step[1]] = step[2].encode() + b"\n"
            settle()
            # A log server's new address is set by a task: one more round trip.
            cli(d + "/s", "show info")
            out.append((" ".join(step[-1:]) if step[0] == "cli" else " ".join(step), answer, mask(probe(n)), state()))
            if p.poll() is not None: break
        if mode == "log":
            out.append(("dropped", re.findall(rb"DroppedLogs: \d+", cli(d + "/s", "show info"))))
    finally:
        alive = p.poll() is None
        p.kill(); p.wait(); srv.stop = True; srv.join()
        for key in list(srv.socks): srv.close(key)
        if keep: shutil.copy(d + "/h.cfg", keep)
        shutil.rmtree(d, True)
    if not alive: out.append(("ended", p.returncode))
    return out

def differs(ref, ours, case):
    a = run(ref, case)
    if a and a[-1][0] == "ended": return None, a, a
    b = run(ours, case)
    return a != b, a, b

def first_difference(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y: return f"  step {i}\n  ref  {x}\n  ours {y}"
    return f"  lengths {len(a)} {len(b)} {(a[len(b):] or b[len(a):])[:1]}"

def describe(case):
    return f"{case['mode']} balance {case['algo']} {case['hashtype']} {case['options']} {case['servers']}"

def one(args):
    ref, ours, seed, mode, algo = args
    case = generate(seed, mode, algo)
    diff, a, b = differs(ref, ours, case)
    reached = diff is not None and any(x and str(x).count("'s") for e in a for x in e[1:])
    text = f"seed {seed} {describe(case)} DIFFERS\n{first_difference(a, b)}" if diff else None
    return seed, case["mode"], case["algo"].split()[0], diff, reached, text

def reduce(ref, ours, case):
    """Drops commands, then servers' settings, while a difference stays."""
    def bad(c): return bool(differs(ref, ours, c)[0])
    if not bad(case): print("does not differ"); return
    steps, size = case["steps"], len(case["steps"]) // 2
    while size:
        i = 0
        while i < len(steps):
            t = steps[:i] + steps[i + size:]
            if bad(dict(case, steps=t)): steps = t
            else: i += size
        size //= 2
    case = dict(case, steps=steps)
    for i, o in enumerate(case["servers"]):
        for k in list(case["servers"][i]):
            servers = [dict(x) for x in case["servers"]]; servers[i].pop(k)
            if bad(dict(case, servers=servers)): case["servers"] = servers
    for key, empty in (("options", []), ("hashtype", "")):
        if case[key] and bad(dict(case, **{key: empty})): case[key] = empty
    _, a, b = differs(ref, ours, case)
    print(describe(case)); print(*case["steps"], sep="\n"); print(first_difference(a, b))

def main():
    argv = sys.argv[1:]
    algo = None
    if "--algo" in argv:
        i = argv.index("--algo"); algo = argv[i + 1]; del argv[i:i + 2]
    ref, ours = os.path.abspath(argv[0]), os.path.abspath(argv[1])
    seed = int(argv[2])
    if argv[3] in ("reduce", "show"):
        case = generate(seed, argv[4] if len(argv) > 4 else None, algo)
        if argv[3] == "reduce": reduce(ref, ours, case)
        else:
            diff, a, b = differs(ref, ours, case)
            print(describe(case)); print(*case["steps"], sep="\n")
            for x, y in zip(a, b): print("same" if x == y else "DIFF", x, "" if x == y else f"\n     {y}")
        return
    end = time.time() + float(argv[3]); mode = argv[4] if len(argv) > 4 else None
    rounds = int(os.environ.get("ROUNDS", "0"))
    stats = {"cases": [], "reached": [], "differ": [], "crashed": []}
    counts = {}
    with multiprocessing.Pool(int(os.environ.get("WORKERS", "2"))) as pool:
        def jobs():
            s = seed
            while (s - seed < rounds) if rounds else (time.time() < end):
                yield ref, ours, s, mode, algo; s += 1
        pending, it = [], jobs()
        while True:
            while len(pending) < 4:
                j = next(it, None)
                if not j: break
                pending.append(pool.apply_async(one, (j,)))
            if not pending: break
            s, m, al, diff, reached, text = pending.pop(0).get(300)
            if diff is None: continue  # the reference ended by itself
            stats["cases"].append(s)
            if reached: stats["reached"].append(s)
            counts[(m, al)] = counts.get((m, al), 0) + 1
            if diff:
                stats["differ"].append(s)
                if len(stats["differ"]) <= 12: print(text, flush=True)
    for k in sorted(counts): print(*k, counts[k])
    print(len(stats["cases"]), "sequences,", len(stats["differ"]), "differ", stats["differ"][:40])
    if rounds: print("SAMPLE " + json.dumps(stats))

if __name__ == "__main__":
    main()
