#!/usr/bin/env python3
"""Random rule sequences on variables of every scope, on the reference and ours.

vars.py SEED... [--ours PATH] [--show N]     (8 frontends per seed, two seeds at a time)

Seen are the answers (headers set from variables, what the server got) and the log lines. C seeds its
hash at random, so `dump_all_vars` is only asked for one name.
"""
import concurrent.futures, os, random, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.abspath(__file__))
REF = os.environ.get("REF", "/home/user/upstream/ref/haproxy")
SCOPES = ["sess", "txn", "req", "res", "proc", "check", "ptxn", "preq", "pres", "psess"]
WEIGHTS = [8, 8, 8, 8, 5, 1, 1, 1, 1, 1]


def name(r):
    return r.choices(SCOPES, WEIGHTS)[0] + "." + r.choice(["a", "b", "c"])


def fetch(r):
    return "var(%s%s)" % (name(r), r.choice(["", "", ",dflt"]))


COND = ["", "", "", ",ifexists", ",ifnotexists", ",ifempty", ",ifnotempty", ",ifset", ",ifnotset", ",ifgt", ",iflt"]


def expr(r):
    k = r.randrange(12)
    if k < 2:
        return "int(%d)" % r.randrange(9)
    if k == 2:
        return r.choice(["str(x)", "str(longer-text-value)", "str()", "bool(1)", "ipv4(1.2.3.4)"])
    if k < 6:
        return fetch(r)
    if k == 6:
        return "%s,set-var(%s%s)" % (fetch(r), name(r), r.choice(COND))
    if k == 7:
        return "int(7),unset-var(%s)" % name(r)
    if k == 8:
        return "dump_all_vars(%s,%s)" % (r.choice(["", "sess", "txn", "req", "res", "proc"]), r.choice("abc"))
    if k == 9:
        return "int(3),add(%s)" % name(r)
    return "%s,concat(-,%s)" % (fetch(r), name(r))


def action(r):
    k = r.randrange(8)
    cond = r.choice(["", "", "", " if { var(%s) -m found }" % name(r), " unless { var(%s) -m found }" % name(r)])
    if k == 0:
        return "unset-var(%s)%s" % (name(r), cond)
    if k == 1:
        return 'set-var-fmt(%s%s) "%%[%s]:%%[%s]"%s' % (name(r), r.choice(COND), fetch(r), fetch(r), cond)
    return "set-var(%s%s) %s%s" % (name(r), r.choice(COND), expr(r), cond)


def probe(r):
    return "%%[%s]" % r.choice([fetch(r), fetch(r), expr(r)])


def frontend(r, n):
    tcp = r.random() < 0.2
    fe, be = [], []

    def rules(out, prefix, most):
        for _ in range(r.randrange(most + 1)):
            out.append("    %s %s" % (prefix, action(r)))

    rules(fe, "tcp-request connection", 2)
    rules(fe, "tcp-request session", 2)
    rules(fe, "tcp-request content", 3)
    if not tcp:
        rules(fe, "http-request", 4)
        for i in range(3):
            fe.append("    http-request set-header x-q%d \"%s\"" % (i, probe(r)))
        rules(fe, "http-request", 2)
        end = r.choice(["", "", "", "return", "deny", "redirect", "reject", "stats", "return-var"])
        if end == "return":
            fe.append("    http-request return status 200 hdr x-r \"%s\" if { path /end }" % probe(r))
        elif end == "return-var":
            fe.append("    http-request return status 200 content-type text/plain lf-string \"%s %s\" if { path /end }"
                      % (probe(r), probe(r)))
        elif end == "deny":
            fe.append("    http-request deny no-warn if { path /end }")
        elif end == "redirect":
            fe.append("    http-request redirect location /l%%[%s] if { path /end }" % fetch(r))
        elif end == "reject":
            fe.append("    http-request reject no-warn if { path /end }")
        for scope, out in (("http-response", fe), ("http-after-response", fe)):
            rules(out, scope, 3)
            for i in range(2):
                out.append("    %s set-header x-%s%d \"%s\"" % (scope, scope[5], i, probe(r)))
    rules(be, "tcp-response content", 2)
    if not tcp:
        rules(be, "http-request", 2)
        be.append("    http-request set-header x-b \"%s\"" % probe(r))
        rules(be, "http-response", 2)
        rules(be, "http-after-response", 1)
    fmt = " ".join("%%[var(%s.%s,-)]" % (s, v) for s in ["sess", "txn", "req", "res", "proc"] for v in "abc")
    fmt += " " + probe(r) + " " + probe(r)
    mode = "tcp" if tcp else "http"
    head = ["frontend fe%d" % n, "    mode %s" % mode, "    bind 127.0.0.1:{p%d}" % n,
            "    log stdout format raw local0", '    log-format "fe%d %%ST %s"' % (n, fmt),
            "    default_backend be%d" % n]
    back = ["backend be%d" % n, "    mode %s" % mode, "    server s 127.0.0.1:{srv}"]
    return "\n".join(head + fe + back + be) + "\n", tcp


def config(seed):
    r = random.Random(seed)
    glob = ["global", "    nbthread 1"]
    if r.random() < 0.5:
        for which in ["global", "proc", "sess", "txn", "reqres", "check"]:
            if r.random() < 0.3:
                glob.append("    tune.vars.%s-max-size %d" % (which, r.choice([0, 100, 200, 300, 1000, 3000])))
    if r.random() < 0.5:
        glob.append("    set-var proc.a int(%d)" % r.randrange(9))
    if r.random() < 0.3:
        glob.append('    set-var-fmt proc.b "%[var(sess.a,dflt)]/%[var(txn.a,dflt)]/%[int(1),set-var(sess.a)]"')
    text = "\n".join(glob) + "\ndefaults\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\n"
    tcps = []
    for n in range(8):
        part, tcp = frontend(r, n)
        text += part
        tcps.append(tcp)
    return text, tcps, r


def serve(sock):
    def one(c):
        buf = b""
        with c:
            c.settimeout(5)
            try:
                while True:
                    while b"\r\n\r\n" not in buf:
                        d = c.recv(65536)
                        if not d:
                            return
                        buf += d
                    head, buf = buf.split(b"\r\n\r\n", 1)
                    body = b"".join(l + b"\n" for l in head.split(b"\r\n") if l.lower().startswith(b"x-"))
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
                    if b"connection: close" in head.lower():
                        return
            except OSError:
                pass
    while True:
        try:
            c, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=one, args=(c,), daemon=True).start()


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def exchange(port, paths):
    """The requests of one connection, one after the other."""
    got = b""
    try:
        c = socket.create_connection(("127.0.0.1", port), 2)
        c.settimeout(2)
        for i, path in enumerate(paths):
            last = i == len(paths) - 1
            c.sendall(("GET %s HTTP/1.1\r\nhost: h\r\n%s\r\n" % (path, "connection: close\r\n" if last else "")).encode())
            part = b""
            while True:
                if b"\r\n\r\n" in part:
                    head, body = part.split(b"\r\n\r\n", 1)
                    cl = [l.split(b":")[1] for l in head.lower().split(b"\r\n") if l.startswith(b"content-length:")]
                    if cl and len(body) >= int(cl[0]):
                        break
                d = c.recv(65536)
                if not d:
                    break
                part += d
            got += part
            time.sleep(0.02)
        while True:
            d = c.recv(65536)
            if not d:
                break
            got += d
        c.close()
    except OSError as e:
        got += b"<%s>" % type(e).__name__.encode()
    return got


def run(binary, text, tcps, plan, work, tag):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    threading.Thread(target=serve, args=(srv,), daemon=True).start()
    ports = free_ports(len(tcps))
    conf = text.replace("{srv}", str(srv.getsockname()[1]))
    for i, p in enumerate(ports):
        conf = conf.replace("{p%d}" % i, str(p))
    path = os.path.join(work, tag + ".cfg")
    with open(path, "w") as f:
        f.write(conf)
    out = open(os.path.join(work, tag + ".out"), "wb")
    check = subprocess.run([binary, "-c", "-f", path], capture_output=True, timeout=10)
    if check.returncode:
        alerts = [l.split(b" : ", 1)[-1] for l in check.stderr.splitlines() if l.startswith(b"[ALERT]")]
        return {"refused": b"\n".join(alerts).replace(path.encode(), b"CFG")}
    # Zeroed pools, so that runs repeat.
    zeroed = ["-dM0"] if binary == REF else []
    p = subprocess.Popen([binary, "-db", *zeroed, "-f", path], stdout=out, stderr=subprocess.STDOUT)
    seen = {}
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", ports[-1]), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.1)
        for k, (fe, paths) in enumerate(plan):
            seen["req %d fe%d %s" % (k, fe, paths)] = exchange(ports[fe], paths)
            time.sleep(0.01)
        time.sleep(0.2)
        if p.poll() is not None:
            seen["exit"] = b"%d" % p.returncode
    finally:
        p.kill()
        p.wait()
        srv.close()
    out.close()
    lines = [l for l in open(out.name, "rb").read().split(b"\n") if l.startswith(b"fe")]
    for i, l in enumerate(sorted(lines, key=lambda l: l.split()[0])):
        seen["log %02d" % i] = l
    return seen


def one(seed, ours, work):
    text, tcps, r = config(seed)
    plan = []
    for k in range(20):
        # the first connection of each frontend is the readiness probe's on the last one
        plan.append((r.randrange(len(tcps)), [r.choice(["/", "/", "/end"]) for _ in range(r.choice([1, 1, 2, 3]))]))
    a = run(REF, text, tcps, plan, work, "ref%d" % seed)
    b = run(ours, text, tcps, plan, work, "ours%d" % seed)
    return seed, [(k, a.get(k), b.get(k)) for k in dict.fromkeys(list(a) + list(b)) if a.get(k) != b.get(k)], "refused" in a


def main():
    args = sys.argv[1:]
    ours, show = "target/debug/haproxy", 3
    if "--ours" in args:
        i = args.index("--ours"); ours = args[i + 1]; del args[i:i + 2]
    if "--show" in args:
        i = args.index("--show"); show = int(args[i + 1]); del args[i:i + 2]
    seeds = []
    for a in args:
        lo, _, hi = a.partition("-")
        seeds += range(int(lo), int(hi or lo) + 1)
    work = tempfile.mkdtemp(prefix="vars-")
    bad = refused = 0
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for seed, diffs, ref_refused in pool.map(lambda s: one(s, ours, work), seeds):
            refused += ref_refused
            if diffs:
                bad += 1
                print("seed", seed, len(diffs), "differences")
                for k, a, b in diffs[:show]:
                    print(" ", k, "\n    C   ", a, "\n    ours", b)
    print("%d seeds, %d differ, %d refused by the reference; files in %s" % (len(seeds), bad, refused, work))


if __name__ == "__main__":
    main()
