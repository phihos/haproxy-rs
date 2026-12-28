#!/usr/bin/env python3
"""`show sess` and `show sess all` of streams held in one state each, of two binaries side by side.

    sessions.py REF OURS [SCENARIO...]     prints the diff of the two after masking pointers, ports and dates

Scenarios: resp upload body slowread tcp inspect connect queue tarpit (one process, all of them held at once), and
lf peers ring (the streams C has for a `log-forward` connection, peers in and out, a ring's server). WAIT=seconds
before asking (peers: 7, C connects late), ARGS appends to both commands, MORE="cmd;cmd" asks more, GLOBAL and
DEFAULTS add lines. RAW=1 prints both outputs whole. What differs by the engine (p_con, .subs, fd.state, calls)
is left out of the diff; descriptors are masked.
"""
import difflib, os, re, subprocess, sys

def mask(text):
    out = []
    for line in text.split("\n"):
        if re.search(r"p_con|\.subs=|fd\.state|NOTICE|WARNING", line):
            continue
        line = re.sub(r"(?<![=x0-9a-f])0x[0-9a-f]{7,}", "PTR", line)
        line = re.sub(r"(=)0x[0-9a-f]{9,}", r"\1PTR", line)
        line = re.sub(r"(127\.0\.0\.1):\d+", r"\1:PORT", line)
        line = re.sub(r"\[\d+/\w+/\d+:[\d:.]+\]", "[DATE]", line)
        line = re.sub(r"(fd=1/)\d+", r"\1N", line)
        line = re.sub(r"\b(id=)\d+( proto| mode|\))", r"\1N\2", line)
        out.append(re.sub(r"calls=\d+|sd\.kop=\d+|age=\d+s", "", line))
    return out


def run(args):
    ref, ours, want = os.path.abspath(args[0]), os.path.abspath(args[1]), args[2:]
    groups = [[w] for w in want if w in ("lf", "peers", "ring")]
    streams = [w for w in want if w not in ("lf", "peers", "ring")]
    if streams or not want:
        groups.insert(0, streams)
    for group in groups:
        both = [subprocess.Popen([sys.executable, __file__, "--one", binary, *group], stdout=subprocess.PIPE,
                                 env=dict(os.environ, PORT=str(port))) for binary, port in ((ref, 21000), (ours, 23000))]
        texts = [p.communicate(timeout=60)[0].decode("latin1") for p in both]
        print("==", " ".join(group) or "all streams")
        if os.environ.get("RAW"):
            print("-- ref\n" + texts[0] + "-- ours\n" + texts[1])
        print("\n".join(difflib.unified_diff(mask(texts[0]), mask(texts[1]), "ref", "ours", lineterm="", n=1)))


def streams(hap, want):
    import socket, tempfile, threading, time
    BASE = int(os.environ.get("PORT", "21000"))
    want = want or ["resp", "upload", "body", "slowread", "tcp", "inspect", "connect", "queue", "tarpit"]

    def server(port, mode, stop):
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port)); s.listen(50)
        def one(c):
            try:
                if mode == "stall":
                    c.recv(65536); time.sleep(30)
                elif mode == "part":
                    c.recv(65536); c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\nhello"); time.sleep(30)
                elif mode == "big":
                    c.recv(65536); c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 20000000\r\n\r\n");
                    c.sendall(b"x"*20000000); time.sleep(30)
                elif mode == "echo":
                    while True:
                        d = c.recv(65536)
                        if not d: break
                        c.sendall(d)
            except OSError: pass
        def loop():
            while True:
                c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    d = tempfile.mkdtemp(prefix="sess-")
    P = BASE
    for i, m in enumerate(["stall", "part", "big", "echo"]):
        server(P + 50 + i, m, None)
    # a port whose backlog is full: connects hang
    hole = socket.socket(); hole.bind(("127.0.0.1", P + 60)); hole.listen(0)
    fill = []
    for i in range(3):
        f = socket.socket(); f.setblocking(False)
        try: f.connect(("127.0.0.1", P + 60))
        except BlockingIOError: pass
        fill.append(f)
    cfg = f"""
    global
        nbthread 1
        stats socket {d}/s.sock level admin
        {os.environ.get('GLOBAL','')}
    defaults
        mode http
        timeout client 20s
        timeout server 25s
        timeout connect 15s
        timeout queue 12s
        timeout tarpit 11s
        {os.environ.get('DEFAULTS','')}
    """
    names = {"resp": ("stall", ""), "upload": ("stall", ""), "body": ("part", ""), "slowread": ("big", ""),
             "tcp": ("echo", "mode tcp"), "inspect": ("echo", "mode tcp\n    tcp-request inspect-delay 9s\n    tcp-request content accept if { req.len gt 100 }"),
             "connect": ("hole", ""), "queue": ("stall", ""), "tarpit": ("stall", "http-request tarpit")}
    port = {"stall": P+50, "part": P+51, "big": P+52, "echo": P+53, "hole": P+60}
    order = list(names)
    for n in want:
        srv, extra = names[n]
        cfg += f"""
    listen {n}
        bind 127.0.0.1:{P+order.index(n)} name l_{n}
        {extra}
        server s1 127.0.0.1:{port[srv]} {'maxconn 1' if n == 'queue' else ''}
    """
    open(d + "/c.cfg", "w").write(cfg + "\n")
    p = subprocess.Popen([hap, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=open(d + "/err", "w"))

    def cli(cmd):
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(d + "/s.sock"); s.sendall(cmd.encode() + b"\n")
        out = b""
        while True:
            r = s.recv(65536)
            if not r: break
            out += r
        return out.decode("latin1")

    try:
        for _ in range(200):
            if os.path.exists(d + "/s.sock") or p.poll() is not None: break
            time.sleep(0.02)
        time.sleep(0.1)
        held = []
        for n in want:
            def conn():
                c = socket.create_connection(("127.0.0.1", P + order.index(n))); held.append(c); return c
            c = conn()
            if n == "upload": c.sendall(b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nabc")
            elif n == "tcp": c.sendall(b"ping"); c.recv(10)
            elif n == "inspect": c.sendall(b"xy")
            elif n == "queue":
                c.sendall(b"GET /q1 HTTP/1.1\r\nHost: a\r\n\r\n"); time.sleep(0.2); conn().sendall(b"GET /q2 HTTP/1.1\r\nHost: a\r\n\r\n")
            else: c.sendall(f"GET /{n} HTTP/1.1\r\nHost: a\r\n\r\n".encode())
            time.sleep(0.1)
        time.sleep(float(os.environ.get("WAIT", "1.5")))
        print(cli("show sess" + os.environ.get("ARGS", "")))
        print(cli("show sess all" + os.environ.get("ARGS", "")))
        if os.environ.get("MORE"):
            for m in os.environ["MORE"].split(";"):
                print(">>>", m); print(cli(m))
    finally:
        p.kill(); p.wait()
        err = open(d + "/err").read()
        if err and os.environ.get("ERR"): print(err)
        import shutil; shutil.rmtree(d)


def other(hap, kind):
    import socket, tempfile, time, shutil
    P = int(os.environ.get("PORT", "22100")) + 100
    d = tempfile.mkdtemp(prefix="fwd-")
    g = f"global\n nbthread 1\n stats socket {d}/s.sock level admin\n localpeer a\ndefaults\n mode http\n timeout client 20s\n timeout server 25s\n timeout connect 15s\n"
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", P+50)); s.listen(5)
    if kind == "lf":
        cfg = g + f"ring r1\n format rfc3164\n size 32764\nlog-forward lf\n bind 127.0.0.1:{P} name lfb\n log ring@r1 local0\n timeout client 30s\n"
    elif kind == "peers":
        cfg = g + f"peers pe\n bind 127.0.0.1:{P}\n server a\n server b 127.0.0.1:{P+50}\nbackend t\n stick-table type ip size 10 peers pe\n"
    else:
        cfg = g + f"ring r1\n format rfc3164\n size 32764\n timeout connect 2s\n timeout server 30s\n server s1 127.0.0.1:{P+50}\n"
    open(d+"/c.cfg","w").write(cfg)
    p = subprocess.Popen([hap, "-db", "-f", d+"/c.cfg"], stdout=subprocess.DEVNULL, stderr=open(d+"/err","w"))
    def cli(cmd):
        c = socket.socket(socket.AF_UNIX); c.settimeout(5); c.connect(d+"/s.sock"); c.sendall(cmd.encode()+b"\n")
        out = b""
        while r := c.recv(65536): out += r
        return out.decode("latin1")
    try:
        time.sleep(0.5)
        held = []
        if kind == "lf":
            c = socket.create_connection(("127.0.0.1", P)); c.sendall(b"<134>Jan  1 00:00:00 h t: hello\n"); held.append(c)
        if kind == "peers":
            s.settimeout(3)
            try:
                o, _ = s.accept(); held.append(o); o.recv(100); o.sendall(b"200\n")
            except OSError: print("no outbound")
            time.sleep(0.2)
            c = socket.create_connection(("127.0.0.1", P)); c.sendall(b"HAProxyS 2.1\na\nb 1 1\n"); held.append(c)
        time.sleep(float(os.environ.get("WAIT", "7" if kind == "peers" else "1.5")))
        print(cli("show sess")); print(cli("show sess all"))
        for more in filter(None, os.environ.get("MORE", "").split(";")):
            print(">>>", more); print(cli(more))
        if os.path.getsize(d+"/err"): print(open(d+"/err").read()[:600])
    finally:
        p.kill(); p.wait(); shutil.rmtree(d)


if sys.argv[1] == "--one":
    if sys.argv[3:4] and sys.argv[3] in ("lf", "peers", "ring"):
        other(sys.argv[2], sys.argv[3])
    else:
        streams(sys.argv[2], sys.argv[3:])
else:
    run(sys.argv[1:])
