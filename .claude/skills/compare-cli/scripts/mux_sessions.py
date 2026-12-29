#!/usr/bin/env python3
"""`show sess all` of one stream held over HTTP/2, QUIC or FastCGI, of two binaries side by side.

    mux_sessions.py REF OURS [SCENARIO...]     one process per scenario and binary; prints the diff of each

Scenarios: h2 h2part h2upload h2two (client over HTTP/2, server over HTTP/1), h2srv h2srvpart h2h2 alpn (server over
HTTP/2, by `proto` or by ALPN), fcgi fcgipart h2fcgi, quic quicpart quicsrv; also fcgiconn fcgiqueue fcgiupload fcgitarpit (a FastCGI stream that waits) and chunked chunkpart
(chunked uploads to an HTTP/1 server); `r<seed>` is traffic by chance (mux_random.py runs many). The other ends of HTTP/2 and QUIC are a
reference haproxy (REF) of the script's own. RAW=1 prints both, CMD replaces the command (`show fd`: the lines of the
connections), WAIT=seconds, GLOBAL adds a line. Needs openssl."""
import difflib, os, random, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

SCENARIOS = "h2 h2part h2upload h2two h2srv h2srvpart h2h2 alpn fcgi fcgipart h2fcgi fcgiconn fcgiqueue fcgiupload fcgitarpit chunked chunkpart quic quicpart quicsrv".split()
BASE = int(os.environ.get("BASE", "21300"))
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\x04\0\0\0\0\0"


def mask(text):
    out = []
    for line in text.split("\n"):
        if re.search(r"p_con|fd\.state|NOTICE|WARNING", line):
            continue
        line = re.sub(r"(?<![=x0-9a-f])0x[0-9a-f]{7,}", "PTR", line)
        line = re.sub(r"(=|@)(0x[0-9a-f]{7,}|\(nil\))", r"\1P", line)
        # Ours has 0x0 where C has an address of the TLS layer's.
        line = re.sub(r"(\.subs|tl|tl\.ctx)=0x0\b", r"\1=P", line)
        line = re.sub(r"(127\.0\.0\.1):\d+", r"\1:PORT", line)
        line = re.sub(r"\[\d+/\w+/\d+:[\d:.]+\]", "[DATE]", line)
        line = re.sub(r"(fd=1?/?)\d+\b", r"\1N", line)
        line = re.sub(r"\b(id=)\d+( proto| mode|\))", r"\1N\2", line)
        line = re.sub(r"\b[rl]port=\d+", "port=N", line)
        out.append(re.sub(r"calls=\d+|sd\.kop=\d+|age=\d+s|rate=\d+|cpu=\d+|lat=\d+", "", line))
    return out


def helper(args):
    env = dict(os.environ, PORT=str(args[1]))
    return subprocess.Popen([sys.executable, __file__, "--one", *args[0]], stdout=subprocess.PIPE, env=env)


def compare(ref, ours, want):
    for scenario in want or SCENARIOS:
        both = [subprocess.Popen([sys.executable, __file__, "--one", binary, scenario, ref], stdout=subprocess.PIPE,
                                 env=dict(os.environ, PORT=str(port))) for binary, port in ((ref, BASE), (ours, BASE + 1000))]
        texts = [p.communicate(timeout=60)[0].decode("latin1") for p in both]
        print("==", scenario)
        if os.environ.get("RAW"):
            print("-- ref\n" + texts[0] + "-- ours\n" + texts[1])
        print("\n".join(difflib.unified_diff(mask(texts[0]), mask(texts[1]), "ref", "ours", lineterm="", n=0)))


def listen(port, serve):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(50)
    def loop():
        while True:
            c, _ = s.accept(); threading.Thread(target=quietly, args=(serve, c), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def quietly(serve, c):
    try:
        serve(c)
    except OSError:
        pass


def stall(c):
    while c.recv(65536):
        pass


def part(c):
    c.recv(65536); c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\nhello"); stall(c)


def record(kind, sid, data):
    return struct.pack(">BBHHBB", 1, kind, sid, len(data), 0, 0) + data


def fcgipart(c):
    c.recv(65536); c.sendall(record(6, 1, b"Status: 200\r\ncontent-length: 1000\r\n\r\nhello")); stall(c)


def frame(kind, flags, sid, data=b""):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + data


def request(sid, path=b"/", post=None):
    block = (b"\x83" if post is not None else b"\x82") + b"\x86\x04" + bytes([len(path)]) + path + b"\x41\x01a"
    if post is None:
        return frame(1, 5, sid, block)
    return frame(1, 4, sid, block) + frame(0, 0, sid, post)


# The paths of the random cases and what the server does for each.
PATHS = ["/stall", "/part", "/full", "/close", "/refuse", "/early", "/chunked", "/switch"]


def by_path(c):
    while True:
        head = b""
        while b"\r\n\r\n" not in head:
            data = c.recv(65536)
            if not data:
                return
            head += data
        path = head.split(b" ")[1] if head.count(b" ") else b""
        if path == b"/part":
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\nhello")
        elif path == b"/full":
            c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        elif path == b"/close":
            c.sendall(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nok"); return c.close()
        elif path == b"/refuse":
            return c.close()
        elif path == b"/early":
            c.sendall(b"HTTP/1.1 103 Early\r\nlink: </a>\r\n\r\n")
        elif path == b"/chunked":
            c.sendall(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n")
        elif path == b"/switch":
            c.sendall(b"HTTP/1.1 101 Switching\r\nconnection: upgrade\r\nupgrade: x\r\n\r\nabc")
        stall(c) if path not in (b"/full",) else None
        if path != b"/full":
            return


def random_case(rng, conn, port, held):
    """Traffic by chance; returns what it was."""
    said = []
    def pause():
        time.sleep(0.15)
    def path():
        return rng.choice(PATHS)
    if LEG(rng.seed_) == "h2":
        c = conn(port + 2); c.sendall(PREFACE); sid = 1
        for _ in range(rng.randint(1, 3)):
            act, at = rng.choice(["get", "get", "post", "open"]), path()
            body = None if act == "get" else b"abc"
            block = (b"\x82" if body is None else b"\x83") + b"\x86\x04" + bytes([len(at)]) + at.encode() + b"\x41\x01a"
            if act == "get":
                c.sendall(frame(1, 5, sid, block))
            else:
                c.sendall(frame(1, 4, sid, block) + frame(0, 1 if act == "post" else 0, sid, body))
            said.append(f"{act} {at} #{sid}")
            pause()
            then = rng.choice(["", "", "", "rst", "goaway", "unknown", "data", "window"])
            if then == "rst":
                c.sendall(frame(3, 0, sid, b"\0\0\0\x08"))
            elif then == "goaway":
                c.sendall(frame(7, 0, 0, sid.to_bytes(4, "big") + b"\0\0\0\0"))
            elif then == "unknown":
                c.sendall(frame(0x42, 0, sid, b"x"))
            elif then == "data":
                c.sendall(frame(0, rng.choice([0, 1]), sid, b"de"))
            elif then == "window":
                c.sendall(frame(8, 0, sid, b"\0\0\0\0"))
            if then:
                said.append(then); pause()
            sid += 2
    else:
        conns = []
        for _ in range(rng.randint(1, 3)):
            c = rng.choice(conns) if conns and rng.random() < 0.3 else conn(port)
            conns.append(c)
            act, at = rng.choice(["get", "get", "post", "open", "chunked", "pipe"]), path()
            head = {"get": f"GET {at} HTTP/1.1\r\nHost: a\r\n\r\n",
                    "post": f"POST {at} HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
                    "open": f"POST {at} HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\nabc",
                    "chunked": f"POST {at} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                    "pipe": f"GET {at} HTTP/1.1\r\nHost: a\r\n\r\nGET /full HTTP/1.1\r\nHost: a\r\n\r\n"}[act]
            try:
                c.sendall(head.encode())
            except OSError:
                pass
            said.append(f"{act} {at} on {conns.index(c)}")
            pause()
            then = rng.choice(["", "", "", "", "shut", "close"])
            if then == "shut":
                c.shutdown(socket.SHUT_WR)
            elif then == "close":
                c.close()
            if then:
                said.append(then); conns.remove(c) if c in conns else None; pause()
    return said


def LEG(seed):
    return ("h2", "h2srv", "fcgi", "h1")[seed % 4]


def one(binary, scenario, ref):
    P = int(os.environ["PORT"])
    d = tempfile.mkdtemp(prefix="muxsess-")
    subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout k.pem "
                   "-out c.pem -days 2 -subj /CN=a && cat c.pem k.pem > s.pem",
                   shell=True, cwd=d, check=True, capture_output=True)
    listen(P + 50, stall); listen(P + 51, part); listen(P + 52, stall); listen(P + 53, fcgipart)
    # A listener whose backlog is full: connects to it hang.
    hole = socket.socket(); hole.bind(("127.0.0.1", P + 60)); hole.listen(0); fill = []
    for _ in range(3):
        f = socket.socket(); f.setblocking(False); f.connect_ex(("127.0.0.1", P + 60)); fill.append(f)
    listen(P + 54, by_path)
    seed = int(scenario[1:]) if scenario[:1] == "r" and scenario[1:].isdigit() else None
    other = P + 51 if scenario.endswith("part") else P + 50 if seed is None else P + 54
    common = "defaults\n mode http\n timeout client 20s\n timeout server 25s\n timeout connect 15s\n"
    open(d + "/h.cfg", "w").write(f"""global
 nbthread 1
 expose-experimental-directives
{common}frontend h2
 bind 127.0.0.1:{P+10} proto h2
 bind 127.0.0.1:{P+11} ssl crt {d}/s.pem alpn h2
 default_backend app
frontend toquic
 bind 127.0.0.1:{P+12}
 default_backend quic
backend app
 server a 127.0.0.1:{other}
backend quic
 server q quic4@127.0.0.1:{P+1} ssl verify none alpn h3
""")
    if scenario.startswith("fcgi") or scenario == "h2fcgi":
        server = f"127.0.0.1:{P+53 if scenario.endswith('part') else P+52} proto fcgi"
        use = " use-fcgi-app x\n"
        if scenario == "fcgiconn":
            server = f"127.0.0.1:{P+60} proto fcgi"
        elif scenario == "fcgiqueue":
            server += " maxconn 1"
        elif scenario == "fcgitarpit":
            use += " http-request tarpit\n timeout tarpit 11s\n"
    elif scenario in ("h2srv", "h2srvpart", "h2h2"):
        server, use = f"127.0.0.1:{P+10} proto h2", ""
    elif scenario == "alpn":
        server, use = f"127.0.0.1:{P+11} ssl verify none alpn h2", ""
    elif scenario == "quicsrv":
        # The helper's frontend `h2` also has a QUIC line here.
        server, use = f"quic4@127.0.0.1:{P+13} ssl verify none alpn h3", ""
        h = open(d + "/h.cfg").read().replace(" default_backend app\n", f" bind quic4@127.0.0.1:{P+13} ssl crt {d}/s.pem alpn h3\n default_backend app\n", 1)
        open(d + "/h.cfg", "w").write(h)
    else:
        server, use = f"127.0.0.1:{other}", ""
    if seed is not None and LEG(seed) == "h2srv":
        server = f"127.0.0.1:{P+10} proto h2"
    elif seed is not None and LEG(seed) == "fcgi":
        server, use = f"127.0.0.1:{P+53} proto fcgi", " use-fcgi-app x\n"
    open(d + "/c.cfg", "w").write(f"""global
 nbthread 1
 expose-experimental-directives
 stats socket {d}/s.sock level admin
 {os.environ.get('GLOBAL', '')}
{common}frontend fe
 bind 127.0.0.1:{P} name plain
 bind 127.0.0.1:{P+2} proto h2 name h2c
 bind quic4@127.0.0.1:{P+1} ssl crt {d}/s.pem alpn h3 name quic
 default_backend be
backend be
{use} server s1 {server}
fcgi-app x
 docroot /
""")
    procs = [subprocess.Popen([ref, "-db", "-f", d + "/h.cfg"], stdout=subprocess.DEVNULL, stderr=open(d + "/herr", "w"))]
    time.sleep(0.3)
    procs.append(subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=open(d + "/err", "w")))

    def cli(cmd):
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(d + "/s.sock"); s.sendall(cmd.encode() + b"\n")
        out = b""
        while r := s.recv(65536):
            out += r
        return out.decode("latin1")

    try:
        for _ in range(200):
            if os.path.exists(d + "/s.sock") or procs[1].poll() is not None:
                break
            time.sleep(0.02)
        time.sleep(0.2)
        held = []
        def conn(port):
            c = socket.create_connection(("127.0.0.1", port)); held.append(c); return c
        if seed is not None:
            rng = random.Random(seed); rng.seed_ = seed
            print("#", LEG(seed), "; ".join(random_case(rng, conn, P, held)))
        elif scenario.startswith("h2") and scenario not in ("h2srv", "h2srvpart"):
            c = conn(P + 2)
            post = b"abc" if scenario == "h2upload" else None
            c.sendall(PREFACE + request(1, post=post))
            if scenario == "h2two":
                time.sleep(0.1); c.sendall(request(3, b"/b"))
        elif scenario.startswith("quic") and scenario != "quicsrv":
            conn(P + 12).sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        elif scenario == "fcgiupload":
            conn(P).sendall(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nabc")
        elif scenario.startswith("chunk"):
            tail = b"5\r\nde" if scenario == "chunkpart" else b""
            conn(P).sendall(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n" + tail)
        else:
            conn(P).sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            if scenario == "fcgiqueue":
                time.sleep(0.2); conn(P).sendall(b"GET /2 HTTP/1.1\r\nHost: a\r\n\r\n")
        time.sleep(float(os.environ.get("WAIT", "1")))
        cmd = os.environ.get("CMD", "show sess all")
        out = cli(cmd)
        if cmd == "show fd":
            out = "".join(line[line.index("back="):] + "\n" for line in out.splitlines()
                          if "sock_conn_iocb" in line and "fe=GLOBAL" not in line)
        elif cmd == "show sess all":
            # Without the asking stream.
            out = "\n".join(b for b in re.split(r"\n(?=0x)", out) if "applet=<CLI>" not in b)
        print(out)
        if procs[1].poll() is not None or os.path.getsize(d + "/err") and os.environ.get("ERR"):
            print(open(d + "/err").read())
    finally:
        for p in reversed(procs):
            p.kill(); p.wait()
        shutil.rmtree(d)


if sys.argv[1] == "--one":
    one(*sys.argv[2:5])
else:
    compare(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3:])
