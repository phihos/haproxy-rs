#!/usr/bin/env python3
"""Instructions or system calls per request of one proxy (nbthread 1) in front of an origin of its own, and where the
instructions go.

    icount.py BINARY MODE ir|strace [N] [OUT]     MODE: keep queue track track3 stickon close cache stats ret retclose retfive h2new log closelog tcp h2 h2ret h2up fcgi
(`fcgi` is `keep` with a FastCGI application, ../../compare-fastcgi/scripts/fcgi_app.rs, as the server, which answers
with SIZE bytes, default 100. SIZE=BYTES/RECORD sets the size of its records; MPX=1 takes several requests on a connection
to it. SIZE also makes the answer of the HTTP/2 server of `h2up` larger. What one piece of a body costs is the
difference of a large SIZE and 100 by the number of pieces.)
`retfive` and `h2new` count a whole new connection which makes KEEP requests (`retfive` 5, `h2new` 1, over HTTP/2 in
the clear) of `return` and is closed: `retfive` less `retclose` is four requests on a kept connection.
    icount.py sum OUT N self [TOP]                the functions which execute most of them
    icount.py sum OUT N calls PATTERN [TOP]       who calls what matches PATTERN, per request
    icount.py sum OUT N callees PATTERN [TOP]     what the functions which match spend it in, their callees included
    icount.py sum OUT N diff OTHER [TOP]          by function, what OUT has more or less than OTHER: `h2up` against `keep`
                                                  says what an HTTP/2 server costs, for ours and for C's

`ir` runs the proxy under callgrind, warms it up, zeroes the counts and dumps them after N requests (OUT keeps the
dump): stable to 0.1% on a loaded machine. CONNS=1 (default) keeps one client connection, MAXC the `maxconn`
(default 100; VARIANT=tcplog|clf|https|fmt12|three|ring|stdout changes what the `log` mode logs or where to
(one line a request; default `option httplog` to a unix socket); `SIM=yes VALGRIND=--LL=2097152,16,64` simulates a cache of 2 MB behind the first one; give 2000 with more than a few connections, or descriptors run short and idle server connections are
closed), SIM=yes adds cache and branch misses. BATCH: the streams at a time of the `h2` modes (default 1, with CONNS over 1 20). H2CONNS: that many client connections at once. BATCH: the streams at a time of the `h2` modes (default 1, with CONNS 20). NBTHREAD=4: four threads. In the `close` modes CLIENT=tls makes the new connections over TLS.
CLIENT=plain or CLIENT=tls (mode `keep` or `tcp`) makes the client of
the kept connection Python's (HEADERS=browser gives its requests those of a browser, BODY=N makes
them POSTs with a body of N bytes), for the same request in the clear and over a TLS `bind` line. Compare with the reference by naming it as BINARY."""
import sys, os, subprocess, threading, time, socket, signal, tempfile, glob, re, collections, shutil, random
sys.dont_write_bytecode = True
# glibc copies what is longer than some 4 kB with `rep movsb`, which callgrind counts once per byte: a value that grows past
# it then seems to cost thousands of instructions. Copies are counted as the vector moves they are otherwise.
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from reqcost import h2_client
import multiprocessing as mp
import ssl
KEPT = []
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
D = tempfile.mkdtemp(prefix="icount-")
LOAD = D + "/load"


def port_low():
    while True:
        n = random.randrange(20000, 30000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", n))
            except OSError:
                continue
        return n


def configure(d, mode, fe, be):
    h2 = mode in ("h2", "h2ret", "h2new")
    ret = mode in ("ret", "retclose", "retfive", "h2ret", "h2new")
    log = mode in ("log", "closelog")
    g = "global\n  nbthread %s\n  maxconn %s\n  chroot /\n" % (os.environ.get("NBTHREAD", "1"), os.environ.get("MAXC", "100"))
    dfl = "defaults\n  mode http\n  timeout client 300s\n  timeout server 300s\n  timeout connect 50s\n"
    if log:
        g += "  log %s/log.sock local0\n" % d
        dfl += "  log global\n  option httplog\n"
    cap = ""
    variant = os.environ.get("VARIANT", "")
    if log and variant:
        unix = "  log %s/log.sock local0\n" % d
        g, dfl = g.split("  log ")[0], dfl.split("  log global")[0] + "  log global\n"
        if variant == "ring":
            g += "  log ring@r local0\nring r\n  maxlen 1024\n  size 1m\n"
        elif variant == "stdout":
            g += "  log stdout format raw local0\n"
        else:
            g += unix * (3 if variant == "three" else 1)
        if variant == "fmt12":
            cap = "  capture request header host len 64\n"
            dfl += '  log-format "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %tsc %HM %HP %HV %[capture.req.hdr(0)] %[var(txn.x),json] %rc"\n'
        else:
            dfl += {"clf": "  option httplog clf\n", "https": "  option httpslog\n", "tcplog": "  option tcplog\n"}.get(variant, "  option httplog\n")
    body = "  http-request return status 200 content-type text/plain string " + "x"*100 + "\n" if ret else "  default_backend be\n"
    if mode == "tcp":
        dfl = dfl.replace("mode http", "mode tcp")
    params = "proto h2" if h2 else ""
    if os.environ.get("CLIENT") == "tls":
        subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost "
                       "-keyout %s/key -out %s/crt 2>/dev/null && cat %s/crt %s/key >%s/pem" % ((d,) * 5), shell=True, check=True)
        params = "ssl crt %s/pem" % d
    fr = "frontend fe\n  bind 127.0.0.1:%d %s\n%s" % (fe, params, cap + body)
    bk = "" if ret else "backend be\n  server s1 127.0.0.1:%d %s\n" % (be, "proto h2" if mode == "h2up" else "")
    if mode == "cache":
        bk = "backend be\n  http-request cache-use c\n  http-response cache-store c\n  server s1 127.0.0.1:%d\ncache c\n  total-max-size 4\n  max-age 600\n" % be
    if mode == "stats":
        fr, bk = fr.replace("  default_backend be\n", "  stats enable\n  stats uri /\n"), ""
    if mode == "track":
        # An entry tracked by the source, with a rate.
        fr = fr.replace("  default_backend be\n", "  stick-table type ip size 100k expire 30s store http_req_cnt,http_req_rate(10s),conn_cur\n"
                        "  http-request track-sc0 src\n  http-request deny if { sc_http_req_rate(0) gt 100000000 }\n  default_backend be\n")
    if mode == "track3":
        # Three counters, keys of three kinds, each in a table of its own.
        t = " size 100k expire 30s store http_req_cnt,http_req_rate(10s),conn_cur\n"
        fr = fr.replace("  default_backend be\n", "  stick-table type ip" + t + "  http-request track-sc0 src\n"
                        "  http-request track-sc1 req.hdr(host) table th\n  http-request track-sc2 path table tp\n  default_backend be\n")
        bk += "".join("backend %s\n  stick-table type string len 64%s" % (n, t) for n in ("th", "tp"))
    if mode == "stickon":
        bk = bk.replace("backend be\n", "backend be\n  stick-table type ip size 100k expire 30s\n  stick on src\n")
    if mode == "queue":
        # Give CONNS more than the 8: the others wait in the server's queue.
        bk = bk.rstrip(" \n") + " maxconn 8\n"
    if mode == "fcgi":
        bk = "backend be\n  use-fcgi-app app\n  server s1 127.0.0.1:%d proto fcgi\nfcgi-app app\n  docroot /srv/www\n" % be
        if os.environ.get("MPX"):
            bk = bk.replace("backend be\n", "backend be\n  http-reuse always\n") + "  option keep-conn\n  option mpxs-conns\n  option get-values\n"
    open(d + "/c.cfg", "w").write(g + dfl + fr + bk)
    return d + "/c.cfg"

# What Chrome sends for a page, with a session cookie: 13 more headers, most values past 16 bytes.
BROWSER = (b'sec-ch-ua: "Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"\r\nsec-ch-ua-mobile: ?0\r\n'
           b'sec-ch-ua-platform: "Linux"\r\nupgrade-insecure-requests: 1\r\nuser-agent: Mozilla/5.0 (X11; Linux x86_64) '
           b'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\naccept: text/html,application/xhtml+xml,'
           b'application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\n'
           b'sec-fetch-site: same-origin\r\nsec-fetch-mode: navigate\r\nsec-fetch-user: ?1\r\nsec-fetch-dest: document\r\n'
           b'referer: https://a.example/index.html\r\naccept-encoding: gzip, deflate, br, zstd\r\n'
           b'accept-language: en-GB,en-US;q=0.9,en;q=0.8\r\ncookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\n')

def py_client(fe, n):
    """One request at a time on a connection which `drive` keeps from one call to the next."""
    if not KEPT:
        s = socket.create_connection(("127.0.0.1", fe))
        if os.environ["CLIENT"] == "tls":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            s = context.wrap_socket(s)
        KEPT.append(s)
    req = b"GET /100 HTTP/1.1\r\nhost: a.example\r\n" + (BROWSER if os.environ.get("HEADERS") == "browser" else b"") + b"\r\n"
    if os.environ.get("BODY"):
        size = int(os.environ["BODY"])
        req = b"POST" + req[3:-2] + b"content-length: %d\r\n\r\n" % size + b"y" * size
    for _ in range(n):
        KEPT[0].sendall(req)
        got = KEPT[0].recv(65536)
        while b"\r\n\r\n" not in got or len(got.split(b"\r\n\r\n", 1)[1]) < 100:
            more = KEPT[0].recv(65536)
            assert more, got
            got += more
        assert b" 200 " in got[:20], got

def keep_client(fe, n, conns=1):
    r = subprocess.run([LOAD, "load", str(fe), "/100", str(conns), str(n), "0"], capture_output=True, text=True, timeout=600)
    assert '"bad": 0' in r.stdout, r.stdout + r.stderr
def close_client(fe, n, conns=1):
    req = b"GET /100 HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\n\r\n"
    context = None
    if os.environ.get("CLIENT") == "tls":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    for _ in range(n):
        s = socket.create_connection(("127.0.0.1", fe))
        if context:
            s = context.wrap_socket(s)
        s.sendall(req)
        first = s.recv(65536); assert b" 200 " in first[:20], first
        while s.recv(65536): pass
        s.close()

def five_client(fe, n):
    """A connection, so many requests one after another, the last one asking to close, and the end."""
    keep = int(os.environ.get("KEEP", "5"))
    for _ in range(n):
        s = socket.create_connection(("127.0.0.1", fe))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(keep):
            s.sendall(b"GET /100 HTTP/1.1\r\nhost: x\r\n" + (b"connection: close\r\n" if i == keep - 1 else b"") + b"\r\n")
            got = b""
            while not got.endswith(b"x" * 100):
                more = s.recv(65536); assert more, got
                got += more
        while s.recv(65536): pass
        s.close()

def h2_new_client(fe, n):
    """A connection over HTTP/2 in the clear, KEEP requests (1) one after another, GOAWAY and the end, as conns.rs does."""
    def frame(kind, flags, stream, payload):
        return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
    keep = int(os.environ.get("KEEP", "1"))
    for _ in range(n):
        s = socket.create_connection(("127.0.0.1", fe))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"")
        buf = b""
        for i in range(keep):
            stream = 2 * i + 1
            s.sendall(out + frame(1, 5, stream, b"\x82\x86\x84\x01\x01x"))
            out, ended = b"", False
            while not ended:
                while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
                    length, kind, flags = 9 + int.from_bytes(buf[:3], "big"), buf[3], buf[4]
                    of, buf = int.from_bytes(buf[5:9], "big"), buf[length:]
                    assert kind not in (3, 7), kind
                    if kind in (0, 1) and flags & 1 and of == stream: ended = True
                    elif kind == 4 and not flags & 1: out += frame(4, 1, 0, b"")
                if not ended:
                    more = s.recv(65536); assert more, buf
                    buf += more
        s.sendall(out + frame(7, 0, 0, bytes(8)))
        s.close()

def drive(mode, fe, n, conns):
    if mode in ("close", "retclose", "closelog"): close_client(fe, n)
    elif mode == "retfive": five_client(fe, n)
    elif mode == "h2new": h2_new_client(fe, n)
    elif mode.startswith("h2") and mode != "h2up" and os.environ.get("H2CONNS"):
        many = int(os.environ["H2CONNS"])
        batch = int(os.environ.get("BATCH", "20"))
        threads = [threading.Thread(target=h2_client, args=(fe, n // many, mp.Queue(), batch)) for _ in range(many)]
        for t in threads: t.start()
        for t in threads: t.join()
    elif mode.startswith("h2") and mode != "h2up": h2_client(fe, n, mp.Queue(), int(os.environ.get("BATCH", 1 if conns == 1 else 20)))
    elif os.environ.get("CLIENT"): py_client(fe, n)
    else: keep_client(fe, n, conns)

def main(binary, mode, what, n=4000, out=None, conns=1):
    d = tempfile.mkdtemp(dir=D)
    fe, be = port_low(), port_low()
    procs = []
    sink = None
    try:
        if mode in ("log", "closelog"):
            sink = subprocess.Popen([sys.executable, "-c", "import socket,sys\ns=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);s.bind(sys.argv[1])\nwhile 1: s.recv(4096)", d + "/log.sock"]); procs.append(sink)
        if mode in ("h2up", "cache"):
            # For the cache the answer has to say how long it is fresh.
            body = "  http-request return status 200 content-type text/plain hdr cache-control max-age=600 string %s\n" % ("x"*100)
            if os.environ.get("SIZE") and mode == "h2up":
                # Too large for `return`: an HTTP/1 server behind the origin.
                real = port_low()
                procs.append(subprocess.Popen([LOAD, "serve", str(real)]))
                body = "  timeout server 300s\n  timeout connect 50s\n  http-request set-path /%s\n  server s 127.0.0.1:%d\n" % (os.environ["SIZE"], real)
            open(d + "/o.cfg", "w").write("global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 300s\nlisten o\n  bind 127.0.0.1:%d %s\n%s" % (be, "proto h2" if mode == "h2up" else "", body))
            procs.append(subprocess.Popen([REF, "-f", d + "/o.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        elif mode == "fcgi":
            source = os.path.join(HERE, "../../compare-fastcgi/scripts/fcgi_app.rs")
            subprocess.run(["rustc", "-O", source, "-o", d + "/app"], check=True)
            port = ("m:%d" if os.environ.get("MPX") else "%d") % be
            procs.append(subprocess.Popen([d + "/app", "%s=%s" % (port, os.environ.get("SIZE", "100"))], stderr=subprocess.DEVNULL))
        elif not mode.startswith("ret") and mode not in ("h2ret", "h2new", "stats"):
            procs.append(subprocess.Popen([LOAD, "serve", str(be)]))
        cfg = configure(d, mode, fe, be)
        cmd = [binary, "-f", cfg, "-db"]
        if what == "ir":
            cmd = ["valgrind", "--tool=callgrind", "--cache-sim=%s" % os.environ.get("SIM","no"), "--branch-sim=%s" % os.environ.get("SIM","no"), "--callgrind-out-file=" + d + "/cg", "--vgdb-prefix=" + d + "/vgdb", *os.environ.get("VALGRIND", "").split()] + cmd
        err = open(d + "/err", "w")
        p = subprocess.Popen(cmd, stdout=err, stderr=err); procs.append(p)
        for _ in range(600):
            time.sleep(0.1)
            try: socket.create_connection(("127.0.0.1", fe), 1).close(); break
            except OSError: pass
        time.sleep(0.5)
        drive(mode, fe, max(200, n // 10), conns)
        time.sleep(0.3)
        if what == "ir":
            ctl = lambda *a: subprocess.run(["callgrind_control", "--vgdb-prefix=" + d + "/vgdb", *a, str(p.pid)], capture_output=True, text=True, timeout=60)
            r = ctl("-z")
            drive(mode, fe, n, conns)
            time.sleep(0.3)
            r = ctl("-d")
            for _ in range(100):
                fs = glob.glob(d + "/cg.*")
                if fs: break
                time.sleep(0.1)
            time.sleep(0.5)
            assert glob.glob(d + "/cg.*"), r.stdout + r.stderr + open(d + "/err").read()
            f = sorted(glob.glob(d + "/cg.*"))[0]
            txt = open(f).read()
            sums = [int(x) for x in re.search(r"^summary: (.*)$", txt, re.M).group(1).split()]
            if os.environ.get("SIM"):
                names = re.search(r"^events: (.*)$", txt, re.M).group(1).split()
                print("   ", "  ".join("%s=%d" % (a, b // n) for a, b in zip(names, sums)))
            total = sums[0]
            if out: os.replace(f, out)
            print(os.path.basename(binary), mode, "conns=%d" % conns, "instr/req=%d" % (total // n))
        else:
            st = subprocess.Popen(["strace", "-f", "-c", "-p", str(p.pid), "-o", d + "/st"], stderr=subprocess.DEVNULL); time.sleep(0.5)
            drive(mode, fe, n, conns)
            st.send_signal(signal.SIGINT); st.wait()
            print(os.path.basename(binary), mode, "conns=%d n=%d" % (conns, n))
            for line in open(d + "/st"):
                x = line.split()
                if len(x) >= 5 and x[3].isdigit() and (int(x[3]) >= n // 20 or x[-1] == "total"):
                    print("   %-18s %.2f/req" % (x[-1], int(x[3]) / n))
    finally:
        for q in procs:
            q.kill(); q.wait()
        import shutil; shutil.rmtree(d, ignore_errors=True)

def parse(path, event="Ir"):
    names = {}; obs = {}
    self_ = collections.Counter(); incl_edges = collections.Counter(); calls = collections.Counter(); obj = {}
    fn = None; cfn = None; ob = None; pending = 0; ncalls = 0
    at = 1 + re.search(r"^events: (.*)$", open(path).read(), re.M).group(1).split().index(event)
    def nm(tab, s):
        m = re.match(r"\((\d+)\)\s*(.*)", s)
        if not m: return s
        if m.group(2): tab[m.group(1)] = m.group(2)
        return tab[m.group(1)]
    for line in open(path):
        line = line.rstrip("\n")
        if not line: continue
        c = line[0]
        if c.isdigit() or c in "+-*":
            p = line.split()
            v = int(p[at]) if len(p) > at else 0
            if pending:
                incl_edges[fn, cfn] += v; calls[fn, cfn] += ncalls; pending = 0
            else: self_[fn] += v
        elif line.startswith("ob="): ob = nm(obs, line[3:])
        elif line.startswith("cob="): nm(obs, line[4:])
        elif line.startswith("fn="): fn = nm(names, line[3:]); obj[fn] = ob
        elif line.startswith("cfn="): cfn = nm(names, line[4:])
        elif line.startswith("calls="): ncalls = int(line[6:].split()[0]); pending = 1
        elif line.startswith("fl=") or line.startswith("fi=") or line.startswith("fe="): nm(names_f, line[3:])
        elif line.startswith("cfi=") or line.startswith("cfl="): nm(names_f, line[4:])
    return self_, incl_edges, calls, obj
names_f = {}
def short(f):
    f = re.sub(r"'\d+$", "", f)
    return f


def by_name(own):
    together = collections.Counter()
    for function, count in own.items():
        together[re.sub(r"'\d+$", "", function)] += count
    return together

def summary(path, n, what, arguments):
    # EVENT=D1mr, D1mw, I1mr and so on of a run with SIM=yes.
    event = os.environ.get("EVENT", "Ir")
    own, edges, calls, _ = parse(path, event)
    print("total/req", sum(own.values()) // n)
    if what == "self":
        together = by_name(own)
        for function, count in together.most_common(int(arguments[0]) if arguments else 40):
            print("%7d %s" % (count // n, function[:200]))
    elif what == "diff":
        a, b = by_name(own), by_name(parse(arguments[0], event)[0])
        print("difference/req", (sum(a.values()) - sum(b.values())) // n)
        more = sorted(set(a) | set(b), key=lambda f: -abs(a[f] - b[f]))
        for function in more[:int(arguments[1]) if len(arguments) > 1 else 40]:
            print("%7d %6d %6d %s" % ((a[function] - b[function]) // n, a[function] // n, b[function] // n, function[:170]))
    elif what == "callees":
        pattern = re.compile(arguments[0])
        found, times = collections.Counter(), collections.Counter()
        for (caller, callee), count in edges.items():
            if pattern.search(caller) and not pattern.search(callee):
                found[callee] += count
                times[callee] += calls[caller, callee]
        print("self", sum(c for f, c in own.items() if pattern.search(f)) // n)
        for callee, count in found.most_common(int(arguments[1]) if len(arguments) > 1 else 30):
            print("%7d %6.2f  %s" % (count // n, times[callee] / n, callee[:170]))
    else:
        pattern = re.compile(arguments[0])
        found = collections.Counter()
        for (caller, callee), count in edges.items():
            if pattern.search(callee) and not pattern.search(caller):
                found[caller, callee] += count
        for (caller, callee), count in found.most_common(int(arguments[1]) if len(arguments) > 1 else 30):
            print("%7d %6.2f  %s -> %s" % (count // n, calls[caller, callee] / n, caller[:120], callee[:100]))


a = sys.argv
if __name__ != "__main__":
    shutil.rmtree(D)  # imported for BROWSER
elif a[1] == "sum":
    summary(a[2], int(a[3]), a[4], a[5:])
else:
    subprocess.run(["rustc", "-O", "--edition", "2021", "-o", LOAD, HERE + "/../../compare-quic-interop/runtime/load.rs"], check=True)
    try:
        main(a[1], a[2], a[3], int(a[4]) if len(a) > 4 else 4000, a[5] if len(a) > 5 else None, int(os.environ.get("CONNS", "1")))
    finally:
        shutil.rmtree(D, ignore_errors=True)
