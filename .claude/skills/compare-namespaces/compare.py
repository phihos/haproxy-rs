#!/usr/bin/env python3
"""compare.py <reference haproxy> <our haproxy> [case...]  (as root)"""
import os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab

lab.enter()
ARGS = [os.path.abspath(a) for a in sys.argv[1:3]]
ONLY = sys.argv[3:]
TMP = tempfile.mkdtemp(prefix="netns-cmp-")
BINS = []
for i, b in enumerate(ARGS):
    copy = f"{TMP}/h{i}"
    subprocess.run(["cp", b, copy], check=True)
    subprocess.run(["strip", copy], check=True)
    BINS.append(copy)

DEFAULTS = """global
    log stdout format raw local0
    stats socket TMP/cli level admin expose-fd listeners
GLOBAL
defaults
    mode http
    log global
    log-format "%ci %f %b/%s %ST %ts"
    timeout connect 1s
    timeout client 3s
    timeout server 3s
"""

SEEN = []
for ns in (None, "a", "b"):
    lab.serve(ns, 9000, "in-" + str(ns), SEEN)
lab.serve("b", 9001, "only-b", SEEN)


def clean(text):
    text = text.replace(TMP, "TMP")
    text = re.sub(r"(worker) \(\d+\)", r"\1 (N)", text)
    text = re.sub(r"\b127\.0\.0\.1:\d+ \[[^]]*\] (\S+ \S+) [-\d/]+", r"\1 T", text)
    text = re.sub(r"\(\d+\) : ", "(PID) : ", text)
    text = re.sub(r"(Server \S+ is (UP|DOWN).*?) in \d+ms", r"\1 in Nms", text)
    text = re.sub(r"check duration: \d+ms", "check duration: Nms", text)
    text = re.sub(r"\[\d+\]", "[PID]", text)
    return "\n".join(l for l in text.splitlines() if not l.startswith((" |", "[NOTICE]")))


def run(binary, config, act, args=(), prefix=(), glob="", wait=0.4):
    """Starts `binary` on the configuration, runs `act(proc)`, stops it."""
    cfg = f"{TMP}/c.cfg"
    with open(cfg, "w") as f:
        f.write(DEFAULTS.replace("GLOBAL", glob).replace("TMP", TMP) + config.replace("TMP", TMP))
    link = f"{TMP}/haproxy"
    if os.path.lexists(link):
        os.unlink(link)
    os.link(binary, link)
    out = open(f"{TMP}/out", "w+")
    p = subprocess.Popen([*prefix, link, "-f", cfg, "-db", *args], stdout=out, stderr=out)
    time.sleep(wait)
    seen = []
    if p.poll() is None and act:
        seen = act(p)
        # Log lines follow the responses.
        time.sleep(0.3)
    if p.poll() is None:
        p.send_signal(signal.SIGTERM if "-W" not in args else signal.SIGINT)
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        code = "running"
    else:
        code = p.returncode
    out.seek(0)
    return [f"exit {code}", *[str(s) for s in seen], clean(out.read())]


def cli(command, path=None):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path or f"{TMP}/cli")
    s.sendall(command.encode() + b"\n")
    data = b""
    while True:
        part = s.recv(65536)
        if not part:
            break
        data += part
    return data.decode(errors="replace")


CASES = {}


def case(f):
    CASES[f.__name__] = f
    return f


FRONT = """frontend f
    bind 127.0.0.1:8000
    bind 127.0.0.1:8001 namespace a
    bind 127.0.0.1:8002 namespace b
"""


def reach(ports=((None, 8000), ("a", 8000), ("a", 8001), (None, 8001), ("b", 8002))):
    def act(_):
        return [f"{ns}:{port} {lab.ask(ns, port)}" for ns, port in ports]
    return act


@case
def bind(b):
    return run(b, FRONT + "    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n", reach())


@case
def server_named(b):
    return run(b, FRONT + "    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace b\n", reach())


@case
def server_default_server(b):
    return run(b, FRONT + "    default_backend x\nbackend x\n    default-server namespace a\n    server s 127.0.0.1:9000\n", reach())


@case
def server_star(b):
    return run(b, FRONT + "    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace *\n", reach())


@case
def server_star_reuse(b):
    return run(b, FRONT + "    default_backend x\nbackend x\n    http-reuse always\n    server s 127.0.0.1:9000 namespace *\n", reach(((None, 8000), ("a", 8001), ("b", 8002), (None, 8000))))


@case
def tcp_mode(b):
    return run(b, "listen l\n    mode tcp\n    option tcplog\n    bind 127.0.0.1:8001 namespace a\n    server s 127.0.0.1:9000 namespace *\n", reach((("a", 8001),)))


def told(netns_names):
    def act(_):
        out = []
        for name in netns_names:
            del SEEN[:]
            answer = lab.ask(None, 8100, lab.pp2(name))
            out.append(f"{name} {answer} {[d for _, d in SEEN][:1]}")
        return out
    return act


@case
def accept_proxy(b):
    cfg = """namespace_list
    namespace b
frontend f
    bind 127.0.0.1:8100 accept-proxy
    bind 127.0.0.1:8101 accept-proxy namespace a
    default_backend x
backend x
    server s 127.0.0.1:9000 namespace *
"""
    def act(p):
        out = told([None, b"b", b"a", b"nope", b"bb", b""])(p)
        out += [f"{n} {lab.ask('a', 8101, lab.pp2(n))}" for n in (None, b"b", b"a", b"nope")]
        return out
    return run(b, cfg, act)


@case
def send_proxy(b):
    cfg = FRONT + """    bind 127.0.0.1:8100 accept-proxy
    default_backend x
backend x
    server s 127.0.0.1:9000 send-proxy-v2 namespace b
"""
    def act(_):
        out = []
        for ns, port, pre in ((None, 8000, b""), ("a", 8001, b""), (None, 8100, lab.pp2(b"b")), (None, 8100, lab.pp2(b"a"))):
            del SEEN[:]
            answer = lab.ask(ns, port, pre)
            got = SEEN[0][1].split(b"GET")[0][28:] if SEEN else None
            out.append(f"{answer} tlvs={got}")
        return out
    return run(b, cfg, act)


@case
def check(b):
    cfg = """backend x
    option httpchk
    default-server check inter 200
    server in-b 127.0.0.1:9001 namespace b
    server not-default 127.0.0.1:9001
    server star 127.0.0.1:9001 namespace *
    server via-addr 127.0.0.1:1 namespace b port 9001
    server tcp 127.0.0.1:9001 namespace a
frontend f
    bind 127.0.0.1:8000
    default_backend x
"""
    def act(_):
        stat = cli("show stat x 4 -1")
        return [f"{l.split(',')[1]} {l.split(',')[17]}" for l in stat.splitlines()[1:] if "," in l]
    out = run(b, cfg, act, wait=1.2)
    out[-1] = "\n".join(sorted(out[-1].splitlines()))
    return out


@case
def check_fails(b):
    """What a check says when its socket cannot be made."""
    open("/run/netns/file", "a").close()
    out = []
    for ns, prefix in (("b", ("setpriv", "--bounding-set=-sys_admin")), ("file", ())):
        cfg = f"backend x\n    server s 127.0.0.1:9000 check inter 200 namespace {ns}\nfrontend f\n    bind 127.0.0.1:8000\n"
        def act(_):
            head, row = (l.split(",") for l in cli("show stat x 4 -1").splitlines()[:2])
            stat = dict(zip(head, row))
            return [stat["status"], stat["check_status"], stat["last_chk"]]
        one = run(b, cfg, act, prefix=prefix, wait=0.8)
        one = one[:-1] + [l for l in one[-1].splitlines() if "is DOWN" in l or "server socket" in l][:3]
        out += one
    return out


@case
def local(b):
    cfg = """frontend f
    bind 127.0.0.1:8000
    bind 127.0.0.1:8001 namespace a
    http-request return status 200 lf-string "%[dst_is_local] %[src_is_local]" content-type text/plain
"""
    return run(b, cfg, reach(((None, 8000), ("a", 8001))))


@case
def abns(b):
    cfg = """frontend f
    bind abns@nsx namespace a
    bind 127.0.0.1:8000
    default_backend x
backend x
    server s abns@nsx namespace a
    http-request set-header x y
"""
    def act(_):
        out = []
        for ns in (None, "a"):
            with lab.inns(ns):
                s = socket.socket(socket.AF_UNIX)
            try:
                s.connect("\0nsx".ljust(108, "\0"))
                out.append(f"{ns} connected")
            except OSError as e:
                out.append(f"{ns} {e.errno}")
            s.close()
        return out
    return run(b, cfg, act)


@case
def udp(b):
    cfg = """log-forward l
    dgram-bind 127.0.0.1:8514 namespace a
    log stdout format raw local1
"""
    def act(_):
        for ns in (None, "a"):
            with lab.inns(ns):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(f"<13>hello from {ns}".encode(), ("127.0.0.1", 8514))
            s.close()
        time.sleep(0.3)
        return []
    return run(b, cfg, act)


@case
def peers(b):
    cfg = """peers p
    bind 127.0.0.1:8200
    server me
    server other 127.0.0.1:9100 namespace b
backend t
    stick-table type ip size 100 store gpc0 peers p
"""
    got = []
    with lab.inns("b"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 9100))
        s.listen(5)
    s.settimeout(7)
    def act(_):
        try:
            c, _ = s.accept()
            c.settimeout(2)
            got.append(c.recv(100).split(b"\n")[:2])
            c.close()
        except OSError as e:
            got.append(type(e).__name__)
        return got
    out = run(b, cfg, act, args=("-L", "me"))
    s.close()
    return out


@case
def ring(b):
    cfg = """ring r
    format raw
    maxlen 200
    server c 127.0.0.1:9200 namespace b
frontend f
    bind 127.0.0.1:8000
    log ring@r local0
    http-request return status 200
"""
    with lab.inns("b"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 9200))
        s.listen(5)
    s.settimeout(3)
    def act(_):
        try:
            c, _ = s.accept()
            c.settimeout(2)
            lab.ask(None, 8000)
            line = c.recv(200)
            c.close()
            return [b"f ring" in line or b"127.0.0.1" in line]
        except OSError as e:
            return [type(e).__name__]
    out = run(b, cfg, act)
    s.close()
    return out


def arrivals(port):
    """A listener of `port` in every namespace; what each was sent first."""
    seen, listeners = [], []
    for ns in (None, "a", "b"):
        with lab.inns(ns):
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
            s.listen(20)

        def run(s=s, ns=ns):
            while True:
                try:
                    c, _ = s.accept()
                    c.settimeout(2)
                    seen.append((str(ns), c.recv(100)[:8]))
                    c.close()
                except OSError:
                    return

        threading.Thread(target=run, daemon=True).start()
        listeners.append(s)
    return seen, listeners


def done(listeners):
    for s in listeners:
        s.shutdown(socket.SHUT_RDWR)
        s.close()


@case
def agents(b):
    """The agents of SPOE and the applications of FastCGI."""
    with open(f"{TMP}/spoe.conf", "w") as f:
        f.write("[agent]\nspoe-agent a\n    messages m\n    option var-prefix v\n    timeout processing 500ms\n"
                "    use-backend agents\nspoe-message m\n    args ip=src\n    event on-frontend-http-request\n")
    out = []
    for line in ("namespace b", "namespace *", ""):
        for kind in ("spoe", "fcgi"):
            seen, listeners = arrivals(9300)
            if kind == "spoe":
                cfg = FRONT + f"    filter spoe engine agent config {TMP}/spoe.conf\n    http-request return status 200\nbackend agents\n    mode spop\n    timeout server 300ms\n    server s 127.0.0.1:9300 {line}\n"
            else:
                cfg = f"fcgi-app app\n    docroot TMP\n" + FRONT + f"    default_backend x\nbackend x\n    use-fcgi-app app\n    retries 0\n    timeout server 300ms\n    server s 127.0.0.1:9300 proto fcgi {line}\n"
            def act(_):
                got = [lab.ask(ns, port).split(" <")[0] for ns, port in ((None, 8000), ("a", 8001), ("b", 8002))]
                return got + sorted({f"{ns} {d}" for ns, d in seen})
            out += [kind, line, *run(b, cfg, act)[:-1]]
            done(listeners)
    return out


@case
def lua(b):
    """A script's own connections are the process's, whoever asked."""
    with open(f"{TMP}/s.lua", "w") as f:
        f.write("""core.register_service("s", "http", function(applet)
    local body = "none"
    local sock = core.tcp()
    sock:settimeout(1)
    if sock:connect("127.0.0.1", 9000) then
        sock:send("GET / HTTP/1.0\\r\\n\\r\\n")
        body = sock:receive("*a")
        body = body:match("\\r\\n\\r\\n(.*)$") or "?"
        sock:close()
    end
    local hc = core.httpclient():get{url="http://127.0.0.1:9000/"}
    body = body .. " " .. tostring(hc.body)
    applet:set_status(200)
    applet:add_header("content-length", #body)
    applet:start_response()
    applet:send(body)
end)
""")
    return run(b, FRONT + "    http-request use-service lua.s\n", reach(((None, 8000), ("a", 8001), ("b", 8002))), glob=f"    lua-load {TMP}/s.lua")


@case
def rhttp(b):
    """`bind rhttp@` dials with the server's namespace."""
    out = []
    for line in ("namespace b", "namespace a", ""):
        seen, listeners = arrivals(9400)
        cfg = f"backend r\n    server s 127.0.0.1:9400 proto h2 {line}\nfrontend f\n    bind rhttp@r/s nbconn 1\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n"
        def act(_):
            return sorted({f"{ns} {d}" for ns, d in seen})
        out += [line, *run(b, "global\n    expose-experimental-directives\n" + cfg, act, wait=0.8)[:-1]]
        done(listeners)
    return out


@case
def reload_interface(b):
    first = "frontend f\n    bind 127.0.0.1:8001 namespace a interface lo\n    bind 127.0.0.1:8002 interface lo\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n"
    second = "frontend f\n    bind 127.0.0.1:8001 namespace a\n    bind 127.0.0.1:8002 namespace b interface lo\n    bind 127.0.0.1:8000 interface lo\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n"
    return reload_with(b, first, first) + reload_with(b, first, second)


ALL = FRONT + "    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace b\n"


def both(p):
    return reach(((None, 8000), ("a", 8001), ("b", 8002)))(p)


@case
def no_privilege_bind(b):
    return run(b, ALL, both, prefix=("setpriv", "--bounding-set=-sys_admin"))


@case
def no_privilege_server(b):
    cfg = "frontend f\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace b\n"
    return run(b, cfg, reach(((None, 8000), (None, 8000))), prefix=("setpriv", "--bounding-set=-sys_admin"))


@case
def nobody(b):
    os.chmod(TMP, 0o777)
    return run(b, "frontend f\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace b\n",
               reach(((None, 8000),)), glob="    uid 65534\n    gid 65534")


@case
def cap_kept(b):
    os.chmod(TMP, 0o777)
    return run(b, ALL, both, glob="    uid 65534\n    gid 65534\n    setcap cap_sys_admin,cap_net_bind_service")


@case
def file_caps(b):
    os.chmod(TMP, 0o777)
    link = f"{TMP}/capped"
    if not os.path.exists(link):
        shutil.copy(b, link)
    else:
        shutil.copy(b, link)
    os.chmod(link, 0o755)
    subprocess.run(["setcap", "cap_sys_admin=ep", link], check=True)
    out = run(link, ALL.replace("TMP", TMP), both, prefix=("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"))
    os.unlink(link)
    return out


@case
def chroot(b):
    return run(b, ALL, both, glob="    chroot /var/empty" if os.path.isdir("/var/empty") else "    chroot TMP")


@case
def not_a_namespace(b):
    open("/run/netns/file", "w").close()
    cfg = "frontend f\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000 namespace file\n"
    out = run(b, cfg, reach(((None, 8000),)))
    out += run(b, "frontend f\n    bind 127.0.0.1:8000 namespace file\n", None)
    return out


@case
def internal(b):
    """A socket which cannot be made for an internal reason ends the stream."""
    open("/run/netns/file", "a").close()
    out = []
    fmt = '    log-format "%f %b/%s %ST %ts %B %Th/%Ti/%TR/%Tw/%Tc %si:%sp %ac/%fc/%bc/%sc/%rc %sq/%bq"\n'
    bad = "server s 127.0.0.1:9000 namespace file"
    for body in (
        bad,
        bad + "\n    retries 3\n    option redispatch",
        "option redispatch\n    balance source\n    server a 127.0.0.1:9000 namespace file\n    server b 127.0.0.1:9000",
        "server s 127.0.0.1:9000 namespace file proto h2",
        "server s quic4@127.0.0.1:9000 namespace file ssl verify none alpn h3",
        "server s 127.0.0.1:9000 namespace file maxconn 1",
        "server s 127.0.0.1:9000 namespace file\n    errorfile 500 TMP/e500",
        "server s 127.0.0.1:9000 namespace file send-proxy check inter 10s",
    ):
        with open(f"{TMP}/e500", "w") as f:
            f.write("HTTP/1.1 500 Mine\r\ncontent-length: 4\r\nconnection: close\r\n\r\nmine")
        cfg = "frontend f\n    bind 127.0.0.1:8000\n" + fmt + "    default_backend x\nbackend x\n    " + body + "\n"
        def act(_):
            got = [lab.ask(None, 8000) for _ in range(3)]
            rows = [l.split(",") for l in cli("show stat").splitlines() if "," in l]
            head = rows[0]
            keep = ("scur", "smax", "stot", "econ", "eresp", "wretr", "wredis", "ereq", "lbtot", "hrsp_5xx", "rate_max", "req_tot", "eint", "connect", "reuse", "lastsess")
            for row in rows[1:]:
                stat = dict(zip(head, row))
                got.append(row[1] + " " + " ".join(f"{k}={stat.get(k)}" for k in keep))
            return got
        out += run(b, cfg, act, glob="    nbthread 1\n    expose-experimental-directives")
    listen = "listen l\n    mode tcp\n    bind 127.0.0.1:8000\n    retries 3\n" + fmt + "    server s 127.0.0.1:9000 namespace file\n"
    out += run(b, listen, reach(((None, 8000), (None, 8000))), glob="    nbthread 1")
    return out


@case
def missing(b):
    out = []
    for cfg in ("frontend f\n    bind 127.0.0.1:8000 namespace zz\n",
                "backend x\n    server s 127.0.0.1:9000 namespace zz\n",
                "backend x\n    default-server namespace zz\n",
                "backend x\n    server s 127.0.0.1:9000 namespace\n",
                "frontend f\n    bind 127.0.0.1:8000 namespace\n",
                "namespace_list\n    namespace zz\n",
                "frontend f\n    bind 127.0.0.1:8000 namespace a\nnamespace_list\n    namespace a\n",
                "namespace_list\n    namespace a b\n    namespace a\n",
                "namespace_list\n    namespace a\nfrontend f\n    bind 127.0.0.1:8000 namespace a\n",
                "stats socket x\n",
                "global\n    stats socket TMP/two namespace zz\n"):
        out += run(b, cfg, None, args=("-c",), wait=0.3)
    return out


@case
def cli_socket(b):
    def act(_):
        out = []
        for ns in (None, "a"):
            with lab.inns(ns):
                s = socket.socket()
            s.settimeout(2)
            try:
                s.connect(("127.0.0.1", 8300))
                s.sendall(b"show env HAPROXY_CFGFILES\n")
                out.append(f"{ns} {bool(s.recv(100))}")
            except OSError as e:
                out.append(f"{ns} {e.errno}")
            s.close()
        return out
    return run(b, "frontend f\n    bind 127.0.0.1:8000\n", act, glob="    stats socket 127.0.0.1:8300 namespace a")


def inodes():
    """The listening sockets of the namespaces, by port."""
    out = {}
    for ns in (None, "a", "b"):
        with lab.inns(ns):
            for kind in ("tcp", "udp"):
                for line in open(f"/proc/thread-self/net/{kind}").read().split("\n")[1:]:
                    f = line.split()
                    if f and (kind == "udp" or f[3] == "0A"):
                        out.setdefault((str(ns), kind, int(f[1].split(":")[1], 16)), []).append(f[9])
    return out


def reload_with(b, first, second):
    """-x: which sockets the successor keeps."""
    old = {}
    result = []
    def act(p):
        before = inodes()
        cfg = f"{TMP}/c2.cfg"
        with open(cfg, "w") as f:
            f.write(DEFAULTS.replace("GLOBAL", "").replace("TMP", TMP) + second)
        out = open(f"{TMP}/out2", "w+")
        q = subprocess.Popen([f"{TMP}/haproxy", "-f", cfg, "-db", "-x", f"{TMP}/cli", "-sf", str(p.pid)], stdout=out, stderr=out)
        time.sleep(0.8)
        after = inodes()
        for key in sorted(after):
            kept = len(set(after[key]) & set(before.get(key, [])))
            result.append(f"{key} kept={kept} of {len(after[key])}")
        result.extend(both(q))
        q.terminate()
        q.wait()
        out.seek(0)
        result.append(clean(out.read()))
        return result
    return run(b, first, act)


@case
def reload_same(b):
    cfg = ALL + "log-forward l\n    dgram-bind 127.0.0.1:8514 namespace a\n"
    return reload_with(b, cfg, cfg)


@case
def reload_moved(b):
    first = "frontend f\n    bind 127.0.0.1:8001 namespace a\n    bind 127.0.0.1:8002\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n"
    second = "frontend f\n    bind 127.0.0.1:8001 namespace b\n    bind 127.0.0.1:8002 namespace b\n    bind 127.0.0.1:8000\n    default_backend x\nbackend x\n    server s 127.0.0.1:9000\n"
    return reload_with(b, first, second)


@case
def master_worker(b):
    def act(p):
        out = [*both(p)]
        for _ in range(2):
            p.send_signal(signal.SIGUSR2)
            time.sleep(1.0)
            out += both(p)
        return out
    out = run(b, ALL, act, args=("-W",))
    out[-1] = "\n".join(sorted(out[-1].splitlines()))
    return out


@case
def master_cli_line(b):
    def act(p):
        out = []
        for ns in (None, "a"):
            with lab.inns(ns):
                s = socket.socket()
            try:
                s.connect(("127.0.0.1", 8400))
                out.append(f"{ns} connected")
            except OSError as e:
                out.append(f"{ns} {e.errno}")
            s.close()
        return out
    out = run(b, "frontend f\n    bind 127.0.0.1:8000\n", act, args=("-W", "-S", "127.0.0.1:8400,namespace,a"), wait=0.8)
    out[-1] = "\n".join(sorted(out[-1].splitlines()))
    return out



def certificate():
    pem = f"{TMP}/site.pem"
    if not os.path.exists(pem):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "2", "-subj", "/CN=x", "-keyout", pem, "-out", f"{pem}.crt"],
                       check=True, capture_output=True)
        with open(pem, "a") as f:
            f.write(open(f"{pem}.crt").read())
    return pem


@case
def quic(b):
    """A QUIC `bind` line and a QUIC server in namespaces, one talking to the other."""
    pem = certificate()
    cfg = """frontend f
    bind 127.0.0.1:8000
    use_backend y if { path /other }
    default_backend x
backend x
    server s quic4@127.0.0.1:8443 ssl verify none namespace a
backend y
    server s quic4@127.0.0.1:8443 ssl verify none namespace *
frontend q
    bind quic4@127.0.0.1:8443 ssl crt PEM alpn h3 namespace a
    http-request return status 200 lf-string "over %[ssl_fc_protocol] %[dst_is_local]" content-type text/plain
""".replace("PEM", pem)
    def act(_):
        out = [lab.ask(None, 8000), lab.ask(None, 8000), lab.ask(None, 8000, path=b"/other")]
        with lab.inns("a"):
            udp = [l.split() for l in open("/proc/thread-self/net/udp").read().split("\n")[1:] if l]
            # The listener; how long the connections' sockets last is timing.
            out.append([f[1] for f in udp if f[2] == "00000000:0000"])
        return out
    out = []
    # A connection's own socket is made where haproxy is, so with them nothing
    # reaches a client of another namespace.
    for extra in ("", "\n    tune.quic.fe.sock-per-conn force-off"):
        one = run(b, cfg, act, wait=0.8, glob="    expose-experimental-directives" + extra)
        one[-1] = "\n".join(sorted(l for l in one[-1].splitlines() if "WARNING" not in l))
        out += one
    return out


@case
def threads(b):
    """Sockets of three namespaces made side by side on four threads."""
    import collections, concurrent.futures
    cfg = """frontend f
    bind 127.0.0.1:8000
    bind 127.0.0.1:8001 namespace a
    use_backend in-a if { path /a }
    use_backend in-b if { path /b }
    default_backend own
backend in-a
    server s 127.0.0.1:9000 namespace a check inter 20
backend in-b
    server s 127.0.0.1:9000 namespace b check inter 20
backend own
    server s 127.0.0.1:9000 check inter 20
"""
    def act(p):
        def one(i):
            path = (b"/a", b"/b", b"/")[i % 3]
            ns, port = ((None, 8000), ("a", 8001))[i % 2]
            return (path, lab.ask(ns, port, path=path))
        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            got = collections.Counter(pool.map(one, range(600)))
        ours = os.readlink(f"/proc/{p.pid}/ns/net")
        tasks = [os.readlink(f"/proc/{p.pid}/task/{t}/ns/net") for t in os.listdir(f"/proc/{p.pid}/task")]
        here = os.readlink("/proc/thread-self/ns/net")
        return [f"{k[0]} {k[1]} x{v}" for k, v in sorted(got.items())] + [
            f"threads elsewhere: {sum(t != here for t in tasks)} of {len(tasks) > 1}"]
    out = run(b, cfg, act, glob="    nbthread 4")
    out[-1] = "\n".join(l for l in out[-1].splitlines() if "%" not in l and " T" not in l and "127.0.0.1" not in l and "WARNING" not in l)
    return out

failed = []
for name, f in CASES.items():
    if ONLY and name not in ONLY:
        continue
    results = []
    for b in BINS:
        for path in (f"{TMP}/cli",):
            if os.path.exists(path):
                os.unlink(path)
        results.append(f(b))
        time.sleep(0.2)
    same = results[0] == results[1]
    print(f"== {name}: {'same' if same else 'DIFFERS'}")
    if not same or os.environ.get("SHOW"):
        for label, r in zip(("reference", "ours"), results):
            print(f"--- {label}\n" + "\n".join(r))
    if not same:
        failed.append(name)
print("differing:", failed)
shutil.rmtree(TMP, ignore_errors=True)
