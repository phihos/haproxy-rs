#!/usr/bin/env python3
"""Instructions per request of a QUIC listener (HTTP/3 over real UDP, one thread), and whose they are.

    qcg.py BINARY [N=2000]     callgrind: a run with N/4 requests and one with N/4+N, the difference is reported
                               (callgrind_control stalls a listener), then split as attribute.py splits it
    MODE=ret|proxy             `return` of 100 bytes, or through an origin    SIZE=bytes of the body (proxy)
    CONNS=n                    n client connections in turns (one request at a time each: no batching)
    BATCH=1                    the CONNS requests at once, as streams of one QUIC connection (`http-reuse always`)
    UP=bytes                   a request body of that size
    H2=1                       the same over HTTP/2 and TLS, to say what HTTP/3 pays extra
    KEEP=prefix                keeps the two dumps (prefix.low, prefix.high), for `qcg.py --again prefix N`
    TOP=n                      also the n functions with the most instructions of their own
    COPY=1                     instead: what is copied, calls and bytes per request by who asked (DHAT, --mode=copy); FRAMES=n of them;
                               COPY=heap the same of allocations

The binary is a release or `quick` build with symbols, made with VALGRIND_BUG_494162=1 (graviola panics at the first
handshake under valgrind without it):
    CARGO_PROFILE_QUICK_DEBUG=1 CARGO_PROFILE_QUICK_STRIP=none VALGRIND_BUG_494162=1 CARGO_TARGET_DIR=target/prof \
        cargo build --profile quick -p haproxy
The client is the reference with a `server quic4@` line. W is its scratch directory (common.py), BASE moves the ports."""
import collections, json, os, re, socket, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True
# glibc copies what is longer than some 4 kB with `rep movsb`, which callgrind counts once per byte: a value that grows past
# it then seems to cost thousands of instructions. Copies are counted as the vector moves they are otherwise.
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")
os.environ.setdefault("W", tempfile.mkdtemp(prefix="qcg-"))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, HERE + "/../../compare-http-exchanges/scripts")
from common import W, REF, client_cfg, start, wait_port
import attribute

B = int(os.environ.get("BASE", "26300"))
QUIC, FRONT, ORIGIN = B, B + 1, B + 2
MODE = os.environ.get("MODE", "ret")
SIZE = int(os.environ.get("SIZE", "100"))
UP = int(os.environ.get("UP", "0"))
COPY = os.environ.get("COPY")
CONNS = int(os.environ.get("CONNS", "1"))
BATCH = os.environ.get("BATCH")
H2 = os.environ.get("H2")


def requests(clients, n):
    body = b"u" * UP
    head = b"GET /%d HTTP/1.1\r\nhost: a\r\n" % SIZE
    if UP:
        head = b"POST /%d HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n" % (SIZE, UP)
    wanted = 100 if MODE == "ret" else SIZE
    def answer(s):
        got = b""
        while True:
            b = s.recv(262144)
            assert b, got[:300]
            got += b
            end = got.find(b"\r\n\r\n")
            if end >= 0 and len(got) - end - 4 >= wanted:
                assert got[9:12] == b"200", got[:300]
                break

    step = len(clients) if BATCH else 1
    for i in range(0, n, step):
        batch = [clients[(i + j) % len(clients)] for j in range(min(step, n - i))]
        for s in batch:
            s.sendall(head + b"\r\n" + body)
        for s in batch:
            answer(s)


def run(binary, n, out):
    """The dump of a process which served `n` requests."""
    answer = "  http-request return status 200 content-type text/plain string %s\n" % ("x" * 100)
    if MODE == "proxy":
        answer = "  default_backend o\nbackend o\n  server o 127.0.0.1:%d\n" % ORIGIN
    cfg = f"""global
  limited-quic
  nbthread 1
  chroot /
  # Under callgrind a turn takes long enough for the report of a stuck thread, whose symbols are then counted.
  warn-blocked-traffic-after 1000ms
{os.environ.get("EXTRA", "")}
defaults
  mode http
  timeout client 100s
  timeout server 100s
  timeout connect 10s
frontend f
  bind {"" if H2 else "quic4@"}127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn {"h2" if H2 else "h3"}
{answer}"""
    open(f"{W}/under.cfg", "w").write(cfg)
    procs = []
    try:
        if MODE == "proxy":
            load = W + "/load"
            subprocess.run(["rustc", "-O", "--edition", "2021", "-o", load, HERE + "/load.rs"], check=True)
            procs.append(subprocess.Popen([load, "serve", str(ORIGIN)]))
        tool = ["--tool=callgrind", f"--callgrind-out-file={out}"]
        if COPY:
            mode = [] if COPY == "heap" else ["--mode=copy"]
            tool = ["--tool=dhat", *mode, f"--dhat-out-file={out}", "--num-callers=12"]
        under = subprocess.Popen(["valgrind", *tool, binary, "-f",
                                  f"{W}/under.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=open(W + "/vg.log", "w"))
        procs.append(under)
        client = client_cfg(FRONT, QUIC, reuse="  http-reuse always" if BATCH else "").replace("timeout connect 3s", "timeout connect 30s").replace("  log stdout format raw local0\n  option httplog\n", "")
        if H2:
            client = client.replace("server s quic4@127.0.0.1:%d ssl verify none alpn h3" % QUIC,
                                    "server s 127.0.0.1:%d ssl verify none alpn h2" % QUIC)
            assert "alpn h2" in client
        procs.append(start(REF, client, "cli"))
        time.sleep(5)
        wait_port(FRONT)
        clients = []
        for _ in range(CONNS):
            s = socket.create_connection(("127.0.0.1", FRONT))
            s.settimeout(60)
            clients.append(s)
        requests(clients, n)
        under.terminate()
        under.wait(60)
        dump = open(out).read()
        assert "summary:" in dump or "totals:" in dump or '"pps"' in dump, f"no counts: {dump[:300]!r} {open(W + '/vg.log').read()[-2000:]}"
    finally:
        for p in procs:
            p.kill()
            p.wait()


def copies(low, high, n):
    """Calls and bytes of memcpy and its kin, by the three frames that asked."""
    def parse(path):
        dump = json.load(open(path))
        names = [re.sub(r"^0x[0-9A-F]+: | \(.*\)$", "", f) for f in dump["ftbl"]]
        found = collections.defaultdict(lambda: [0, 0])
        for point in dump["pps"]:
            who = [names[f] for f in point["fs"]]
            who = [f for f in who if not re.match(r"(memcpy|memmove|memset|__mem|bcopy|malloc|realloc|calloc|.*(__rdl|__rustc|alloc::raw_vec|alloc::alloc|<alloc::))", f)]
            key = " < ".join(re.sub(r"<[^<>]*>|::h[0-9a-f]{16}", "", f)[:90] for f in who[:int(os.environ.get("FRAMES") or 3)])
            found[key][0] += point["tbk"]
            found[key][1] += point["tb"]
        return found
    a, b = parse(low), parse(high)
    rows = sorted(((v[0] - a[k][0] if k in a else v[0], v[1] - a[k][1] if k in a else v[1], k) for k, v in b.items()),
                  key=lambda r: -r[1])
    print(f"{'allocations' if COPY == 'heap' else 'copies'} per request {sum(r[0] for r in rows) / n:.1f}, bytes {sum(r[1] for r in rows) / n:.0f}")
    for calls, size, who in rows[:int(os.environ.get("TOP") or 60)]:
        print(f"{calls / n:8.2f} calls {size / n:9.0f} B  {who}")


def report(low, high, n):
    if COPY:
        return copies(low, high, n)
    a, b = attribute.parse(low), attribute.parse(high)
    own, calls = collections.Counter(b[0]), collections.Counter(b[1])
    own.subtract(a[0])
    calls.subtract(a[1])
    home = dict(a[2])
    home.update(b[2])
    attribute.parse = lambda _: (own, calls, home)
    attribute.main(None, n)
    if os.environ.get("TOP"):
        functions = collections.Counter()
        for (function, _, _), count in own.items():
            functions[function] += count
        print("\ninstructions of their own, per request")
        for function, count in functions.most_common(int(os.environ["TOP"])):
            print(f"{count / n:9.0f}  {function[:180]}")


if sys.argv[1] == "--again":
    report(sys.argv[2] + ".low", sys.argv[2] + ".high", int(sys.argv[3]))
else:
    binary = os.path.abspath(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    keep = os.environ.get("KEEP") or W + "/dump"
    run(binary, n // 4, keep + ".low")
    run(binary, n // 4 + n, keep + ".high")
    report(keep + ".low", keep + ".high", n)
