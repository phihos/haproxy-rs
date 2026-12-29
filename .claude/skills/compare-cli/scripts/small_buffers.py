#!/usr/bin/env python3
"""Compare the statistics page and `show stat` under small `tune.bufsize`, where
C leaves out piece by piece what does not fit.

    small_buffers.py REFERENCE OURS [bufsize,...] [backends,...] [variant,...]
    small_buffers.py REFERENCE OURS random SEED COUNT   # sizes and configurations by chance

Each (bufsize, backends, variant) runs both binaries side by side and prints the
cases whose masked answers differ, with the first differing bytes. Bodies are
compared without chunk framing; `slow` reads with a small window, `10` asks with
HTTP/1.0. Times, pids and rates are masked, but their length can still move a
piece across the limit of a buffer: run a differing case again before reading it."""
import os, random, re, resource, shutil, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))


def port():
    # Five digits for both, so that they move nothing across a limit.
    while True:
        p = random.randrange(20000, 30000)
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p


def config(buf, n, variant, p, sock):
    if variant.startswith("r"):
        return random_config(buf, n, random.Random(int(variant[1:])), p, sock)
    long = variant == "long"
    pad = "n" * 150 if long else ""
    stats = " stats enable\n stats uri /s\n"
    extra = ""
    if variant in ("full", "long"):
        extra = (" stats admin if TRUE\n stats show-legends\n stats show-desc A description of this page\n"
                 " stats show-modules\n stats show-node node1\n stats refresh 30s\n")
    cookie = " cookie SRV insert\n" if variant in ("full", "long") else ""
    desc = " description The backend <own> & description text\n" if variant == "full" else ""
    ck = "cookie c{}" + pad[:60]
    back = "".join(
        f"backend b{i}{pad}\n{cookie}{desc} server s{i}{pad} 127.0.0.1:1 {ck.format(i) if cookie else ''}\n"
        f" server t{i} 127.0.0.1:1 backup weight 7\n" for i in range(n))
    return (f"global\n tune.bufsize {buf}\n stats socket {sock} level admin\n"
            f"defaults\n mode http\n timeout client 10s\n timeout server 5s\n timeout connect 1s\n"
            f"frontend f{pad}\n bind 127.0.0.1:{p} name l1{pad}\n option socket-stats\n{stats}{extra}{back}")


def random_config(buf, n, r, p, sock):
    def name(at):
        return at + "x" * r.choice([0, 0, r.randrange(1, 40), r.randrange(40, 250)])

    def some(*lines):
        return "".join(line + "\n" for line in lines if r.random() < 0.5)

    front = name("f")
    stats = " stats enable\n stats uri /s\n" + some(
        " stats admin if TRUE", " stats show-legends", " stats show-desc " + name("about "), " stats show-modules",
        " stats show-node " + name("n"), " stats refresh 30s", " stats hide-version", " option socket-stats")
    text = (f"global\n tune.bufsize {buf}\n stats socket {sock} level admin\n"
            f"defaults\n mode http\n timeout client 10s\n timeout server 5s\n timeout connect 1s\n"
            f"frontend {front}\n bind 127.0.0.1:{p} name {name('l')}\n{stats}")
    for i in range(n):
        kind = r.choice(["backend", "backend", "listen"])
        text += f"{kind} {name(f'b{i}')}\n" + some(f" description {name('a <b> & c ')}")
        cookie = r.random() < 0.5
        if cookie:
            text += " cookie SRV insert\n"
        if r.random() < 0.3:
            text += " mode tcp\n" if not cookie else " balance source\n"
        for j in range(r.choice([0, 1, 1, 2, 3])):
            line = f" server {name(f's{j}')} 127.0.0.1:1"
            if cookie and r.random() < 0.7:
                line += f" cookie {name('c<&>')}"
            line += r.choice(["", " backup", " disabled", " weight 0", " maxconn 5 maxqueue 3"])
            text += line + "\n"
    return text


def get(p, path, how):
    c = socket.socket()
    if how == "slow":
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.connect(("127.0.0.1", p))
    c.settimeout(8)
    ver = 0 if how == "10" else 1
    c.sendall(f"GET {path} HTTP/1.{ver}\r\nHost: a\r\nConnection: close\r\n\r\n".encode())
    d, end = b"", "eof"
    try:
        while x := c.recv(700 if how == "slow" else 65536):
            d += x
            if how == "slow":
                time.sleep(0.0005)
    except OSError as e:
        end = type(e).__name__
    c.close()
    h, _, b = d.partition(b"\r\n\r\n")
    if b"chunked" in h.lower():
        out, whole = b"", False
        while b:
            n, _, b = b.partition(b"\r\n")
            n = int(n, 16)
            if n == 0:
                whole = True
                break
            out += b[:n]
            b = b[n + 2:]
        b = out
        end += "" if whole else " CUT"
    return end.encode() + b" " + h.split(b"\r\n")[0] + b"\n" + b


def cli(sock, command):
    c = socket.socket(socket.AF_UNIX)
    c.connect(sock)
    c.settimeout(8)
    c.sendall(command.encode() + b"\n")
    d = b""
    try:
        while x := c.recv(65536):
            d += x
    except OSError as e:
        d += type(e).__name__.encode()
    c.close()
    return d


def mask(d):
    """What is left is which pieces are there: every number goes, as counters of
    bytes and times differ from one request and process to the next."""
    d = re.sub(rb"127\.0\.0\.1:\d+", b"127.0.0.1:P", d)
    d = re.sub(rb"(worker-id = </b> )[0-9a-f-]+", rb"\1W", d)
    d = re.sub(rb"Running tasks: [^<]*", b"Running tasks: T", d)
    d = d.replace(b'<span class="rls">', b"").replace(b"</span>", b"")
    return re.sub(rb"\d+", b"N", d)


HTTP = [("/s", "11"), ("/s", "slow"), ("/s", "10"), ("/s;csv", "11"), ("/s;typed", "11"),
        ("/s;json", "11"), ("/s;json", "slow"), ("/s;json-schema", "11"), ("/s?scope=b1", "11"),
        ("/s;up", "10"), ("/s;csv?scope=b", "10")]
CLI = ["show stat", "show stat typed", "show stat json", "show stat desc typed", "show info",
       "show info typed", "show info json", "show schema json", "show stat up"]


def run(binary, buf, n, variant):
    d = tempfile.mkdtemp(prefix="sbuf")
    p, sock = port(), d + "/s.sock"
    open(d + "/c.cfg", "w").write(config(buf, n, variant, p, sock))
    q = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if os.path.exists(sock) or q.poll() is not None:
                break
            time.sleep(0.05)
        time.sleep(0.2)
        if q.poll() is not None:
            return {"start": str(q.returncode).encode()}
        out = {}
        for path, how in HTTP:
            out[f"{path} {how}"] = get(p, path, how)
        for c in CLI:
            out[c] = cli(sock, c)
        out["alive"] = str(q.poll()).encode()
        return out
    finally:
        q.kill()
        q.wait()
        shutil.rmtree(d, ignore_errors=True)


def main():
    from concurrent.futures import ThreadPoolExecutor
    ref, ours = sys.argv[1], sys.argv[2]
    pick = lambda at, default: sys.argv[at].split(",") if len(sys.argv) > at and sys.argv[3] != "random" else default
    bufs = pick(3, ["1024", "2048", "4096", "8192", "16384"])
    counts = pick(4, ["1", "3", "150"])
    variants = pick(5, ["plain", "full", "long"])
    keep = os.environ.get("KEEP")
    total = differ = 0
    combos = [(buf, n, v) for buf in bufs for n in counts for v in variants]
    if len(sys.argv) > 3 and sys.argv[3] == "random":
        r = random.Random(int(sys.argv[4]))
        combos = []
        for _ in range(int(sys.argv[5])):
            buf = r.choice([r.randrange(1024, 4096), r.randrange(4096, 20000)])
            combos.append((buf, r.choice([1, 2, 3, 6, 20]), f"r{r.randrange(10 ** 9)}"))
    with ThreadPoolExecutor(2) as pool:
        for buf, n, v in combos:
            a, b = pool.map(lambda x: run(x, int(buf), int(n), v), [ref, ours])
            for case in a:
                if case.startswith("show info"):
                    # Only the lines which there are, the values are the process's.
                    x, y = (re.sub(rb"[:=][^\n]*", b"", t) if "json" not in case else
                            re.sub(rb'"value":("[^"]*"|\d+)', b"V", t)
                            for t in (a[case], b.get(case, b"")))
                else:
                    x, y = mask(a[case]), mask(b.get(case, b""))
                total += 1
                if x != y:
                    differ += 1
                    at = next((i for i, (s, t) in enumerate(zip(x, y)) if s != t), min(len(x), len(y)))
                    print(f"{buf} {n} {v} [{case}] {len(x)} {len(y)} at {at}: "
                          f"{x[max(at - 60, 0):at + 60]!r} | {y[max(at - 60, 0):at + 60]!r}", flush=True)
                    if keep:
                        name = re.sub(r"\W+", "_", f"{buf}_{n}_{v}_{case}")
                        open(f"{keep}/{name}.ref", "wb").write(x)
                        open(f"{keep}/{name}.ours", "wb").write(y)
    print(f"{differ} of {total} differ")


if __name__ == "__main__":
    main()
