# Many streams at once on the connections of the reference client. N requests, P at once, BIND and EXTRA for our
# `bind` line and `global`. Compare the counts of the two: the reference itself loses some where connections end.
# Many streams at once on the connections of the reference client.
from common import *
import random, collections
ROUNDS = int(os.environ.get("N", "300"))
def main():
    big = lambda n: hashlib.md5(bytes(i % 251 for i in range(251)) * (n // 251) + bytes(n % 251)).hexdigest()
    back = subprocess.Popen([sys.executable, "-I", f"{HERE}/backend.py", str(BASE)])
    procs = [back]
    try:
        for i, name in enumerate(sys.argv[1:] or ["ref", "ours"]):
            q, h = BASE + 1 + 2*i, BASE + 2 + 2*i
            server = start(REF if name == "ref" else OURS, server_cfg(q, BASE, os.environ.get("EXTRA",""), "", os.environ.get("BIND","")), f"{name}-srv"); procs.append(server)
            time.sleep(0.3)
            client = start(REF, client_cfg(h, q, reuse="  http-reuse always", proto="proto h2"), f"{name}-cli"); procs.append(client)
            wait_port(h)
            os.makedirs(f"{W}/out-{name}", exist_ok=True)
            rnd = random.Random(1)
            open(f"{W}/up", "wb").write(b"u" * 100000)
            args, want = [], []
            for n in range(ROUNDS):
                kind = rnd.choice(["small", "big", "big", "post", "chunked", "trailers", "head"])
                url = f"http://127.0.0.1:{h}"
                if kind == "small": url += f"/a{n}"; want.append(None)
                elif kind == "big": size = rnd.choice([0, 1, 100, 16384, 70000, 300000]); url += f"/big{size}"; want.append(big(size))
                elif kind == "post": url += "/p"; want.append(None)
                else: url += "/" + ("chunked" if kind == "chunked" else "trailers" if kind == "trailers" else f"a{n}"); want.append(None)
                one = ["-o", f"{W}/out-{name}/{n}", "-w", "%{http_code} %{exitcode}\n"]
                if kind == "post": one += ["--data-binary", f"@{W}/up"]
                args += (["--next"] if args else []) + ["-s", "--http2-prior-knowledge"] + one + [url]
            t = time.time()
            p = subprocess.run(["curl", "--parallel", "--parallel-max", os.environ.get("P","100"), "--max-time", "60"] + args, capture_output=True, text=True, timeout=90)
            spent = time.time() - t
            wrong = sum(1 for n, w in enumerate(want) if w and hashlib.md5(open(f"{W}/out-{name}/{n}", "rb").read() if os.path.exists(f"{W}/out-{name}/{n}") else b"-").hexdigest() != w)
            time.sleep(1)
            st = socket.socket(socket.AF_UNIX); st.connect(f"{W}/s{q}.sock"); st.sendall(b"show info\n"); time.sleep(0.2); info = st.recv(20000).decode(); st.close()
            vals = [l for l in info.split("\n") if l.split(":")[0] in ("CurrConns", "CumConns", "CumReq", "CurrSslConns", "Tasks", "PoolUsed_MB")]
            print(name, collections.Counter(p.stdout.split("\n")), "wrong bodies", wrong, "%.1fs" % spent, vals)
            log = [l.split() for l in open(f"{W}/{name}-srv.log") if l.startswith("f")]
            print(" log", len(log), collections.Counter((l[2], l[4]) for l in log))
            server.send_signal(signal.SIGTERM); client.send_signal(signal.SIGTERM); server.wait(8); client.wait(8)
    finally:
        for p in procs:
            if p.poll() is None: p.kill()
main()
