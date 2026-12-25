# The clients of reg-tests/quic against both, without VTest: reg_clients.py both|ref|ours [name...]
import subprocess, time, signal
import os, sys, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
# A directory of one's own for configurations and logs; it needs the certificate.
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-")
if not os.path.exists(W + "/s.pem"):
    certs = os.path.join(HERE, "../../../../crates/hap-tls/src/client/testdata")
    with open(W + "/s.pem", "w") as pem:
        pem.write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
R = UP + "/reg-tests/quic"
REF = UP + "/haproxy"
OURS = os.environ.get("OURS", os.path.abspath("target/debug/haproxy"))
TESTS = {"h3_get_request": (1, "", "", []), "iscid_close": (0, "", "", []), "negver_nictx": (2, "", "", ["--duration","5","--workers","4","--flood","0.005"]),
  "init_cwnd": (1, "", "", []), "retired_cid_ncid": (1, "", "", []),
  "qc_err_accept": (2, "  thread-groups 1\n  tune.listener.multi-queue fair\n  tune.quic.fe.sock-per-conn force-off\n", "allow-0rtt", ["--attempts","500"]),
  "0rtt_undecryptable": (1, "", "allow-0rtt", [])}
def run(name, binary, port, no0rtt):
    threads, extra, bind, args = TESTS[name]
    if binary == OURS: bind = ""  # allow-0rtt is not served
    g = "global\n  limited-quic\n  stats socket %s/py.sock level admin\n%s%s" % (W, "  nbthread %d\n" % threads if threads else "", extra)
    cfg = g + f"""defaults
  mode http
  log stdout format raw local0
  timeout connect 5s
  timeout client 5s
  timeout server 5s
frontend fe
  bind quic4@127.0.0.1:{port} ssl crt {R}/certs/common.pem alpn h3 {bind}
  http-request return status 200 content-type text/plain string "{'H3_OK' if name=='h3_get_request' else 'ok'}"
"""
    path = f"{W}/py.cfg"; open(path, "w").write(cfg)
    log = open(f"{W}/py-{name}.log", "w")
    server = subprocess.Popen([binary, "-f", path, "-db"], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(0.4)
    script = "qc_init_cwnd" if name == "init_cwnd" else name
    try:
        p = subprocess.run([sys.executable, f"{R}/{script}.py", "--addr", "127.0.0.1", "--port", str(port)] + args, capture_output=True, text=True, timeout=90, cwd=W, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        out = p.stdout.strip().splitlines()
        res = f"rc={p.returncode} " + " | ".join(out[-4:]) + (" ERR " + p.stderr.strip()[-600:] if p.stderr.strip() else "")
    except subprocess.TimeoutExpired:
        res = "timeout"
    alive = server.poll() is None
    server.send_signal(signal.SIGTERM); 
    try: server.wait(5)
    except subprocess.TimeoutExpired: server.kill()
    return res + ("" if alive else " SERVER DIED %s" % server.returncode)
names = sys.argv[2:] or list(TESTS)
for n in names:
    for who, b in (("ref", REF), ("ours", OURS)):
        if sys.argv[1] in (who, "both"):
            print(n, who, run(n, b, 27600, True), flush=True)
