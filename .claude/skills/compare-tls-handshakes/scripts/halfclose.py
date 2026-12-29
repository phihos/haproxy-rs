#!/usr/bin/env python3
"""halfclose.py BINARY [N]: many clients whose handshakes queue on one thread; some half-close, reset or close
with the ClientHello or while their handshake waits. Prints what each kind got and what was logged; run it for both
binaries with catch-up/side.py and diff. KINDS=plain,fin-now,... chooses; MODE=tcp; EXTRA="no option abortonclose".
The counts of the two log messages move by a few with the order in which the queue is served."""
import collections, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, time, atexit
binary = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 50
work = tempfile.mkdtemp(prefix="thl-hc.")
subprocess.run("openssl req -x509 -newkey rsa:4096 -nodes -days 30 -subj /CN=a -keyout k -out c 2>/dev/null && cat c k > both",
               shell=True, check=True, cwd=work)
port = 20000 + os.getpid() % 9000
open(work + "/h.cfg", "w").write(f"""global
  nbthread 1
  log stdout format raw local0
defaults
  mode {os.environ.get("MODE", "http")}
  {os.environ.get("EXTRA", "")}
  log global
  timeout client 5s
  timeout connect 3s
  timeout server 3s
frontend f
  bind 127.0.0.1:{port} ssl crt {work}/both
  log-format "ok"
  {"http-request return status 200" if os.environ.get("MODE", "http") == "http" else ""}
""")
log = open(work + "/log", "w")
p = subprocess.Popen(os.environ.get("WRAP", "").split() + [binary, "-db", "-f", work + "/h.cfg"], stdout=log, stderr=subprocess.STDOUT)
def end():
    p.kill(); p.wait(); shutil.rmtree(work, ignore_errors=True)
atexit.register(end)
time.sleep(0.7)

def hello():
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(i, o)
    try: obj.do_handshake()
    except ssl.SSLWantReadError: pass
    return o.read()

KINDS = os.environ.get("KINDS", "plain,fin-now,fin-later,rst-later,close-later").split(",")
conns = []
hellos = [hello() for _ in range(N * len(KINDS))]
for n in range(N * len(KINDS)):
    kind = KINDS[n % len(KINDS)]
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    conns.append((kind, s))
for n, (kind, s) in enumerate(conns):
    s.sendall(hellos[n])
    if kind == "fin-now":
        s.shutdown(socket.SHUT_WR)
time.sleep(0.03)
for kind, s in conns:
    if kind == "fin-later":
        s.shutdown(socket.SHUT_WR)
    elif kind == "rst-later":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.close()
    elif kind == "close-later":
        s.close()
got = collections.Counter()
for kind, s in conns:
    if kind in ("rst-later", "close-later"):
        continue
    s.settimeout(8)
    data = b""
    try:
        while len(data) < 1000:
            more = s.recv(65536)
            if not more: break
            data += more
    except OSError as e:
        got[kind, type(e).__name__] += 1
        continue
    got[kind, "answer" if data else "nothing"] += 1
    s.close()
time.sleep(1.5)
for k, v in sorted(got.items()):
    print(k, v)
lines = collections.Counter(re.sub(r"^127\.0\.0\.1:\d+ \[[^]]*\] ", "", l.rstrip()) for l in open(work + "/log") if "Proxy " not in l and "NOTICE" not in l)
for k, v in sorted(lines.items()):
    print(v, k)
