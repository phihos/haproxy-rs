"""POSTs over keep-alive connections through a connecting proxy with `http-reuse always` to a serving reference which
answers from the head, so that uploads are stopped under load: statuses at the client and in the connecting log.
    [N=24] [KEEP=1] early_load.py CONNECTING-BINARY BASEPORT SECONDS BODYSIZE
Uses <base> (UDP) and <base>+2 (TCP). A `none` at the client is the close behind a response logged `SD`."""
import atexit, collections, os, shutil, socket, subprocess, sys, tempfile, threading, time

binary, base, secs, size = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
REF = "/home/user/upstream/ref/haproxy"
CRT = "/home/user/upstream/ref/reg-tests/ssl/certs/common.pem"
w = tempfile.mkdtemp()
if not os.environ.get("KEEP"):  # with traces, hundreds of megabytes
    atexit.register(shutil.rmtree, w, ignore_errors=True)
D = "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n  log stderr format raw local0\n"
G = "global\n  nbthread 2\n  limited-quic\n  expose-experimental-directives\n"
open(w + "/s", "w").write(f"""{G}{D}  log-format "S %ST %B %tsc"
frontend f
  bind quic4@127.0.0.1:{base} ssl crt {CRT} alpn h3 allow-0rtt
  http-request return status 200 content-type text/plain lf-string "%[req.body_size]\\n"
""")
# The connecting side waits longer than the serving side keeps a connection: with equal limits, which of the two
# acts first is a race, and the statuses say which won.
open(w + "/c", "w").write(f"""{G}{D.replace("timeout server 5s", "timeout server 9s")}  log-format "C %ST %B %tsc %rc %[bc_reused]"
frontend g
  bind 127.0.0.1:{base + 2}
  default_backend b
backend b
  http-reuse always
  server s quic4@127.0.0.1:{base} ssl verify none alpn h3 sni str(a.example) allow-0rtt
""")
procs = [subprocess.Popen([REF if n == "s" else binary, "-db", "-f", w + "/" + n], stdout=subprocess.DEVNULL,
                          stderr=open(w + "/e" + n, "w")) for n in "sc"]
time.sleep(1)
end, got = time.time() + secs, collections.Counter()


def run():
    while time.time() < end:
        try:
            c = socket.create_connection(("127.0.0.1", base + 2), 3)
            c.settimeout(8)
            while time.time() < end:
                c.sendall(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % size + b"x" * size)
                d = b""
                while b"\r\n\r\n" not in d:
                    more = c.recv(9999)
                    if not more:
                        break
                    d += more
                got[d[9:12].decode() or "none"] += 1
                if b"200" not in d[:16]:
                    break
            c.close()
        except OSError as e:
            got[type(e).__name__] += 1


threads = [threading.Thread(target=run) for _ in range(int(os.environ.get("N", "24")))]
[t.start() for t in threads]
[t.join() for t in threads]
for p in procs:
    p.terminate()
    p.wait()
print(dict(got))
log = collections.Counter(l.strip() for l in open(w + "/ec") if l.startswith("C "))
print(dict(log.most_common(8)))
