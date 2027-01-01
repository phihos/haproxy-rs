#!/usr/bin/env python3
"""leave.py ref|ours SEED [keep|nokeep] [SECONDS]: 100 clients at four threads ask for small and large answers, with and
without a body, and leave at every point (in the head, before the answer, in it, half-closed, with a reset). After
SECONDS (default 6) of rest it says which descriptors and connections to the application are left. With `keep` idle
connections stay until the pool has purged them: give it 30. REF, OURS, WORK as run.py."""
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
work = Path(os.environ.get("WORK", "/tmp/compare-fastcgi"))
work.mkdir(parents=True, exist_ok=True)
binary = {"ref": os.environ.get("REF", "../upstream/ref") + "/haproxy", "ours": os.environ.get("OURS", "target/debug/haproxy")}[sys.argv[1]]
seed = int(sys.argv[2])
keep = len(sys.argv) < 4 or sys.argv[3] == "keep"
rest = float(sys.argv[4]) if len(sys.argv) > 4 else 6


def free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


subprocess.run(["rustc", "-O", str(HERE / "fcgi_app.rs"), "-o", str(work / "leave_app")], check=True)
fe, small, large = free(), free(), free()
config = work / f"leave-{sys.argv[1]}.cfg"
config.write_text(f"""global
  nbthread 4
defaults
  mode http
  timeout client 2s
  timeout server 2s
  timeout connect 2s
fcgi-app app
  docroot /srv/www
  {"option keep-conn" if keep else "no option keep-conn"}
frontend fe
  bind 127.0.0.1:{fe}
  use_backend large if {{ path_beg /big }}
  default_backend small
backend small
  use-fcgi-app app
  server s 127.0.0.1:{small} proto fcgi
backend large
  use-fcgi-app app
  server s 127.0.0.1:{large} proto fcgi
""")
app = subprocess.Popen([str(work / "leave_app"), f"{small}=1000", f"{large}={1 << 20}/8184"])
proxy = subprocess.Popen([binary, "-db", "-f", str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def descriptors():
    return len(os.listdir(f"/proc/{proxy.pid}/fd"))


def connections():
    rows = (line.split() for line in open("/proc/net/tcp").readlines()[1:])
    return sum(f[3] in ("01", "08") and int(f[2].split(":")[1], 16) in (small, large) for f in rows)


def client(number, stop):
    r = random.Random(seed * 100 + number)
    while time.time() < stop:
        try:
            s = socket.socket()
            s.settimeout(3)
            if r.random() < 0.4:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.connect(("127.0.0.1", fe))
            big = r.random() < 0.5
            body = b"u" * r.choice([0, 0, 100, 20000, 100000])
            request = b"POST /%s/a.php HTTP/1.1\r\nHost: h\r\nContent-Length: %d\r\n\r\n" % (b"big" if big else b"s", len(body)) + body
            mode = r.randrange(5)
            if mode == 0:
                s.sendall(request[:r.randrange(1, len(request))])
            else:
                s.sendall(request)
                if mode == 2:
                    s.recv(r.randrange(1, 3000))
                elif mode == 3:
                    got, want = 0, r.randrange(1, 900000 if big else 1000)
                    while got < want:
                        part = s.recv(65536)
                        if not part:
                            break
                        got += len(part)
                elif mode == 4:
                    s.shutdown(socket.SHUT_WR)
                    s.recv(100)
            time.sleep(r.choice([0, 0, 0.001, 0.05, 0.5]))
            if r.random() < 0.3:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
        except OSError:
            pass


try:
    time.sleep(0.5)
    before = descriptors()
    stop = time.time() + 15
    clients = [threading.Thread(target=client, args=(n, stop)) for n in range(100)]
    for t in clients:
        t.start()
    for t in clients:
        t.join()
    time.sleep(rest)
    alive = proxy.poll() is None
    print(sys.argv[1], "keep" if keep else "nokeep", "alive", alive, "descriptors", before, "->", descriptors() if alive else "-",
          "connections to the application", connections())
finally:
    proxy.kill()
    app.kill()
    proxy.wait()
    app.wait()
