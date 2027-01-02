#!/usr/bin/env python3
"""keys_churn.py BINARY SECONDS [h2]: clients and servers which leave at random moments, over connections of many
keys (`pool-conn-name path`); prints the proxy's descriptors and memory as it goes, and what is left when all have
gone. Every second round `pool-purge-delay` closes what waits. h2: the server speaks h2c (a haproxy of its own),
else reuse.py's, which closes on `/bye`, `/later<ms>` and `/die`."""
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reuse

binary, seconds = sys.argv[1], float(sys.argv[2])
h2 = "h2" in sys.argv[3:]
port, admin = reuse.free_port(), None
tmp = tempfile.mkdtemp()
sock = tmp + "/s"
procs = []
if h2:
    origin = reuse.free_port()
    open(tmp + "/o.cfg", "w").write(
        "defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\nfrontend o\n"
        f" bind 127.0.0.1:{origin} proto h2\n http-request pause 200ms if {{ path_beg /slow }}\n"
        " timeout http-keep-alive 2s\n http-request return status 200 string ok content-type text/plain\n")
    procs.append(subprocess.Popen([reuse.reference(), "-db", "-f", tmp + "/o.cfg"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL))
else:
    server = reuse.Server()
    origin = server.port
open(tmp + "/p.cfg", "w").write(f"""global
 nbthread 4
 maxconn 2000
 stats socket {sock} level admin
 tune.pool-high-fd-ratio 100
 tune.pool-low-fd-ratio 100
defaults
 mode http
 timeout client 5s
 timeout server 5s
 timeout connect 2s
listen l
 bind 127.0.0.1:{port}
 http-reuse always
 server s 127.0.0.1:{origin} pool-conn-name path pool-purge-delay 2s pool-low-conn 300 {"proto h2" if h2 else ""}
""")
proxy = subprocess.Popen([binary, "-db", "-f", tmp + "/p.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
procs.append(proxy)
time.sleep(0.5)
stop = time.time() + seconds
answers = [0, 0]


def client(n):
    r = random.Random(n)
    while time.time() < stop:
        try:
            c = reuse.Client(port)
            for _ in range(r.randint(1, 60)):
                k, x = r.randrange(r.choice([3, 300])), r.random()
                c.send(f"/bye{k}" if x < 0.03 else "/die" if x < 0.05 else f"/later{r.randrange(50)}" if x < 0.07
                       else f"/slow{r.randrange(100)}-{k}" if x < 0.12 else f"/k{k}")
                if r.random() < 0.03:
                    # Gone while the request is under way.
                    time.sleep(r.random() / 50)
                    break
                got = c.answer()
                answers[0 if got.startswith(("c", "ok")) else 1] += 1
                if got in ("closed", "timeout"):
                    break
            c.sock.close()
        except OSError:
            time.sleep(0.01)


def state():
    status = open(f"/proc/{proxy.pid}/status").read()
    rss = int(status.split("VmRSS:")[1].split()[0])
    return f"fds={len(os.listdir(f'/proc/{proxy.pid}/fd'))} rss={rss}kB"


def idle():
    return reuse.stats(sock, "l")


try:
    threads = [threading.Thread(target=client, args=(n,), daemon=True) for n in range(40)]
    for t in threads:
        t.start()
    step = seconds / 5
    for _ in range(5):
        time.sleep(step)
        print("running", state())
    for t in threads:
        t.join(15)
    time.sleep(0.5)
    print("gone", state(), idle())
    time.sleep(12)
    print("purged", state(), idle(), f"answers ok={answers[0]} other={answers[1]}", "alive", proxy.poll() is None)
finally:
    for p in procs:
        p.kill()
        p.wait()
