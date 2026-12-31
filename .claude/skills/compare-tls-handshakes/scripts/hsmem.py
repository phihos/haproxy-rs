#!/usr/bin/env python3
"""VmRSS per connection which stops in its handshake, and what is left when the clients have gone.

    hsmem.py LABEL=BINARY [LABEL=BINARY...]      (2000 connections of each kind, half a minute per binary)

`connect` sends nothing, `part` half a ClientHello, `flight` a ClientHello and then reads nothing."""
import atexit
import os
import resource
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
work = tempfile.mkdtemp(prefix="hsmem-")
started = []
N = 2000


@atexit.register
def end():
    for process in started:
        process.kill()
        process.wait()
    shutil.rmtree(work, True)


def hello():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def rss(pid):
    with open(f"/proc/{pid}/status") as status:
        return int(next(line for line in status if line.startswith("VmRSS")).split()[1])


subprocess.run(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=localhost "
               f"-keyout {work}/k -out {work}/c 2>/dev/null && cat {work}/c {work}/k >{work}/pem", shell=True, check=True)
HELLO = hello()
port = 23500 + os.getpid() % 500
with open(work + "/p.cfg", "w") as config:
    config.write(f"global\n  maxconn 9000\n  nbthread 1\ndefaults\n  mode http\n  timeout client 60s\nfrontend f\n"
                 f"  bind 127.0.0.1:{port} ssl crt {work}/pem alpn h2\n  http-request return status 200\n")
for kind in ("connect", "part", "flight"):
    for label, binary in (word.split("=", 1) for word in sys.argv[1:]):
        process = subprocess.Popen([binary, "-db", "-f", work + "/p.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(process)
        time.sleep(0.5)
        sockets = []

        def one():
            s = socket.create_connection(("127.0.0.1", port), 10)
            s.sendall({"connect": b"", "part": HELLO[:len(HELLO) // 2], "flight": HELLO}[kind])
            sockets.append(s)

        for _ in range(50):
            one()
        time.sleep(1)
        base = rss(process.pid)
        for _ in range(N):
            one()
        time.sleep(3)
        now = rss(process.pid)
        for s in sockets:
            s.close()
        time.sleep(2)
        print(f"{kind:8} {label:8} {(now - base) * 1024 / N:7.0f} bytes/connection, {now} kB, {rss(process.pid)} kB after they left",
              flush=True)
        process.kill()
        process.wait()
