#!/usr/bin/env python3
"""Many certificates renewed at once, round after round, while clients shake
hands: what is installed, what is served meanwhile and what memory it costs.

    python3 -B load.py REF OURS [CERTIFICATES [ROUNDS [fail]]]

`fail` makes every order be refused, so that each task ends without a
certificate. Both binaries run one after the other, on four threads.
"""
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run  # noqa: E402
import server  # noqa: E402


def rss(pid):
    with open(f"/proc/{pid}/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmRSS"))


def main():
    certificates = int(sys.argv[3]) if len(sys.argv) > 3 else 50
    rounds = int(sys.argv[4]) if len(sys.argv) > 4 else 4
    fail = "fail" in sys.argv[5:]
    tmp = tempfile.mkdtemp(prefix="acme-load-bin-")
    shutil.copy(sys.argv[2], tmp + "/haproxy")
    subprocess.run(["strip", tmp + "/haproxy"])
    for side, binary in (("reference", sys.argv[1]), ("ours", tmp + "/haproxy")):
        print(side, one(binary, certificates, rounds, fail), flush=True)
    shutil.rmtree(tmp, ignore_errors=True)


def one(binary, certificates, rounds, fail):
    d = tempfile.mkdtemp(prefix="acme-load-")
    acme_port, http_port, https_port = run.free_ports(3)
    soon = [["Retry-After", "1"]]
    rules = [{"on": on, "do": "delay", "delay": 0, "add": soon, "times": 10**9}
             for on in ("chall", "finalize")]
    if fail:
        # A name the CA refuses for good: five tries, a second apart.
        rules = [{"on": "new-order", "do": "status", "status": 403, "times": 10**9,
                  "headers": soon}]
    srv = server.Server(d, acme_port, http_port, rules=rules, say=lambda line: None)
    srv.listener.listen(1024)
    loads = "".join(f'  load crt "{d}/c{n}.pem" acme test domains "c{n}.example.com"\n'
                    for n in range(certificates))
    # A line takes 64 words: the files go into a list.
    with open(d + "/crt.list", "w") as f:
        f.write("".join(f"{d}/c{n}.pem\n" for n in range(certificates)))
    with open(d + "/haproxy.cfg", "w") as f:
        f.write(f"""global
  expose-experimental-directives
  nbthread 4
  maxconn 2000
  stats socket {d}/sock level admin
  acme.scheduler off
defaults
  mode http
  timeout connect 5s
  timeout client 30s
  timeout server 30s
acme test
  directory http://127.0.0.1:{acme_port}/directory
  map virt@acme
crt-store
{loads}frontend fe
  bind 127.0.0.1:{http_port}
  bind 127.0.0.1:{https_port} ssl crt-list {d}/crt.list
  http-request return status 200 content-type text/plain lf-string "%[path,field(-1,/)].%[path,field(-1,/),map(virt@acme)]\\n" if {{ path_beg /.well-known/acme-challenge/ }}
  http-request return status 200
""")
    proc = subprocess.Popen([binary, "-f", "haproxy.cfg", "-db"], cwd=d,
                            stdout=open(d + "/out", "w"), stderr=subprocess.STDOUT)
    counts = {"handshakes": 0, "failed": 0}
    stop = threading.Event()

    def shake(n):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        while not stop.is_set():
            try:
                raw = socket.create_connection(("127.0.0.1", https_port), timeout=10)
                with context.wrap_socket(raw, server_hostname=f"c{n % certificates}.example.com") as s:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    if not s.recv(100).startswith(b"HTTP/1.1 200"):
                        counts["failed"] += 1
                counts["handshakes"] += 1
            except OSError:
                counts["failed"] += 1
            time.sleep(0.01)

    out = []
    try:
        time.sleep(1)
        if proc.poll() is not None:
            with open(d + "/out") as f:
                return "did not start: " + f.read()[-1500:]
        for _ in range(200):
            if os.path.exists(d + "/sock"):
                break
            time.sleep(0.1)
        time.sleep(0.5)
        threads = [threading.Thread(target=shake, args=(n,), daemon=True) for n in range(8)]
        for t in threads:
            t.start()
        time.sleep(2)
        out.append(f"rss {rss(proc.pid)}")
        for number in range(rounds):
            for n in range(certificates):
                run.cli(d + "/sock", f"acme renew {d}/c{n}.pem")
            began = time.monotonic()
            while time.monotonic() - began < 120:
                if "\tRunning\t" not in run.cli(d + "/sock", "acme status", 30):
                    break
                time.sleep(0.5)
            else:
                out.append("still running")
            out.append(f"round {number + 1}: rss {rss(proc.pid)} after {time.monotonic() - began:.0f}s")
        stop.set()
        for t in threads:
            t.join(15)
        new = 0
        for n in range(certificates):
            shown = run.cli(d + "/sock", f"show ssl cert {d}/c{n}.pem")
            new += "Test ca" in shown
        out.append(f"renewed {new} of {certificates}, orders {len(srv.orders)}, "
                   f"handshakes {counts['handshakes']}, failed {counts['failed']}, "
                   f"alive {proc.poll() is None}")
    except Exception as e:  # part of the result
        out.append(f"!!! {type(e).__name__}: {e}")
    finally:
        stop.set()
        proc.send_signal(signal.SIGKILL)
        proc.wait()
        srv.close()
        shutil.rmtree(d, ignore_errors=True)
    return "; ".join(out)


if __name__ == "__main__":
    main()
