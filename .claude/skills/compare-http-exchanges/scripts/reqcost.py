#!/usr/bin/env python3
"""The processor time one request costs a haproxy, which a busy machine
disturbs far less than requests a second do.

    python3 -B reqcost.py <haproxy binary> keep|close [ir]

A frontend passes each request to a server which is a second frontend of the
same process, so the number covers both sides. `keep` pipelines on two
connections, `close` makes one connection per request. Run the binaries to be
compared in turn, three times each.

With `ir` it counts instructions under valgrind instead, which no load
disturbs at all: two runs of different length, and the difference per request.
The configuration then needs `chroot /` and a small `maxconn`, or the process
cannot write valgrind's output."""

import multiprocessing as mp
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    number = s.getsockname()[1]
    s.close()
    return number


def client(p, n, pipe, close, q):
    """`n` requests, `pipe` at a time on one connection, or each on its own."""
    got = 0
    req = b"GET /x HTTP/1.1\r\nhost: a\r\n" + (b"connection: close\r\n" if close else b"") + b"\r\n"
    if close:
        for _ in range(n):
            s = socket.create_connection(("127.0.0.1", p))
            s.sendall(req)
            while s.recv(65536):
                pass
            s.close()
            got += 1
    else:
        s = socket.create_connection(("127.0.0.1", p))
        while got < n:
            s.sendall(req * pipe)
            seen, rest = 0, b""
            while seen < pipe:
                data = rest + s.recv(65536)
                seen += data.count(b"HTTP/1.1 200")
                rest = data[-11:]
            got += pipe
    q.put(got)


def cpu(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def configure(d, fe, be, extra):
    with open(d + "/c.cfg", "w") as f:
        f.write(f"""
global
{extra}
    stats socket {d}/s level admin
defaults
    mode http
    timeout client 300s
    timeout server 300s
    timeout connect 50s
frontend fe
    bind 127.0.0.1:{fe}
    default_backend be
backend be
    server s1 127.0.0.1:{be}
frontend origin
    bind 127.0.0.1:{be}
    http-request return status 200 content-type text/plain string hello
""")
    return d + "/c.cfg"


def instructions(binary, close, count):
    """What the process executes from its start to its soft stop."""
    fe, be, d = port(), port(), tempfile.mkdtemp()
    config = configure(d, fe, be, "    nbthread 1\n    maxconn 100\n    chroot /")
    with open(d + "/err", "w") as err:
        p = subprocess.Popen(
            ["valgrind", "--tool=cachegrind", f"--cachegrind-out-file={d}/out", binary, "-f", config, "-db"],
            stdout=subprocess.DEVNULL,
            stderr=err,
        )
    try:
        for _ in range(600):
            try:
                socket.create_connection(("127.0.0.1", fe), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        client(fe, count, 1 if close else 20, close, mp.Queue())
        time.sleep(0.3)
        p.send_signal(signal.SIGUSR1)
        p.wait(timeout=120)
    finally:
        p.kill()
        p.wait()
    with open(d + "/err") as err:
        return int(re.search(r"I +refs: +([\d,]+)", err.read()).group(1).replace(",", ""))


def main(binary, mode, ir=False):
    close = mode == "close"
    if ir:
        few, many = (100, 500) if close else (400, 2400)
        used = instructions(binary, close, many) - instructions(binary, close, few)
        print(f"{os.path.basename(binary)} {mode} instructions/req={used // (many - few)}")
        return
    fe, be, d = port(), port(), tempfile.mkdtemp()
    config = configure(d, fe, be, "    nbthread 2")
    p = subprocess.Popen([binary, "-f", config, "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        n, pipe, clients = (1500, 1, 4) if close else (30000, 20, 2)
        q, c0, t = mp.Queue(), cpu(p.pid), time.time()
        ps = [mp.Process(target=client, args=(fe, n, pipe, close, q)) for _ in range(clients)]
        for x in ps:
            x.start()
        total = sum(q.get(timeout=120) for _ in ps)
        for x in ps:
            x.join()
        dt, used = time.time() - t, cpu(p.pid) - c0
        print(f"{os.path.basename(binary)} {mode} requests={total} req/s={total / dt:.0f} cpu_us/req={used * 1e6 / total:.1f}")
    finally:
        p.kill()
        p.wait()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "ir" in sys.argv[3:])
