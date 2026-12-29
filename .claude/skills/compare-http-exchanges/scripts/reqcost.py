#!/usr/bin/env python3
"""The processor time one request costs a haproxy, which a busy machine
disturbs far less than requests a second do.

    python3 -B reqcost.py <haproxy binary> keep|close|h2 [ir]
    python3 -B reqcost.py <haproxy binary> h3 ir <reference binary>

`h3` (needs `VALGRIND_BUG_494162=1` at build time, or graviola refuses to run
under valgrind; touch the sources when you set it) measures the binary as the HTTP/3 server alone, with 100 streams at a
time on one connection, which the reference opens to it as client.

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


def h2_client(p, n, q, batch=20):
    """`n` requests over one HTTP/2 connection, `batch` streams at a time."""
    def frame(ft, flags, sid, payload=b""):
        return len(payload).to_bytes(3, "big") + bytes([ft, flags]) + sid.to_bytes(4, "big") + payload

    # :method GET, :scheme http and :path / of the static table, then :authority.
    block = bytes([0x82, 0x86, 0x84, 0x01, 0x01]) + b"a"
    s = socket.create_connection(("127.0.0.1", p))
    # Without this the next request waits behind the window update until that is acknowledged: 40 ms a time where the
    # proxy has nothing to say in between (`h2ret`).
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0))
    got, sid, data = 0, 1, b""
    while got < n:
        s.sendall(b"".join(frame(1, 5, sid + 2 * i, block) for i in range(batch)))
        sid += 2 * batch
        ended = length = 0
        while ended < batch:
            data += s.recv(65536)
            at = 0
            while len(data) - at >= 9:
                size, ft, flags = int.from_bytes(data[at:at + 3], "big"), data[at + 3], data[at + 4]
                if len(data) - at < 9 + size:
                    break
                if ft in (0, 1) and flags & 1:
                    ended += 1
                if ft == 0:
                    length += size
                if ft == 4 and not flags & 1:
                    s.sendall(frame(4, 1, 0))
                at += 9 + size
            data = data[at:]
        if length:
            s.sendall(frame(8, 0, 0, length.to_bytes(4, "big")))
        got += batch
    q.put(got)


def cpu(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def configure(d, fe, be, extra, proto=""):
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
    bind 127.0.0.1:{fe} {proto}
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


def h3_instructions(binary, reference, count):
    """What the HTTP/3 server executes from its start to its soft stop."""
    fe, be, d = port(), port(), tempfile.mkdtemp()
    subprocess.run(
        f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=a "
        f"-keyout {d}/key -out {d}/crt 2>/dev/null && cat {d}/crt {d}/key > {d}/pem",
        shell=True, check=True)
    defaults = "defaults\n    mode http\n    timeout client 300s\n    timeout server 300s\n    timeout connect 50s\n"
    with open(d + "/server.cfg", "w") as f:
        f.write(f"global\n    nbthread 1\n    maxconn 100\n    chroot /\n"
                f"    tune.quic.fe.stream.max-concurrent 200\n{defaults}"
                f"frontend origin\n    bind quic4@127.0.0.1:{be} ssl crt {d}/pem alpn h3\n"
                f"    http-request return status 200 content-type text/plain string hello\n")
    with open(d + "/client.cfg", "w") as f:
        f.write(f"global\n    nbthread 1\n    expose-experimental-directives\n{defaults}"
                f"frontend fe\n    bind 127.0.0.1:{fe} proto h2\n    default_backend be\n"
                f"backend be\n    http-reuse always\n"
                f"    server s quic4@127.0.0.1:{be} ssl verify none alpn h3\n")
    with open(d + "/err", "w") as err:
        p = subprocess.Popen(
            ["valgrind", "--tool=cachegrind", f"--cachegrind-out-file={d}/out", binary, "-f", d + "/server.cfg", "-db"],
            stdout=subprocess.DEVNULL,
            stderr=err,
        )
    client_process = None
    try:
        time.sleep(8)
        client_process = subprocess.Popen([reference, "-f", d + "/client.cfg", "-db"],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        # One request first, so that there is a connection to share.
        h2_client(fe, 1, mp.Queue(), 1)
        time.sleep(0.2)
        h2_client(fe, count, mp.Queue(), 100)
        time.sleep(0.3)
        client_process.kill()
        p.send_signal(signal.SIGUSR1)
        time.sleep(1)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=120)
    finally:
        p.kill()
        p.wait()
        if client_process:
            client_process.kill()
            client_process.wait()
    with open(d + "/err") as err:
        return int(re.search(r"I +refs: +([\d,]+)", err.read()).group(1).replace(",", ""))


def main(binary, mode, ir=False, reference=None):
    close = mode == "close"
    if mode == "h3":
        few, many = 500, 2500
        used = h3_instructions(binary, reference, many) - h3_instructions(binary, reference, few)
        print(f"{os.path.basename(binary)} h3 instructions/req={used // (many - few)}")
        return
    if ir:
        few, many = (100, 500) if close else (400, 2400)
        used = instructions(binary, close, many) - instructions(binary, close, few)
        print(f"{os.path.basename(binary)} {mode} instructions/req={used // (many - few)}")
        return
    fe, be, d = port(), port(), tempfile.mkdtemp()
    h2 = mode == "h2"
    config = configure(d, fe, be, "    nbthread 2", "proto h2" if h2 else "")
    p = subprocess.Popen([binary, "-f", config, "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        n, pipe, clients = (1500, 1, 4) if close else (30000, 20, 2)
        q, c0, t = mp.Queue(), cpu(p.pid), time.time()
        ps = [mp.Process(target=h2_client, args=(fe, n, q)) if h2 else
              mp.Process(target=client, args=(fe, n, pipe, close, q)) for _ in range(clients)]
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
    main(sys.argv[1], sys.argv[2], "ir" in sys.argv[3:], sys.argv[4] if len(sys.argv) > 4 else None)
