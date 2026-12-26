#!/usr/bin/env python3
"""The memory of haproxy under load while the agent misbehaves in one way.

  mem.py <haproxy> [kind...]     one line per kind: requests, VmRSS in KiB
                                 early and late, descriptors left afterwards

Each kind runs for MEM_SECS (15) seconds with MEM_CLIENTS (100) connections at
once. Compare the growth (late - early) with the reference's, not the sizes.
"""
import asyncio
import collections
import os
import resource
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
if os.environ.get("MALLOC_ARENA_MAX") != "2":
    # An arena for each thread of the agent would be over the limit at once.
    os.environ["MALLOC_ARENA_MAX"] = "2"
    os.execv(sys.executable, [sys.executable] + sys.argv)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent as A

ACK = lambda s, f: A.frame(103, A.set_var("sess", "score", A.typed("uint32", 1)), s, f)
KINDS = {
    "ok": {"acks": ["ok"]},
    "never": {"acks": ["never"]},
    "noread": {"noread": True},            # HELLO, then nothing is read
    "noread-hello": {"hello": "never", "noread": True},
    "abort": {"acks": ["never"]},          # the clients reset at once
    "abort-hello": {"hello": "never"},
    "hello-never": {"hello": "never"},
    "hello-bad": {"hello": ("raw", A.frame(101, b"\xff\xff\xff"))},
    "garbage": {"acks": [("raw", lambda s, f: b"\xff" * 64)]},
    "too-big": {"acks": [("raw", lambda s, f: struct.pack(">I", 1 << 30) + bytes(20000))]},
    "unfinished": {"acks": [("raw", lambda s, f: struct.pack(">I", 16000) + bytes(15999))]},
    "unknown-type": {"acks": [("raw", lambda s, f: A.frame(200, b"x" * 100, s, f) * 100)]},
    "flood": {"acks": [("raw", lambda s, f: ACK(s + 2 * 1000, f) * 2000 + ACK(s, f))]},
    "twice": {"acks": [("raw", lambda s, f: ACK(s, f) * 3)]},
    "close": {"acks": ["close"]},
    "half": {"acks": [("rawclose", lambda s, f: ACK(s, f)[:7])]},
    "disconnect": {"acks": [("disconnect", 0)]},
    "stay": {"acks": [("disconnect", 7)], "stay_after_disconnect": True},
}


class Quiet(A.Agent):
    def note(self, text):
        pass


def rss(pid):
    with open("/proc/%d/status" % pid) as f:
        return int(next(line for line in f if line.startswith("VmRSS")).split()[1])


async def server(reader, writer):
    try:
        while await reader.readuntil(b"\r\n\r\n"):
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
    except (asyncio.IncompleteReadError, OSError):
        writer.close()


async def aborting(port, until, done):
    while time.time() < until:
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"GET / HTTP/1.1\r\nhost: a\r\nx-beh: b\r\n\r\n")
            await asyncio.sleep(0.02)
            writer.transport.abort()
            done[0] += 1
        except OSError:
            done[1] += 1


async def client(port, until, done, value):
    while time.time() < until:
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            for _ in range(20):
                writer.write(b"GET / HTTP/1.1\r\nhost: a\r\nx-beh: %s\r\n\r\n" % value)
                await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
                done[0] += 1
                if time.time() >= until:
                    break
            writer.close()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            done[1] += 1


async def run(binary, kind, secs, clients):
    srv = await asyncio.start_server(server, "127.0.0.1", 0, backlog=1024)
    agent = Quiet(KINDS[kind])
    agent.sock.listen(1024)
    root = tempfile.mkdtemp(prefix="spoemem")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    with open(root + "/spoe.conf", "w") as f:
        f.write("""[e]
spoe-agent ag
    messages m
    use-backend agents
    option var-prefix spoe
    option force-set-var
    option set-on-error err
    timeout processing 200ms
spoe-message m
    args beh=req.hdr(x-beh)
    event on-frontend-http-request
""")
    with open(root + "/h.cfg", "w") as f:
        f.write("""global
    stats socket %s/cli level admin
    maxconn 2000
    %s
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:%d
    filter spoe engine e config %s/spoe.conf
    log stdout format raw daemon
    log-format "%%[var(txn.spoe.err)]"
    default_backend be
backend be
    server s 127.0.0.1:%d
backend agents
    mode spop
    timeout connect 500ms
    timeout server 1s
    server a 127.0.0.1:%d
""" % (root, "tune.sndbuf.backend 4096" if kind.startswith("noread") else "", port, root, srv.sockets[0].getsockname()[1], agent.port))
    proc = subprocess.Popen([binary, "-db", "-f", root + "/h.cfg"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    statuses = collections.Counter()

    def count():
        for line in proc.stdout:
            statuses[line.decode().strip()] += 1

    threading.Thread(target=count, daemon=True).start()
    try:
        await asyncio.sleep(0.5)
        done = [0, 0]
        until = time.time() + secs
        run_one = aborting if kind.startswith("abort") else client
        # Large messages fill what waits for an agent which reads nothing.
        more = [b"v" * 8000 if kind.startswith("noread") else b"b"] if run_one is client else []
        work = asyncio.gather(*[run_one(port, until, done, *more) for _ in range(clients)])
        await asyncio.sleep(secs / 3)
        early = rss(proc.pid)
        await asyncio.sleep(secs * 2 / 3 - 0.2)
        late = rss(proc.pid)
        await work
        # Long enough for every timeout.
        await asyncio.sleep(3)
        fds = len(os.listdir("/proc/%d/fd" % proc.pid))
        print("%-12s requests %d failed %d KiB %d -> %d (%+d) fds %d alive %s err %s" % (
            kind, done[0], done[1], early, late, late - early, fds, proc.poll() is None,
            dict(statuses.most_common(4))), flush=True)
    finally:
        proc.kill()
        proc.wait()
        agent.stop()
        srv.close()
        shutil.rmtree(root)


def main():
    binary = os.path.abspath(sys.argv[1])
    secs = float(os.environ.get("MEM_SECS", "15"))
    clients = int(os.environ.get("MEM_CLIENTS", "100"))
    threading.stack_size(128 * 1024)
    for kind in sys.argv[2:] or KINDS:
        asyncio.run(run(binary, kind, secs, clients))


if __name__ == "__main__":
    main()
