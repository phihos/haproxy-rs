#!/usr/bin/env python3
"""`idle-ping` under load: requests with pauses around the interval over pooled
HTTP/2 server connections on four threads, while HTTP/2 clients connect which
answer the pings, never answer them, and never read. Once per proxy:

    python3 -B idle_ping_load.py BINARY [SECONDS] [INTERVAL_MS]

The server behind is the reference. Prints the statuses the requests got, how
many of the clients were given up, and the proxy's memory and descriptors."""
import collections
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port, REF  # noqa: E402
from idle_ping import hello, request, ping, frame, settings, PING, SETTINGS, ACK  # noqa: E402

binary = sys.argv[1]
seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 15
interval = int(sys.argv[3]) if len(sys.argv) > 3 else 20
threading.stack_size(256 * 1024)
tmp = tempfile.mkdtemp(prefix="idlepingload")
fe, h2, origin = free_port(), free_port(), free_port()
common = "defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 1s\n"
with open(tmp + "/origin.cfg", "w") as f:
    f.write("global\n nbthread 2\n" + common +
            "frontend o\n bind 127.0.0.1:%d proto h2\n http-request return status 200\n" % origin)
with open(tmp + "/proxy.cfg", "w") as f:
    f.write("global\n nbthread 4\n" + common +
            "listen li\n bind 127.0.0.1:%d\n http-reuse always\n"
            " server s1 127.0.0.1:%d proto h2 idle-ping %dms\n"
            "listen h2\n bind 127.0.0.1:%d proto h2 idle-ping %dms\n http-request return status 200\n"
            % (fe, origin, interval, h2, interval))
server = subprocess.Popen([REF, "-db", "-f", tmp + "/origin.cfg"], stderr=subprocess.DEVNULL)
proxy = subprocess.Popen([binary, "-db", "-f", tmp + "/proxy.cfg"], stderr=subprocess.DEVNULL)
time.sleep(0.5)
statuses = collections.Counter()
clients = collections.Counter()
end = time.time() + seconds


def status():
    with open("/proc/%d/status" % proxy.pid) as f:
        rss = [l for l in f if l.startswith("VmRSS")][0].split()[1]
    return "rss %s kB, %d descriptors" % (rss, len(os.listdir("/proc/%d/fd" % proxy.pid)))


def requests(number):
    rng = random.Random(number)
    sock = None
    while time.time() < end:
        try:
            if sock is None:
                sock = socket.create_connection(("127.0.0.1", fe))
                sock.settimeout(10)
            sock.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            got = b""
            while b"\r\n\r\n" not in got:
                part = sock.recv(4096)
                if not part:
                    raise OSError("closed")
                got += part
            statuses[got[9:12].decode()] += 1
        except OSError as e:
            statuses[type(e).__name__ + " " + str(e)] += 1
            sock = None
        time.sleep(rng.choice([0, 0.5, 1, 1, 2, 3]) * rng.uniform(0.9, 1.1) * interval / 1000)


def h2client(number):
    rng = random.Random(1000 + number)
    while time.time() < end:
        kind = rng.choice(["answers", "silent", "deaf", "asks"])
        sock = socket.socket()
        try:
            if kind == "deaf":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            sock.connect(("127.0.0.1", h2))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(hello())
            sock.settimeout(0.01)
            limit = time.time() + rng.uniform(0.05, 1.5)
            buf, sid, closed = b"", 1, False
            while time.time() < min(limit, end):
                if kind == "deaf":
                    # Fills the proxy's output with what it has to answer.
                    sock.sendall(ping() * 200 + request(sid))
                    sid += 2
                    time.sleep(0.01)
                    continue
                if rng.random() < 0.1:
                    sock.sendall(request(sid))
                    sid += 2
                if kind == "asks" and rng.random() < 0.3:
                    sock.sendall(ping(ack=rng.random() < 0.5))
                try:
                    part = sock.recv(65536)
                except socket.timeout:
                    continue
                if not part:
                    closed = True
                    break
                buf += part
                while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
                    length = int.from_bytes(buf[:3], "big")
                    ft, flags, payload, buf = buf[3], buf[4], buf[9:9 + length], buf[9 + length:]
                    if ft == PING and not flags & ACK and kind != "silent":
                        sock.sendall(ping(payload, True))
                    elif ft == SETTINGS and not flags & ACK:
                        sock.sendall(settings(ack=True))
            clients[kind + (" closed by the proxy" if closed else " left")] += 1
        except OSError:
            clients[kind + " error"] += 1
        finally:
            sock.close()


print("before:", status())
threads = [threading.Thread(target=requests, args=(n,)) for n in range(32)]
threads += [threading.Thread(target=h2client, args=(n,)) for n in range(24)]
for t in threads:
    t.start()
time.sleep(seconds / 2)
print("half:  ", status())
for t in threads:
    t.join()
time.sleep(7)
print("after: ", status())
print("alive: ", proxy.poll() is None)
print("requests:", dict(statuses.most_common()))
print("h2 clients:", dict(sorted(clients.items())))
for p in (proxy, server):
    p.kill()
    p.wait()
for name in os.listdir(tmp):
    os.unlink(tmp + "/" + name)
os.rmdir(tmp)
