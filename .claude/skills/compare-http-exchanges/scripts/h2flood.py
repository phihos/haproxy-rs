#!/usr/bin/env python3
"""The HTTP/2 floods against one proxy: what it takes of them, what it
answers, and what it costs in memory and CPU time.

    python3 -B h2flood.py BINARY [name...]      once per proxy; read side by side

FLOOD_SECONDS (4) is the time each runs. One thread; the server answers a
300000 byte body.
"""
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import *  # noqa: E402,F403
from exchange import free_port  # noqa: E402

BIG = b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n" + b"x" * 300000
SECONDS = float(os.environ.get("FLOOD_SECONDS", "4"))


def server():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1024)

    def handle(conn):
        try:
            while conn.recv(65536):
                conn.sendall(BIG)
        except OSError:
            pass
        conn.close()

    def accept():
        while True:
            conn = sock.accept()[0]
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return sock.getsockname()[1]


def sid(n):
    return 2 * n + 1


def post(s):
    return headers(s, method="POST", es=False)


# name: (what is sent first, the n-th piece sent over and over, whether to read)
FLOODS = {
    "rapid-reset": (b"", lambda n: headers(sid(n)) + rst(sid(n)), True),
    "reset-after": (b"", lambda n: headers(sid(n)), True),
    "continuation": (frame(HEADERS, ES, 1, block()), lambda n: frame(CONT, 0, 1, b""), True),
    "settings": (b"", lambda n: settings(), True),
    "settings-unread": (b"", lambda n: settings(), False),
    "ping": (b"", lambda n: ping(), True),
    "ping-unread": (b"", lambda n: ping(), False),
    "empty-data": (post(1), lambda n: data(1, b""), True),
    "empty-headers": (b"", lambda n: frame(HEADERS, ES | EH, sid(n), b"\x82"), True),
    "window-zero": (settings((4, 0)), lambda n: headers(sid(n)) if n < 100 else b"", True),
    "slow-reader": (settings((4, 1 << 30)) + wu(0, 1 << 30), lambda n: headers(sid(n)) if n < 100 else b"", False),
    "tiny-window-updates": (settings((4, 0)) + headers(1), lambda n: wu(1, 1), True),
    "priority": (b"", lambda n: frame(PRIORITY, 0, 1, b"\0\0\0\0\0"), True),
    "unknown": (b"", lambda n: frame(99, 0, 0, b""), True),
    "over-limit": (b"".join(post(sid(n)) for n in range(100)), lambda n: post(sid(100 + n)), True),
    "data-unread-by-proxy": (settings() + post(1), lambda n: data(1, b"a" * 16000), True),
}


def usage(pid):
    with open("/proc/%d/status" % pid) as f:
        rss = int(f.read().split("VmRSS:")[1].split()[0])
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return rss, (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def run(binary, name, sp):
    first, piece, reads = FLOODS[name]
    fe = free_port()
    config = ("global\n    nbthread 1\n    log stdout format raw daemon\ndefaults\n    mode http\n    log global\n"
              "    option httplog\n    timeout client 30s\n    timeout server 30s\n    timeout connect 5s\n"
              "listen li\n    bind 127.0.0.1:%d proto h2\n    server s1 127.0.0.1:%d\n" % (fe, sp))
    if name == "data-unread-by-proxy":
        config = config.replace("    server s1", "    option http-buffer-request\n    server s1")
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f, tempfile.TemporaryFile() as log:
        f.write(config)
        f.flush()
        proxy = subprocess.Popen([binary, "-db", "-f", f.name], stdout=log, stderr=log)
        time.sleep(0.4)
        rss0, cpu0 = usage(proxy.pid)
        conn = socket.create_connection(("127.0.0.1", fe))
        conn.setblocking(False)
        pending, n, sent, got, peak = PREFACE + settings() + first, 0, 0, b"", rss0
        kinds = {}
        closed, start, last = None, time.time(), 0.0
        while time.time() - start < SECONDS and closed is None:
            while len(pending) < 65536:
                p = piece(n)
                if not p:
                    break
                n += 1
                pending += p
            r, w, _ = select.select([conn] if reads else [], [conn] if pending else [], [], 0.05)
            try:
                if r:
                    part = conn.recv(1 << 20)
                    if not part:
                        closed = "eof"
                    got += part
                    while len(got) >= 9 and len(got) >= 9 + int.from_bytes(got[:3], "big"):
                        size = int.from_bytes(got[:3], "big")
                        key = NAMES[got[3]] if got[3] < len(NAMES) else got[3]
                        if key == "GOAWAY":
                            key += " " + got[9 + 4:9 + 8].hex()
                        kinds[key] = kinds.get(key, 0) + 1
                        got = got[9 + size:]
                if w:
                    k = conn.send(pending[:65536])
                    sent += k
                    pending = pending[k:]
            except OSError as e:
                closed = type(e).__name__
            if time.time() - last > 0.1:
                last = time.time()
                peak = max(peak, usage(proxy.pid)[0])
        took = time.time() - start
        rss, cpu = usage(proxy.pid)
        conn.close()
        time.sleep(0.3)
        alive = proxy.poll() is None
        proxy.terminate()
        proxy.wait()
        log.seek(0)
        lines = [x for x in log.read().split(b"\n") if b"HTTP/2.0" in x or b"<BADREQ>" in x]
    print("%-22s %s in %.1fs, took %d kB, rss %d kB (peak %d), cpu %.2fs, frames %s, logged %d%s"
          % (name, closed or "open", took, sent // 1024, max(rss - rss0, 0), peak - rss0, cpu - cpu0,
             kinds, len(lines), "" if alive else ", DIED"))


def main():
    sp = server()
    for name in sys.argv[2:] or FLOODS:
        run(sys.argv[1], name, sp)
    sys.stdout.flush()
    os._exit(0)


main()
