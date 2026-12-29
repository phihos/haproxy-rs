#!/usr/bin/env python3
"""VmRSS of a `mode haterm` proxy under peers which do not take their answer, one way of ending after another.

    python3 -B haterm_memory.py HAPROXY [h1|h2] [CONNECTIONS]

`held`: all connections ask for 1 MB and read nothing. `timeout`: after `timeout client` (2 s; C's HTTP/2 mux keeps
such a stream). `reset`, `close`: the clients go. Then 15 seconds of one client doing each. Run the reference and
ours side by side and compare the growth over `idle`.

`DHAT=FILE` runs the proxy under dhat, holds the connections once and ends: `dhat_live.py FILE CONNECTIONS`
says what each holds (500 are enough).
"""
import os
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port, REF  # noqa: E402
from h2frames import PREFACE, settings, headers  # noqa: E402

resource.setrlimit(resource.RLIMIT_DATA, (2 << 30, 2 << 30))
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))


def rss(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS"):
            return int(line.split()[1]) // 1024


def behind(port, proto):
    """`PROXY=1`: an ordinary proxy before a haterm server (the reference's), to tell what is haterm's own."""
    origin = free_port()
    f = tempfile.NamedTemporaryFile("w", suffix=".cfg")
    f.write("defaults\n  mode haterm\n  timeout client 60s\nfrontend o\n  bind 127.0.0.1:%d\n" % origin)
    f.flush()
    proc = subprocess.Popen([REF, "-db", "-q", "-f", f.name])
    text = ("defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 2s\nfrontend f\n"
            "  bind 127.0.0.1:%d%s\n  default_backend b\nbackend b\n  server s 127.0.0.1:%d\n" % (port, proto, origin))
    return proc, f, text


def main():
    binary, proto = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "h1"
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
    port = free_port()
    bind = " proto h2" if proto == "h2" else ""
    text = "defaults\n  mode haterm\n  timeout client 2s\nfrontend f\n  bind 127.0.0.1:%d%s\n" % (port, bind)
    origin = None
    if os.environ.get("PROXY"):
        origin, kept, text = behind(port, bind)
    if os.environ.get("DHAT"):
        # Held long enough to be looked at under valgrind.
        text = text.replace(" 2s\n", " 60s\n")
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f:
        # Without `chroot /` dhat cannot write its file at the end.
        chroot = "  chroot /\n" if os.environ.get("DHAT") else ""
        f.write("global\n" + chroot + "  nbthread 2\n  maxconn %d\n" % (2 * count + 100) + text)
        f.flush()
        under = []
        if dhat := os.environ.get("DHAT"):
            under = ["valgrind", "--tool=dhat", "--num-callers=40", "--dhat-out-file=" + os.path.abspath(dhat)]
        proc = subprocess.Popen(under + [binary, "-db", "-q", "-f", f.name])

        def ask():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.connect(("127.0.0.1", port))
            if proto == "h1":
                s.sendall(b"GET /?s=1m HTTP/1.1\r\n\r\n")
            else:
                s.sendall(PREFACE + settings() + headers(1, method="GET", path="/?s=1m"))
            return s

        def reset(s):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()

        def report(what):
            print("%-10s %5d MB" % (what, rss(proc.pid)), flush=True)

        try:
            time.sleep(0.5)
            if under:
                # Under valgrind the start takes long.
                for _ in range(1000):
                    with socket.socket() as probe:
                        if probe.connect_ex(("127.0.0.1", port)) == 0:
                            break
                    time.sleep(0.1)
                held = [ask() for _ in range(count)]
                time.sleep(8)
                proc.terminate()
                proc.wait()
                return
            report("idle")
            for how, end in (("reset", reset), ("close", socket.socket.close)):
                held = [ask() for _ in range(count)]
                time.sleep(1)
                report("held")
                if how == "reset":
                    time.sleep(3)
                    report("timeout")
                for s in held:
                    end(s)
                time.sleep(3)
                report("after " + how)
            for how in ("reset", "close", "stay"):
                until, n, kept = time.time() + 5, 0, []
                while time.time() < until:
                    s = ask()
                    n += 1
                    if how == "reset":
                        reset(s)
                    elif how == "close":
                        s.close()
                    else:
                        kept.append(s)
                        if len(kept) > 200:
                            kept.pop(0).close()
                time.sleep(3)
                report("each " + how)
                for s in kept:
                    s.close()
        finally:
            proc.kill()
            proc.wait()
            if origin:
                origin.kill()
                origin.wait()


if __name__ == "__main__":
    main()
