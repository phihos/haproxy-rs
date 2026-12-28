#!/usr/bin/env python3
"""The system calls of single requests through one proxy (nbthread 1), as strace sees them, with times.

    onereq.py BINARY keep|log|ret|close

Three requests go first, then N (default 2) are traced: what lies between a request's arrival and its departure (polls,
epoll_wait, wake-ups, clocks) stands in order. icount.py counts the same without the order. The origin is the reference."""
import os, signal, socket, subprocess, sys, tempfile, time

REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main(binary, mode):
    with tempfile.TemporaryDirectory(prefix="onereq-") as d:
        fe, be = free_port(), free_port()
        head = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 300s\n  timeout server 300s\n  timeout connect 5s\n"
        reply = "  http-request return status 200 content-type text/plain string " + "x" * 100 + "\n"
        with open(d + "/o.cfg", "w") as f:
            f.write(head + "frontend o\n  bind 127.0.0.1:%d\n%s" % (be, reply))
        log = "  log 127.0.0.1:9 local0\n  option httplog\n" if mode == "log" else ""
        body = reply if mode == "ret" else "  default_backend b\nbackend b\n  server s 127.0.0.1:%d\n" % be
        with open(d + "/c.cfg", "w") as f:
            f.write(head + "frontend fe\n  bind 127.0.0.1:%d\n%s%s" % (fe, log, body))
        quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        origin = subprocess.Popen([REF, "-db", "-f", d + "/o.cfg"], **quiet)
        proxy = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], **quiet)
        try:
            time.sleep(0.5)

            def exchange(sock, extra):
                sock.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n" + extra + b"\r\n")
                got = sock.recv(4096)
                assert b" 200 " in got[:20], got

            kept = None if mode == "close" else socket.create_connection(("127.0.0.1", fe))

            def request():
                if kept:
                    return exchange(kept, b"")
                with socket.create_connection(("127.0.0.1", fe)) as sock:
                    exchange(sock, b"connection: close\r\n")
                    while sock.recv(4096):
                        pass

            for _ in range(3):
                request()
                time.sleep(0.05)
            trace = subprocess.Popen(["strace", "-f", "-tt", "-s", "24", "-p", str(proxy.pid), "-o", d + "/trace"], stderr=subprocess.DEVNULL)
            time.sleep(0.6)
            for _ in range(int(os.environ.get("N", "2"))):
                request()
                time.sleep(0.1)
            trace.send_signal(signal.SIGINT)
            trace.wait()
            with open(d + "/trace") as f:
                for line in f:
                    print(line.rstrip()[:150])
        finally:
            proxy.kill()
            origin.kill()
            proxy.wait()
            origin.wait()


main(sys.argv[1], sys.argv[2])
