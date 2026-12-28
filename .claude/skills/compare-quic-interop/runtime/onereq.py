#!/usr/bin/env python3
"""The system calls of single HTTP/3 requests through BIN's QUIC listener (nbthread 1), with times.

    onereq.py BINARY ret|proxy      N=requests (3), SIZE=bytes of the body, BASE moves the ports
The client is the reference. Trace the reference as BINARY too and compare the two orders of recvmsg, sendmsg and epoll_wait."""
import os, sys, time, socket, subprocess, signal, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("W", tempfile.mkdtemp(prefix="quic-onereq-"))
sys.path.insert(0, HERE)
from common import W, REF, client_cfg, start, wait_port
binary, mode = os.path.abspath(sys.argv[1]), sys.argv[2]
B = int(os.environ.get("BASE", "26700"))
QUIC, FRONT, ORIGIN = B, B + 1, B + 2
head = "global\n  limited-quic\n  nbthread 1\ndefaults\n  mode http\n  timeout client 300s\n  timeout server 300s\n  timeout connect 5s\n"
reply = "  http-request return status 200 content-type text/plain string " + "x" * int(os.environ.get("SIZE", "100")) + "\n"
if mode == "proxy": body = "  default_backend o\nbackend o\n  server o 127.0.0.1:%d\n" % ORIGIN
else: body = reply
procs = [start(REF, head + "frontend o\n  bind 127.0.0.1:%d\n%s" % (ORIGIN, reply), "o"),
         start(binary, head + "frontend f\n  bind quic4@127.0.0.1:%d ssl crt %s/s.pem alpn h3\n%s" % (QUIC, W, body), "t")]
time.sleep(0.3)
procs.append(start(REF, client_cfg(FRONT, QUIC).replace("  log stdout format raw local0\n  option httplog\n", ""), "cli"))
try:
    wait_port(FRONT); time.sleep(0.3)
    s = socket.create_connection(("127.0.0.1", FRONT)); s.settimeout(10)
    def req():
        s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        got = b""
        while got.count(b"x") < int(os.environ.get("SIZE", "100")):
            b = s.recv(65536); assert b; got += b
    for _ in range(20): req(); time.sleep(0.02)
    time.sleep(0.5)
    tr = subprocess.Popen(["strace", "-f", "-ttt", "-s", "0", "-p", str(procs[1].pid), "-o", W + "/trace"], stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    n = int(os.environ.get("N", "3"))
    for _ in range(n):
        print("REQ", time.time()); req(); time.sleep(0.3)
    tr.send_signal(signal.SIGINT); tr.wait()
    print(open(W + "/trace").read())
finally:
    for p in procs: p.kill(); p.wait()
