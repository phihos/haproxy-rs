#!/usr/bin/env python3
"""What `tune.streams-elasticity` offers a new HTTP/2 client while connections
which were dialled out and turned round (`bind rhttp@`) are open:

    python3 -B rhttp_elasticity.py BINARY     # once per proxy"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402
from idle_ping import hello, settings  # noqa: E402

binary = sys.argv[1]
for nbconn in (0, 1, 4):
    gateway = socket.create_server(("127.0.0.1", 0))
    fe = free_port()
    keep = []

    def accept():
        while True:
            try:
                sock, _ = gateway.accept()
            except OSError:
                return
            keep.append(sock)
            sock.recv(100)
            sock.sendall(settings() + settings(ack=True))

    threading.Thread(target=accept, daemon=True).start()
    reverse = ("backend be\n server gw 127.0.0.1:%d proto h2\nfrontend r\n bind rhttp@be/gw nbconn %d\n"
               % (gateway.getsockname()[1], nbconn)) if nbconn else ""
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write("global\n expose-experimental-directives\n nbthread 1\n maxconn 100\n"
                " tune.streams-elasticity 300\ndefaults\n mode http\n timeout client 5s\n"
                " timeout server 5s\n timeout connect 1s\n"
                "frontend f\n bind 127.0.0.1:%d proto h2\n" % fe + reverse)
    proxy = subprocess.Popen([binary, "-db", "-f", f.name], stderr=subprocess.DEVNULL)
    time.sleep(2.5)
    offered = []
    for _ in range(4):
        sock = socket.create_connection(("127.0.0.1", fe))
        sock.sendall(hello())
        got = sock.recv(100)
        body = got[9:9 + int.from_bytes(got[:3], "big")]
        offered.append(dict((int.from_bytes(body[i:i + 2], "big"), int.from_bytes(body[i + 2:i + 6], "big"))
                            for i in range(0, len(body), 6)).get(3))
        keep.append(sock)
    print("nbconn %d: MAX_CONCURRENT_STREAMS %s" % (nbconn, offered))
    proxy.kill()
    proxy.wait()
    gateway.close()
    os.unlink(f.name)
