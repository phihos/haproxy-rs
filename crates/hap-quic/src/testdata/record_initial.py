#!/usr/bin/env python3
"""Records `initial.txt`: the first datagram the reference sends to a QUIC
server, its parameters those of `tune.quic.be.*` without any such line.

    record_initial.py REFERENCE_HAPROXY
"""

import os
import socket
import subprocess
import sys
import tempfile
import time

CFG = """global
    expose-experimental-directives
defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 1s
frontend f
    bind 127.0.0.1:{front}
    default_backend b
backend b
    server s quic4@127.0.0.1:{back} ssl verify none alpn h3 sni str(example.org)
"""


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(5)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    front = probe.getsockname()[1]
    probe.close()
    with tempfile.TemporaryDirectory() as tmp:
        cfg = os.path.join(tmp, "cfg")
        with open(cfg, "w") as f:
            f.write(CFG.format(front=front, back=server.getsockname()[1]))
        haproxy = subprocess.Popen([sys.argv[1], "-f", cfg, "-db"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1)
            client = socket.create_connection(("127.0.0.1", front))
            client.send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            datagram = server.recv(4000)
        finally:
            haproxy.kill()
    with open(os.path.join(os.path.dirname(__file__), "initial.txt"), "w") as f:
        f.write(datagram.hex() + "\n")


if __name__ == "__main__":
    main()
