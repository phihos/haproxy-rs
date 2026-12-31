#!/usr/bin/env python3
"""How soon after a start the first health check is given up: from the server's accept to the proxy's end of the
connection, with `timeout check 1ms` and a server which says nothing. The binaries take turns.

    first_check.py STARTS LOAD NAME=BINARY...

LOAD busy processes run beside it. A VTest server which answers at once fails to when the proxy is quicker, so look at
the lower percentiles: what the proxy does while it starts shows there, and not in a check of a later turn.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

starts, load = int(sys.argv[1]), int(sys.argv[2])
server = socket.create_server(("127.0.0.1", 0), backlog=512)
server.settimeout(3)
port = server.getsockname()[1]
probe = socket.create_server(("127.0.0.1", 0))
front = probe.getsockname()[1]
probe.close()
cfg = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False)
cfg.write(f"""defaults
  mode tcp
  timeout connect 5s
  timeout check 1ms
  timeout server 1ms
  timeout client 1s
frontend f
  bind 127.0.0.1:{front}
backend b
  option tcp-check
  tcp-check connect
  tcp-check expect string valid
  server s 127.0.0.1:{port} check inter 5s
""")
cfg.close()


def one(binary):
    proxy = subprocess.Popen([binary, "-db", "-f", cfg.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        connection, _ = server.accept()
        accepted = time.perf_counter()
        connection.settimeout(1)
        try:
            connection.recv(1)
        except OSError:
            pass
        ended = time.perf_counter()
        connection.close()
        return (ended - accepted) * 1e3
    finally:
        proxy.kill()
        proxy.wait()


busy = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(load)]
taken = {}
try:
    for _ in range(starts):
        for argument in sys.argv[3:]:
            name, binary = argument.split("=", 1)
            try:
                taken.setdefault(name, []).append(one(binary))
            except OSError:
                pass
finally:
    for process in busy:
        process.kill()
    os.unlink(cfg.name)
for name, values in taken.items():
    values.sort()
    print(f"{name:8}", len(values), *(f"p{p} {values[len(values) * p // 100]:.2f}" for p in (2, 10, 50, 90, 98)))
