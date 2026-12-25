#!/usr/bin/env python3
"""A new process takes the ports of a running one (`-sf`), with `noreuseport` so that the old one has to pause.

  takeover.py OLD NEW [--fail]     OLD and NEW are binaries

Clients of the old process stay through the change: one idle, one inside a request, one that sends its next
request afterwards. With --fail the new process cannot bind one of its ports, so the old one has to resume.
Prints what the clients, a probe and both processes see; run it with the same binary twice and compare.
"""
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

PORT, TAKEN, SERVER = 18931, 18932, 18933


def server():
    listener = socket.create_server(("127.0.0.1", SERVER), backlog=64)

    def serve(c):
        try:
            while data := c.recv(4096):
                time.sleep(1.0 if b"/slow" in data else 0)
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        except OSError:
            pass  # a process that ends resets what it still holds

    def accept():
        while True:
            threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def config(directory, name, extra=""):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write(f"""global
  noreuseport
defaults
  mode http
  timeout client 4s
  timeout server 4s
  timeout connect 4s
frontend {name}
  bind 127.0.0.1:{PORT}
  default_backend be
{extra}
backend be
  server s 127.0.0.1:{SERVER}
""")
    return path


def answer(c):
    try:
        data = c.recv(4096)
    except OSError as e:
        return type(e).__name__
    if not data:
        return "closed"
    return data.split(b"\r\n")[0].decode() + (" close" if b"connection: close" in data else "")


def client(path=b"/"):
    c = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    c.sendall(b"GET " + path + b" HTTP/1.1\r\nhost: a\r\n\r\n")
    return c


def output(process):
    text = re.sub(r"/tmp/[^/]+/", "", process.stderr.read().decode())
    text = re.sub(r"\(\d+\)|\[\d+/\d+\]", "P", text)
    keep = [l for l in text.splitlines() if not re.search("root user|path to|version is|maxconn to", l)]
    return "\n    ".join(keep)


def main():
    old_exe, new_exe = sys.argv[1], sys.argv[2]
    fail = "--fail" in sys.argv
    server()
    with tempfile.TemporaryDirectory() as directory, socket.create_server(("127.0.0.1", TAKEN)):
        def start(exe, path, *args):
            return subprocess.Popen([exe, "-db", "-f", path, *args], stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)

        old = start(old_exe, config(directory, "old"))
        processes = [old]
        try:
            time.sleep(0.4)
            idle, later, busy = client(), client(), client(b"/slow")
            answer(idle), answer(later)
            extra = f"  bind 127.0.0.1:{TAKEN}" if fail else ""
            new = start(new_exe, config(directory, "new", extra), "-sf", str(old.pid))
            processes.append(new)
            time.sleep(0.7)
            print("new process:", "running" if new.poll() is None else f"exit {new.returncode}")
            later.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
            print("later request:", answer(later))
            print("probe:", answer(client()))
            print("busy:", answer(busy))
            idle.settimeout(0.3)
            print("idle:", answer(idle))
            time.sleep(1.0)
            print("old process:", "running" if old.poll() is None else f"exit {old.returncode}")
        finally:
            for p in processes:
                p.kill()
            for name, p in zip(("old", "new"), processes):
                p.wait()
                print(f"{name} said:\n    {output(p)}")


if __name__ == "__main__":
    main()
