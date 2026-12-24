#!/usr/bin/env python3
"""Ad hoc questions to the reference: starts each binary given with your own
configuration and sends each command on a connection of its own.

    python3 -B ask.py <config> <haproxy> [<haproxy>...] -- <command>...

In the configuration and the commands `{dir}` is a fresh directory holding a
copy of the files next to the configuration; the admin socket must be
`{dir}/s.sock`. In a command `\\n` is a line feed, so a payload is
'add map x <<\\nk v\\n'. Give the two haproxy different TCP ports, or none."""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def send(path, text):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(8)
    s.connect(path)
    s.sendall(text)
    s.shutdown(socket.SHUT_WR)
    out = b""
    while more := s.recv(65536):
        out += more
    return out.decode("latin1")


def main():
    args = sys.argv[1:]
    if "--" not in args:
        sys.exit(__doc__)
    at = args.index("--")
    config, binaries, commands = args[0], args[1:at], args[at + 1 :]
    for binary in binaries:
        with tempfile.TemporaryDirectory() as d:
            for name in os.listdir(os.path.dirname(os.path.abspath(config))):
                source = os.path.join(os.path.dirname(os.path.abspath(config)), name)
                if os.path.isfile(source):
                    shutil.copy(source, d)
            with open(config) as f, open(d + "/ask.cfg", "w") as out:
                out.write(f.read().replace("{dir}", d))
            server = subprocess.Popen([os.path.abspath(binary), "-db", "-f", d + "/ask.cfg"])
            try:
                for _ in range(250):
                    if os.path.exists(d + "/s.sock") or server.poll() is not None:
                        break
                    time.sleep(0.02)
                time.sleep(0.1)
                print(f"===== {binary}")
                for command in commands:
                    text = command.replace("\\n", "\n").replace("{dir}", d) + "\n"
                    print(f">>> {command}")
                    print(send(d + "/s.sock", text.encode("latin1")).replace(d, "{dir}"), end="")
            finally:
                server.terminate()
                server.wait()


main()
