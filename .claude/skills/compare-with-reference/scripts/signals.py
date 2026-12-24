#!/usr/bin/env python3
"""What `-sf`/`-st` send to old processes, for the reference and for ours, when the new one cannot bind.

  signals.py CONFIG [ARGS...]

A recorder stands in for the old process, and 127.0.0.1:18222 is taken, so a CONFIG that binds it fails.
Prints exit status, the signals as [number, repetitions] and the output of each side.
"""
import re
import signal
import socket
import subprocess
import sys
import time

from compare import ROOT, reference

RECORDER = """
import signal, sys
def note(n, frame): print(n, end=' ', flush=True)
for s in (signal.SIGTTOU, signal.SIGTTIN, signal.SIGUSR1, signal.SIGTERM): signal.signal(s, note)
print('up', flush=True)
while True: signal.pause()
"""


def observe(exe, config, args):
    with socket.socket() as taken:
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", 18222))
        taken.listen()
        old = subprocess.Popen([sys.executable, "-I", "-c", RECORDER], stdout=subprocess.PIPE)
        old.stdout.readline()
        try:
            p = subprocess.run([str(exe), "-f", config, "-sf", str(old.pid), *args], capture_output=True, timeout=5)
            status, output = p.returncode, p.stderr + p.stdout
        except subprocess.TimeoutExpired as e:
            status, output = "running", e.stderr or b""
        time.sleep(0.2)
        old.kill()
        counted = []
        for number in old.stdout.read().decode().split():
            if counted and counted[-1][0] == number:
                counted[-1][1] += 1
            else:
                counted.append([number, 1])
    output = re.sub(r"\(\d+\)|Process \d+", "P", output.decode()).replace(str(exe), "BIN")
    return status, counted, output


def main():
    config, args = sys.argv[1], sys.argv[2:]
    ref, ours = (observe(exe, config, args) for exe in (reference(), ROOT / "target/debug/haproxy"))
    print("SAME" if ref == ours else "DIFF", ref)
    if ref != ours:
        print("ours", ours)


if __name__ == "__main__":
    main()
