#!/usr/bin/env python3
"""What `-x` says of an old process which answers `_getsocks` wrongly, for the reference and for ours.

  old_process.py OLD NEW [NAME...]     OLD and NEW are binaries

A scripted old process stands on a UNIX socket. The new process is started on it with a configuration of one listener
and killed after a second and a half; exit status (`run` if it was still there) and output of both are compared.
"""
import array
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


def count(n):
    return struct.pack("i", n)


def fds(*kinds):
    made = []
    for kind in kinds:
        if kind == "pipe":
            made.append(os.pipe()[0])
        else:
            made.append(socket.socket().detach())
    return made


# name: the messages after the request, each (bytes, descriptor kinds); then the connection is closed, unless "hold".
CASES = {
    "closes-at-once": [],
    "says-nothing": ["hold"],
    "half-a-count": [(b"\1\0", ())],
    "no-sockets": [(count(0), ())],
    "count-then-closes": [(count(1), ())],
    "one-of-two": [(count(2), ()), (b"\0\0\0\0\0\0", ("socket",))],
    "too-many-descriptors": [(count(1), ()), (b"\0\0\0\0\0\0", ("socket", "socket"))],
    "more-data-than-announced": [(count(1), ()), (b"\0" * 4200, ()), "hold"],
    "not-a-socket": [(count(1), ()), (b"\0\0\0\0\0\0", ("pipe",))],
    "record-missing": [(count(2), ()), (b"\0\0\0\0\0\0", ("socket", "socket"))],
    "namespace-cut": [(count(1), ()), (b"\5ab", ("socket",))],
    "interface-length-missing": [(count(1), ()), (b"\0", ("socket",))],
    "interface-cut": [(count(1), ()), (b"\0\5ab", ("socket",))],
    "options-cut": [(count(1), ()), (b"\0\0", ("socket",))],
    "one-good-socket": [(count(1), ()), (b"\0\0\0\0\0\0", ("socket",))],
}


def old_process(listener, steps):
    peer, _ = listener.accept()
    peer.recv(100)
    try:
        for step in steps:
            if step == "hold":
                time.sleep(2)
                continue
            data, kinds = step
            time.sleep(0.05)
            ancillary = []
            if kinds:
                ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds(*kinds)))]
            peer.sendmsg([data], ancillary)
    except OSError:
        pass
    time.sleep(0.2)
    peer.close()


def observe(binary, top, address, steps):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with open(f"{top}/c.cfg", "w") as config:
        config.write("global\n maxconn 10\ndefaults\n mode http\n timeout client 1s\n timeout server 1s\n"
                     f" timeout connect 1s\nfrontend f\n bind 127.0.0.1:{port}\n")
    with socket.socket(socket.AF_UNIX) as listener:
        if steps is not None:
            if os.path.exists(address):
                os.unlink(address)
            listener.bind(address)
            listener.listen()
            threading.Thread(target=old_process, args=(listener, steps), daemon=True).start()
        process = subprocess.Popen([binary, "-db", "-x", address, "-f", f"{top}/c.cfg"],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            output, _ = process.communicate(timeout=1.8)
            status = process.returncode
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
            status = "run"
    output = output.replace(binary.encode(), b"HAPROXY")
    output = re.sub(rb"\(\d+\)|(?<=transfer the fd )\d+", b"(N)", output)
    return status, [line for line in output.decode(errors="replace").splitlines() if "root user" not in line]


def main():
    old, new, *names = sys.argv[1:]
    differ = 0
    with tempfile.TemporaryDirectory() as top:
        cases = {name: (f"{top}/old.sock", steps) for name, steps in CASES.items()}
        cases["sockpair-not-there"] = ("sockpair@99", None)
        for name, (address, steps) in cases.items():
            if names and name not in names:
                continue
            seen = [observe(os.path.abspath(binary), top, address, steps) for binary in (old, new)]
            same = seen[0] == seen[1]
            differ += not same
            print(name, "same" if same else "DIFF", seen[0][0], *[l.split(": ", 1)[-1][:90] for l in seen[0][1] if "ALERT" in l or "WARN" in l][:2], sep="  ")
            if not same:
                print(" ref ", seen[0], "\n ours", seen[1])
    print("differ:", differ)
    sys.exit(differ != 0)


main()
