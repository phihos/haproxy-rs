#!/usr/bin/env python3
"""What a running haproxy does with a new process which asks `_getsocks` and then misbehaves.

  getsocks.py OLD NEW      OLD and NEW are binaries, each plays the old process

Prints the bytes and descriptors the asker got and what the old process said. Whether an asker which closes right
after the count is told of a failed send or of a missing answer is a race, in both.
"""
import array
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def run(binary, how, binds, level):
    with tempfile.TemporaryDirectory() as top:
        lines = "".join(f" bind unix@{top}/b{i}\n" for i in range(binds))
        with open(f"{top}/c.cfg", "w") as config:
            config.write(f"global\n stats socket {top}/s {level}\ndefaults\n mode http\n timeout client 1s\n"
                         f" timeout server 1s\n timeout connect 1s\nfrontend f\n{lines}")
        process = subprocess.Popen([binary, "-db", "-f", f"{top}/c.cfg"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        got = []
        try:
            for _ in range(200):
                if os.path.exists(f"{top}/s"):
                    break
                time.sleep(0.02)
            time.sleep(0.2)
            if how == "again":
                # Two askers, and between them the process is told to stop.
                early = socket.socket(socket.AF_UNIX)
                early.settimeout(3)
                early.connect(f"{top}/s")
                early.sendall(b"prompt\n")
                early.recv(99)
            asker = socket.socket(socket.AF_UNIX)
            asker.settimeout(3)
            asker.connect(f"{top}/s")
            asker.sendall(b"_getsocks\n")
            if how == "close":
                asker.close()
            elif how == "shut":
                asker.shutdown(socket.SHUT_RD)
                time.sleep(2.5)
            else:
                got.append(asker.recv(4))
                if how == "count-then-close":
                    asker.close()
                elif how == "again":
                    asker.recvmsg(1 << 16, socket.CMSG_SPACE(253 * 4))
                    asker.sendall(struct.pack("i", 0))
                    time.sleep(0.3)
                    process.send_signal(signal.SIGUSR1)
                    time.sleep(0.3)
                    early.sendall(b"_getsocks\n")
                    time.sleep(0.5)
                    got.append(early.recv(999))
                elif how == "never-ack":
                    time.sleep(2.5)
                    got.append(len(asker.recv(100000)))
                else:
                    while True:
                        data, ancillary, _, _ = asker.recvmsg(1 << 20, socket.CMSG_SPACE(253 * 4))
                        passed = array.array("i")
                        for part in ancillary:
                            passed.frombytes(part[2][: len(part[2]) // 4 * 4])
                        for descriptor in passed:
                            os.close(descriptor)
                        got.append((len(data), len(passed)))
                        if not data:
                            break
                        if how == "one-then-close":
                            asker.close()
                            break
                        asker.sendall(struct.pack("i", 0))
            time.sleep(1.5)
        except OSError as error:
            got.append(type(error).__name__)
        finally:
            process.kill()
            output = process.communicate()[0].decode()
    said = [line.split(": ", 1)[1] for line in output.splitlines()
            if ("WARN" in line or "ALERT" in line) and "root user" not in line]
    return got, said


ADMIN = "level admin expose-fd listeners"
CASES = [("close", 1, ADMIN), ("shut", 1, ADMIN), ("count-then-close", 1, ADMIN), ("never-ack", 1, ADMIN),
         ("count-then-close", 300, ADMIN), ("never-ack", 300, ADMIN), ("one-then-close", 300, ADMIN), ("all", 300, ADMIN), ("all", 1, "level admin"),
         ("again", 1, ADMIN)]


def main():
    differ = 0
    for how, binds, level in CASES:
        seen = [run(os.path.abspath(binary), how, binds, level) for binary in sys.argv[1:3]]
        same = seen[0] == seen[1]
        differ += not same
        print(how, binds, level.split()[-1], "same" if same else "DIFF", seen[0][0][:4], seen[0][1][:3])
        if not same:
            print("  ours", seen[1][0][:4], seen[1][1][:3])
    print("differ:", differ)
    sys.exit(differ != 0)


main()
