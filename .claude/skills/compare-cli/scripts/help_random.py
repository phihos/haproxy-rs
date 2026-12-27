#!/usr/bin/env python3
"""Unknown and incomplete commands, on a stats socket and a master CLI: which
commands each haproxy proposes, and in which order.

    python3 -B help_random.py <reference haproxy> <ours> <seed> [cases]
"""

import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

ORDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../crates/hap-proxy/src/cli/order.rs")
# What would change or stall the processes if the line happened to run.
RUNS = r"(shutdown|disable|debug dev|reload|hard-reload|_getsocks|wait|trace|httpclient|prompt|@|help @|quit|_)"


def cases(seed, count):
    rnd = random.Random(seed)
    text = open(ORDER).read().split("const REGISTERED", 1)[1].split("];", 1)[0]
    names = [n.split() for n in re.findall(r'"([^"]*)"', text)]
    words = sorted({w for n in names for w in n}) + ["virt@ins", "/a", "b", "x", "#0", "bk/s", "help"]

    def typo(word):
        word = list(word)
        for _ in range(rnd.randint(1, 2)):
            i, op = rnd.randrange(len(word)), rnd.randrange(3)
            if op == 0 and len(word) > 1:
                del word[i]
            elif op == 1:
                word.insert(i, rnd.choice("abcdefgstu-"))
            else:
                word[i] = rnd.choice("abcdefgstu-")
        return "".join(word)

    made = []
    while len(made) < count:
        name = rnd.choice(names)
        line = name[: rnd.randrange(len(name) + 1)]
        for _ in range(rnd.randrange(4)):
            word = rnd.choice(words)
            line.append(typo(word) if rnd.random() < 0.4 else word)
        if rnd.random() < 0.15:
            line = ["help"] + line
        line = " ".join(line) or typo(rnd.choice(words))
        where = rnd.choice("ssm")
        level = rnd.choice(["", "", "expert-mode on; ", "experimental-mode on; ", "user; ", "operator; "])
        if not re.match(RUNS, line):
            made.append((where, level + line))
    return made


def run(binary, lines):
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/c.cfg", "w") as f:
            f.write(f"global\n stats socket {d}/s.sock level admin\ndefaults\n mode http\n timeout client 5s\n"
                    f" timeout server 5s\n timeout connect 5s\nfrontend f\n bind unix@{d}/f.sock\n")
        server = subprocess.Popen([os.path.abspath(binary), "-W", "-db", "-S", f"unix@{d}/m.sock", "-f", d + "/c.cfg"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
        try:
            for _ in range(250):
                if os.path.exists(d + "/s.sock") and os.path.exists(d + "/m.sock"):
                    break
                time.sleep(0.02)
            time.sleep(0.4)
            answers = []
            for where, line in lines:
                out = b""
                try:
                    s = socket.socket(socket.AF_UNIX)
                    s.settimeout(1)
                    s.connect(f"{d}/{where}.sock")
                    s.sendall(line.encode() + b"\n")
                    s.shutdown(socket.SHUT_WR)
                    while more := s.recv(65536):
                        out += more
                except OSError:
                    out = b"(no answer)"
                # Only what proposes commands is compared.
                usage = out.startswith((b"Unknown command", b"The following"))
                answers.append(out if usage else b"")
            return answers
        finally:
            server.terminate()
            server.wait()


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    lines = cases(int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 800)
    with ThreadPoolExecutor(2) as pool:
        ref, ours = pool.map(lambda b: run(b, lines), sys.argv[1:3])
    # A command of the reference which ours lacks is not proposed by ours.
    differ = [i for i in range(len(lines)) if ref[i] and ref[i] != ours[i]]
    print(f"{len(differ)} of {sum(map(bool, ref))} proposals differ")
    for i in differ[:5]:
        print(f"--- {lines[i]}\nref  {ref[i]!r}\nours {ours[i]!r}")


main()
