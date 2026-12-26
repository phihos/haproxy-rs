#!/usr/bin/env python3
"""Compare what reference and ours say when only the way of starting them provokes it, which a case file cannot.

    python3 -B .claude/skills/compare-with-reference/scripts/launch.py <reference binary> <our binary>

Environment entries which execve() takes and no shell makes, a user without privileges (needs root and setpriv), and a
start without -W. Add a case here for a message of that kind, and name this script in port/unreachable-messages.toml.
"""
import ctypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROXY = "listen l\n mode http\n bind 127.0.0.1:8000\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n"
NOBODY = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]

# name, global lines, command line, environment (None: ours), as nobody
CASES = [
    ("environ-no-equals", "resetenv PATH", ["-c"], [b"PATH=/bin", b"NOEQUALS"], False),
    ("environ-no-name", "resetenv", ["-c"], [b"=x"], False),
    ("environ-empty", "resetenv", ["-c"], [b"", b"A=1"], False),
    ("environ-equals-only", "resetenv PATH", ["-c"], [b"PATH=/bin", b"=", b"B=2"], False),
    ("renice", "tune.renice.startup -5", ["-c"], None, True),
    ("chroot-denied", "chroot @DIR@/locked/x", ["-c", "-dD", "-dq"], None, True),
    ("master-worker-without-W", "master-worker no-exit-on-failure", [], None, False),
]


def launch(argv, cwd, environment):
    """(status, output). `execve()` itself, for entries subprocess cannot express."""
    if environment is None:
        done = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        return done.returncode, done.stdout
    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        os.chdir(cwd)
        os.dup2(write, 1)
        os.dup2(write, 2)
        os.close(read)
        words = (ctypes.c_char_p * (len(argv) + 1))(*[a.encode() for a in argv], None)
        entries = (ctypes.c_char_p * (len(environment) + 1))(*environment, None)
        ctypes.CDLL(None).execve(argv[0].encode(), words, entries)
        os._exit(99)
    os.close(write)
    output = b""
    while chunk := os.read(read, 65536):
        output += chunk
    os.close(read)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), output


def main():
    # Not below a home or a session directory: nobody has to reach it.
    top = Path(tempfile.mkdtemp(prefix="haproxy-launch."))
    differ = 0
    try:
        top.chmod(0o755)
        (top / "locked").mkdir(mode=0o700)
        binaries = {}
        for side, source in zip(("ref", "ours"), sys.argv[1:3]):
            (top / side).mkdir()
            binaries[side] = top / side / "haproxy"
            shutil.copy(source, binaries[side])
            subprocess.run(["strip", binaries[side]], check=True)
        for name, lines, args, environment, nobody in CASES:
            (top / "case.cfg").write_text(f"global\n {lines}\n{PROXY}".replace("@DIR@", str(top)))
            seen = []
            for side, binary in binaries.items():
                argv = [*(NOBODY if nobody else []), str(binary), *args, "-f", "case.cfg"]
                if environment is not None:
                    argv = [str(binary), *args, "-f", "case.cfg"]
                status, output = launch(argv, top, environment)
                output = output.replace(str(binary).encode(), b"HAPROXY")
                seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
            same = seen[0] == seen[1]
            differ += not same
            # A case both binaries accept without a word compares nothing.
            print(name, "same" if same else "DIFF", f"exit={seen[0][0]}", *[x.decode(errors="replace")[:90] for x in seen[0][1].split(b"config : ")[1:2]])
            if not same:
                print("--- reference", seen[0][1].decode(errors="replace")[:1000], sep="\n")
                print("--- ours", seen[1][1].decode(errors="replace")[:1000], sep="\n")
    finally:
        shutil.rmtree(top, ignore_errors=True)
    print(differ, "differ")
    sys.exit(differ != 0)


if __name__ == "__main__":
    main()
