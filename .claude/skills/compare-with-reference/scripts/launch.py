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
    ("no-poller-for-own-tables", "expose-experimental-directives\n nbthread 4\n tune.fd.tables per-thread-group",
     ["-de", "-db"], None, False),
]

# The same, started in `hidden/in`, which nobody may stay in but not come back to: `hidden` cannot be searched.
HIDDEN = [
    ("cwd-gone-for-the-second-pass", "maxconn 10", ["-c"]),
    ("default-path-parent-denied", "default-path parent", ["-c"]),
    ("default-path-origin-denied", "default-path origin @DIR@/hidden", ["-c"]),
    ("default-path-current-denied", "default-path current", ["-c"]),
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


def hidden(binaries, top):
    """(name, what each side says) for the cases of `HIDDEN`."""
    inside = top / "hidden/in"
    inside.mkdir(parents=True)
    (top / "hidden").chmod(0o700)
    for name, lines, args in HIDDEN:
        (inside / "case.cfg").write_text(f"global\n {lines}\n{PROXY}".replace("@DIR@", str(top)))
        seen = []
        for binary in binaries.values():
            status, output = launch([*NOBODY, str(binary), *args, "-f", "case.cfg"], inside, None)
            output = output.replace(str(binary).encode(), b"HAPROXY")
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
        yield name, seen


def paths(binaries, top):
    """A configuration which cannot be opened or named, and a working directory which is gone."""
    gone, long = top / "gone", top / "long"
    long.mkdir()
    for directory, mode in ((long, "parent"), (top, "config")):
        (directory / ("p" if mode == "parent" else "p.cfg")).write_text(f"global\n default-path {mode}\n{PROXY}")
    (top / "closed.cfg").write_text(PROXY)
    (top / "closed.cfg").chmod(0o000)
    # 4095 bytes, the longest a path can be: with "/.." the directory no longer fits.
    for name, cwd, path, words in (
        ("default-path-parent-long", long, "./" * 2046 + "//p", []),
        ("config-unreadable", top, "closed.cfg", NOBODY),
        ("cwd-removed", gone, str(top / "p.cfg"), []),
    ):
        seen = []
        for binary in binaries.values():
            gone.mkdir(exist_ok=True)
            # The shell stands in a directory which is removed under it.
            leave = ["sh", "-c", 'rmdir "$PWD" && exec "$0" "$@"'] if name == "cwd-removed" else []
            status, output = launch([*words, *leave, str(binary), "-c", "-f", path], cwd, None)
            output = output.replace(str(binary).encode(), b"HAPROXY")
            seen.append((status, re.sub(rb"\(\d+\)", b"(PID)", output)))
        yield name, seen


def report(name, seen):
    """Whether the two differ."""
    same = seen[0] == seen[1]
    # A case both binaries accept without a word compares nothing.
    print(name, "same" if same else "DIFF", f"exit={seen[0][0]}", *[x.decode(errors="replace")[-200:] for x in seen[0][1].split(b"config : ")[1:2]])
    if not same:
        print("--- reference", seen[0][1].decode(errors="replace")[:1000], sep="\n")
        print("--- ours", seen[1][1].decode(errors="replace")[:1000], sep="\n")
    return not same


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
            differ += report(name, seen)
        for name, seen in [*hidden(binaries, top), *paths(binaries, top)]:
            differ += report(name, seen)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    print(differ, "differ")
    sys.exit(differ != 0)


if __name__ == "__main__":
    main()
