#!/usr/bin/env python3
"""Runs command lines with the reference and with our binary and shows where they differ.

  compare.py CASES [--ours target/debug/haproxy] [--files DIR]

CASES has one command line per line, the arguments only, quoted as for a shell. Leading NAME=VALUE words set variables.
`#` starts a comment line. Each case runs in an empty directory, or in a copy of DIR, so relative `-f` paths work.
Compared: exit status, stdout and stderr separately, with process ids, binary paths and pointers masked.
"""
import argparse
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
NOISE = [(rb"\(\d+\) : ", b"(PID) : "), (rb"(?:/[^\s:\[\]']*)?/haproxy\b(?!\.org)", b"HAPROXY"),
         (rb"0x[0-9a-f]{6,}", b"0xPTR")]


def reference() -> Path:
    out = subprocess.run(["python3", "-B", str(ROOT / ".claude/skills/catch-up/scripts/port.py"), "where"],
                         capture_output=True, text=True, check=True).stdout
    return Path(re.search(r"C reference.*: (.+)", out)[1]) / "haproxy"


def observe(exe: Path, words: list[str], files: Path | None) -> tuple:
    env = dict(os.environ)
    while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
        name, value = words[0].split("=", 1)
        env[name], words = value, words[1:]
    with tempfile.TemporaryDirectory() as tmp:
        if files:
            shutil.copytree(files, tmp, dirs_exist_ok=True)
        # The same argv[0] for both, since messages and the usage text quote it.
        link = Path(tmp, ".bin")
        link.mkdir()
        (link / "haproxy").symlink_to(exe.resolve())
        try:
            p = subprocess.run([str(link / "haproxy"), *words], cwd=tmp, env=env, capture_output=True, timeout=5,
                               stdin=subprocess.DEVNULL)
            result = [p.returncode, p.stdout, p.stderr]
        except subprocess.TimeoutExpired:
            return ("timeout", b"", b"")
        for i in (1, 2):
            result[i] = result[i].replace(tmp.encode(), b"TMP")
            for pattern, repl in NOISE:
                result[i] = re.sub(pattern, repl, result[i])
        return tuple(result)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cases", type=Path)
    ap.add_argument("--ours", type=Path, default=ROOT / "target/debug/haproxy")
    ap.add_argument("--files", type=Path, help="directory copied into the working directory of every case")
    args = ap.parse_args()
    ref, total, differing = reference(), 0, 0
    for line in args.cases.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        total += 1
        want = observe(ref, shlex.split(line), args.files)
        got = observe(args.ours, shlex.split(line), args.files)
        if want != got:
            differing += 1
            print(f"##### {line}")
            for name, a, b in zip(("exit", "stdout", "stderr"), want, got):
                if a != b:
                    show = lambda v: v.decode(errors="replace")[:1500] if isinstance(v, bytes) else v
                    print(f"--- reference {name}:\n{show(a)}\n--- ours {name}:\n{show(b)}")
    print(f"{total - differing} of {total} identical")


if __name__ == "__main__":
    main()
