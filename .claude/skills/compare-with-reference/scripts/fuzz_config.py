#!/usr/bin/env python3
"""Random configuration lines through `-c` of the reference and of ours.

Usage: fuzz_config.py SPEC [--count N] [--seed N]

SPEC is a Python literal: {"head": "global\n", "keywords": [...], "values": [...],
"tail": "", "skip": "regex of configurations not to run", "ignore": "regex of output lines that may differ"}.
With "sections" (header lines such as "frontend a" or "backend b from d") and "lines" (whole lines), a case is
a random sequence of sections instead, which is what finds errors in inheritance, references and the order of checks.
Prints the smallest
differing configuration for each (last keyword, exit codes) pair.
"""
import argparse
import ast
import pathlib
import random
import re
import subprocess
import sys
import tempfile

VALUES = ["0", "1", "-1", "100", "65536", "2147483648", "4294967296", "16k", "1x", "x",
          '""', "on", "off", "all", "none", "1s", "1sx", "70s", "99999999d", "/tmp",
          "/nonexist", "root", "nobody", "a.b-c_d", "a/b", "127.0.0.1:1", ":0"]


def main():
    args = argparse.ArgumentParser()
    args.add_argument("spec")
    args.add_argument("--count", type=int, default=3000)
    args.add_argument("--seed", type=int, default=1)
    args = args.parse_args()
    spec = ast.literal_eval(pathlib.Path(args.spec).read_text())

    root = pathlib.Path(__file__).resolve().parents[4]
    where = subprocess.run([sys.executable, "-B", str(root / ".claude/skills/catch-up/scripts/port.py"), "where"],
                           capture_output=True, text=True, check=True, cwd=root).stdout
    reference = re.search(r"C reference.*: (\S+)", where).group(1) + "/haproxy"
    ours = str(root / "target/debug/haproxy")

    values = spec.get("values", []) + VALUES
    rng = random.Random(args.seed)

    def sections():
        lines = []
        for _ in range(rng.randint(1, 6)):
            lines.append(rng.choice(spec["sections"]))
            lines += ["  " + rng.choice(spec["lines"]) for _ in range(rng.choice([0, 1, 1, 2, 3, 5]))]
        return spec.get("head", "") + "\n".join(lines) + "\n" + spec.get("tail", "")

    def config():
        if "sections" in spec:
            return sections()
        lines = []
        for _ in range(rng.choice([1, 1, 2, 3])):
            keyword = rng.choice(spec["keywords"])
            if lines and rng.random() < 0.3:
                keyword = lines[-1].split()[0]  # given twice
            if rng.random() < 0.03:
                keyword = keyword[:-1] + "z"  # misspelled, for the suggestions
            if rng.random() < 0.04:
                keyword = rng.choice(["no ", "default "]) + keyword
            words = [rng.choice(values) for _ in range(rng.choice([0, 1, 1, 2, 3, 5]))]
            lines.append("  " + " ".join([keyword, *words]))
        return spec["head"] + "\n".join(lines) + "\n" + spec.get("tail", "")

    def run(exe, directory, extra):
        try:
            done = subprocess.run([exe, "-c", "-f", "t.cfg", *extra], cwd=directory, capture_output=True,
                                  timeout=10, env={"PATH": "/usr/bin:/bin"})
        except subprocess.TimeoutExpired:
            return ("timeout",)
        def clean(text):
            text = re.sub(rb"\(\d+\)", b"(P)", text).replace(exe.encode(), b"EXE")
            if spec.get("ignore"):
                ignore = re.compile(spec["ignore"].encode())
                text = b"".join(l for l in text.splitlines(True) if not ignore.search(l))
            return text
        return (done.returncode, clean(done.stdout), clean(done.stderr))

    seen = {}
    with tempfile.TemporaryDirectory() as directory:
        for _ in range(args.count):
            text = config()
            extra = rng.choice([[], [], ["-dD"], ["-dW"]])
            if spec.get("skip") and re.search(spec["skip"], text):
                continue
            pathlib.Path(directory, "t.cfg").write_text(text)
            a, b = run(reference, directory, extra), run(ours, directory, extra)
            if a != b:
                lines = [line.split() for line in text.splitlines() if line.strip()]
                key = (lines[-1][0], a[0], b[0])
                if "sections" in spec:  # group by what differs, not by the last line
                    differ = set(a[1:][-1].splitlines()) ^ set(b[1:][-1].splitlines())
                    key = (re.sub(rb"\d+|'[^']*'", b"", b"".join(sorted(differ))[:80]), a[0], b[0])
                if key not in seen or len(text) < len(seen[key][0]):
                    seen[key] = (text, extra, a, b)
    print(len(seen), "kinds of difference")
    for text, extra, a, b in list(seen.values())[:20]:
        print("=====", extra)
        print(text, end="")
        for name, result in (("reference", a), ("ours", b)):
            print(f"--- {name}: exit {result[0]}")
            for stream in result[1:]:
                for line in stream.decode(errors="replace").splitlines():
                    if "[NOTICE]" not in line:
                        print(line)


main()
