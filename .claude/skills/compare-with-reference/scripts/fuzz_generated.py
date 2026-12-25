#!/usr/bin/env python3
"""Whole configurations from a generator of yours through `-c` of the reference and of ours.

Usage: fuzz_generated.py GENERATOR FIRST LAST [ARGUMENT...]

Further arguments go to the generator after the seed (such as a share of broken words).

GENERATOR is a Python script which prints the configuration for the seed given as its argument. Seeds FIRST to
LAST-1 are run; the smallest differing configuration of each kind of first differing message is printed, with only
the lines the two sides do not share. Cases where the reference dies with a signal or runs past ten seconds are only counted: there is
nothing to match. The share the reference accepts is printed, which says how far the generator gets. Run
`cargo build` first.
"""
import collections
import concurrent.futures
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[4]


def kind(line):
    """A message without its label, numbers and names."""
    return re.sub(r"\d+|'[^']*'", "", re.sub(r"^\[\w+\]\s+\(P\) : (config : )?", "", line))[:90]


def main():
    generator, first, last = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    extra = sys.argv[4:]
    where = subprocess.run([sys.executable, "-B", str(ROOT / ".claude/skills/catch-up/scripts/port.py"), "where"],
                           capture_output=True, text=True, check=True, cwd=ROOT).stdout
    reference = re.search(r"C reference.*: (\S+)", where).group(1) + "/haproxy"
    binaries = (reference, str(ROOT / "target/debug/haproxy"))

    def one(seed):
        config = subprocess.run([sys.executable, "-I", generator, str(seed), *extra], capture_output=True, text=True,
                                check=True).stdout
        results = []
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "t.cfg").write_text(config)
            for exe in binaries:
                try:
                    # Without stdin a key with a pass phrase would wait at the terminal.
                    done = subprocess.run([exe, "-c", "-f", "t.cfg"], cwd=directory, capture_output=True, timeout=10,
                                          stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
                except subprocess.TimeoutExpired:
                    results.append((-9, []))
                    continue
                text = re.sub(rb"\(\d+\)", b"(P)", done.stderr + done.stdout).replace(exe.encode(), b"EXE")
                lines = [line for line in text.decode(errors="replace").splitlines() if "[NOTICE]" not in line]
                results.append((done.returncode, lines))
        return config, results

    seen, same, differ, crashed, accepted = {}, 0, 0, 0, 0
    # How often the reference said each thing: tells whether the generator reaches what it is meant to.
    said = collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for config, (theirs, ours) in pool.map(one, range(first, last)):
            said.update({kind(line) for line in theirs[1] if line.startswith("[")})
            if theirs[0] < 0:
                # A signal, or no end within the limit.
                crashed += 1
                continue
            # 2 is a valid configuration without a listener.
            accepted += theirs[0] in (0, 2)
            if theirs == ours:
                same += 1
                continue
            differ += 1
            only = [[line for line in a[1] if line not in b[1]] for a, b in ((theirs, ours), (ours, theirs))]
            key = kind((only[0] + only[1] + ["order"])[0])
            if key not in seen or len(config) < len(seen[key][0]):
                seen[key] = (config, theirs[0], ours[0], only)
    print(f"{same} same, {differ} differ, {len(seen)} kinds; the reference accepts {accepted} and crashes on "
          f"{crashed}")
    for config, a, b, only in list(seen.values())[:8]:
        print(f"===== exit {a} / {b}\n{config}")
        for name, lines in zip(("reference", "ours"), only):
            for line in lines[:4]:
                print(f"--- {name}: {line[:300]}")
    print("Messages of the reference, by the number of configurations that got them:")
    for message, count in said.most_common(60):
        print(f"{count:6} {message}")


main()
