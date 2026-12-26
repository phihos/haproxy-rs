"""Second oracle: `haproxy -c` on upstream's sample configs plus our own.

Exit code and messages must equal the reference's. Our own cases live in
port/configs/*.cfg; a `# args: ...` first line adds command-line arguments.
"""
from __future__ import annotations

import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Only what differs between any two runs or builds.
NOISE = [(re.compile(r"\(\d+\) : "), "(PID) : "), (re.compile(r"/\S*/haproxy\b"), "HAPROXY"),
         (re.compile(r"0x[0-9a-f]{6,}"), "0xPTR"),
         # The clock, by decision of the owner: only the number, the text around it must still be equal.
         (re.compile(r"(this password takes )\d+( milliseconds to verify)"), r"\1N\2"),
         (re.compile(r"(?m)^(\[\w+\] +)\d{3}/\d{6} (?=\()"), r"\1DAY/TIME ")]

# Its warning about a slow password hash appears only when a hash takes longer than about 10 ms, so a busy machine can show it on
# one side alone. By decision of the owner: where this case is all that differs, it is run again, both sides, and has to be equal once.
SLOW_HASH = "port/configs/auth-crypt-methods.cfg"
SLOW_HASH_REPEATS = 5


def cases(upstream: Path, root: Path) -> dict[str, Path]:
    found = sorted((upstream / "tests/conf").glob("*.cfg")) + sorted((upstream / "examples").glob("*.cfg"))
    out = {str(p.relative_to(upstream)): p for p in found}
    out |= {str(p.relative_to(root)): p for p in sorted((root / "port/configs").glob("*.cfg"))}
    return out


def observe(exe: Path, cfg: Path, env: dict[str, str] | None = None) -> str:
    first = cfg.read_text(errors="replace").split("\n", 1)[0]
    extra = first.removeprefix("# args:").split() if first.startswith("# args:") else []
    try:
        p = subprocess.run([str(exe), "-c", *extra, "-f", cfg.name], cwd=cfg.parent, text=True, errors="replace",
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10, env=os.environ | (env or {}))
        text, code = p.stdout, p.returncode
    except subprocess.TimeoutExpired:
        text, code = "timeout", -1
    for pattern, repl in NOISE:
        text = pattern.sub(repl, text)
    return f"exit={code}\n{text}"


def compare(names: list[str] | None, reference: Path, ours: Path, upstream: Path, root: Path) -> dict[str, str]:
    """Case -> empty string when identical, else what differs."""
    todo = {n: p for n, p in cases(upstream, root).items() if names is None or n in names}

    def one(entry):
        name, cfg = entry
        want, got = observe(reference, cfg), observe(ours, cfg)
        return name, "" if want == got else f"--- reference\n{want[:1500]}\n--- ours\n{got[:1500]}"

    with ThreadPoolExecutor(4) as pool:
        found = dict(pool.map(one, todo.items()))
    for _ in range(SLOW_HASH_REPEATS):
        if [name for name, diff in found.items() if diff] != [SLOW_HASH]:
            break
        found[SLOW_HASH] = one((SLOW_HASH, todo[SLOW_HASH]))[1]
    return found
