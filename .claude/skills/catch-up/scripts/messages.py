"""Which messages of the reference does no comparison provoke?

A copy of the reference is built with coverage. It answers the strictness corpus once, and port/configs/*.cfg on every call.
What is left are places in C that produce a message nobody compares. Each needs a case in port/configs, or a line in
port/unreachable-messages.toml that says why `-c` cannot get there.
"""
from __future__ import annotations

import fnmatch
import json
import re
import shutil
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

import configs

SITE = re.compile(r"\b(ha_alert|ha_warning|ha_diag_warning|memprintf)\s*\(")
NO_MEMORY = re.compile(r"out of memory|(cannot|can't|couldn't|failed to|unable to|error while) alloc|memory (error|allocation|exhausted)", re.I)


def build(reference: Path, options: list[str]) -> Path:
    """The reference's source at the same commit, instrumented. Its answers also show which cases depend on the build."""
    tree = reference.with_name(f"{reference.name}-cov")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=reference, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    stamp = tree / "built-from"
    if stamp.exists() and stamp.read_text() == sha:
        return tree
    shutil.rmtree(tree, ignore_errors=True)
    tree.mkdir()
    archive = subprocess.Popen(["git", "archive", "HEAD"], cwd=reference, stdout=subprocess.PIPE)
    subprocess.run(["tar", "x"], cwd=tree, stdin=archive.stdout, check=True)
    archive.wait()
    (tree / "SUBVERS").write_text("\n")  # the export names its commit here, and the version starts every block of messages
    version = re.search(r"version (\S+)", subprocess.run([reference / "haproxy", "-v"], stdout=subprocess.PIPE, text=True).stdout)[1]
    subprocess.run(["make", "-j4", *options, f"VERSION={version}", "OPT_CFLAGS=-O0 --coverage", "LDFLAGS=--coverage"], cwd=tree, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stamp.write_text(sha)
    return tree


def reached(tree: Path, data: list[Path]) -> tuple[Counter, dict]:
    """(file, line) -> executions, and the function of every line that has code."""
    hits, function = Counter(), {}
    for base in data:
        root = Path(f"{base}{tree}")  # GCOV_PREFIX puts the full path of the build below the directory
        for old in tree.glob("src/*.gcda"):
            old.unlink()
        for counts in root.rglob("*.gcda"):
            shutil.copy(counts, tree / counts.relative_to(root))
        objects = [str(p.relative_to(tree)) for p in tree.glob("src/*.gcda")]
        if not objects:
            continue
        out = subprocess.run(["gcov", "--json-format", "--stdout", *objects], cwd=tree, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True).stdout
        for document in out.splitlines():
            for file in json.loads(document)["files"]:
                if file["file"].startswith("src/"):
                    for line in file["lines"]:
                        at = file["file"], line["line_number"]
                        hits[at] += line["count"]
                        function[at] = line.get("function_name", "")
    return hits, function


def unreached(tree: Path, data: list[Path]) -> list[str]:
    """`file: function: text` of every message site that was never executed. Running out of memory does not count."""
    hits, function = reached(tree, data)
    out = []
    for file in sorted((tree / "src").glob("*.c")):
        lines = file.read_text(errors="replace").splitlines()
        for n, line in enumerate(lines, 1):
            at = f"src/{file.name}", n
            if not SITE.search(line) or at not in function or hits[at]:
                continue
            text = " ".join(part.strip() for part in lines[n - 1:n + 3]).split(");")[0]
            quoted = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text)) or text
            if not NO_MEMORY.search(quoted):
                out.append(f"{at[0]}: {function[at]}: {quoted[:140]}")
    return out


def excused(root: Path) -> dict[str, str]:
    """Pattern on `file: function: text` -> the reason."""
    file = root / "port/unreachable-messages.toml"
    return tomllib.loads(file.read_text()).get("unreachable", {}) if file.exists() else {}


def measure(root: Path, reference: Path, corpus: list[Path], options: list[str]) -> list[str]:
    """Messages without a comparison and without a reason."""
    tree = build(reference, options)
    own = tree / "own-cases"
    shutil.rmtree(own, ignore_errors=True)
    for cfg in configs.cases(reference, root).values():
        configs.observe(tree / "haproxy", cfg, {"GCOV_PREFIX": str(own)})
    reasons = excused(root)
    return [m for m in unreached(tree, [*corpus, own]) if not any(fnmatch.fnmatchcase(m, p) for p, why in reasons.items() if why.strip())]
