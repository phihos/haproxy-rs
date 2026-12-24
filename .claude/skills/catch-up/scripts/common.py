"""Paths, state files and gates shared by port.py and the hooks."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import subprocess
import threading
import tomllib
from pathlib import Path

import configs
import strict
import vtc


def sh(cmd: list[str], cwd: Path, *, check=True, env: dict | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=cwd, text=True, errors="replace", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
    if check and proc.returncode:
        raise SystemExit(f"{' '.join(cmd[:6])} failed ({proc.returncode}):\n{proc.stdout[-3000:]}")
    return proc


def git(*args: str, cwd: Path, check=True) -> str:
    return sh(["git", *args], cwd, check=check).stdout.strip()


def top(cwd: Path) -> Path:
    return Path(git("rev-parse", "--show-toplevel", cwd=cwd))


GIT_DIR = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=Path(__file__).parent))
MAIN = GIT_DIR.parent  # the main checkout, also when called from a worktree
PORT = MAIN / "port"
CFG = tomllib.loads((PORT / "config.toml").read_text())
LINE, BRANCH = CFG["line"], CFG["branch"]
UPSTREAM, REFERENCE, VTEST = ((MAIN / CFG[k]).resolve() for k in ("upstream", "reference", "vtest"))


@contextlib.contextmanager
def locked(name: str):
    """Shared by all sessions and worktrees of this repository."""
    with open(GIT_DIR / f"port-{name}.lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def load(file: Path, default):
    return json.loads(file.read_text()) if file.exists() else default


def save(file: Path, data) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


def items(root: Path = MAIN) -> dict[str, dict]:
    return {f.stem: tomllib.loads(f.read_text()) for f in sorted((root / "port/items").glob("*.toml"))}


def reference_tests() -> list[str]:
    return sorted(t for t, s in load(PORT / "parity/reference.json", {}).items() if s == "pass")


def ratchet(root: Path, name: str) -> set[str]:
    file = root / "port/parity" / name
    return set(file.read_text().split()) if file.exists() else set()


def write_ratchet(name: str, values: set[str]) -> None:
    (PORT / "parity" / name).write_text("".join(f"{v}\n" for v in sorted(values)))


def is_gate(rel: str) -> bool:
    return any(rel == p or rel.startswith(p) for p in CFG["gates"])


def is_protected(rel: str) -> bool:
    return is_gate(rel) or any(rel == p or rel.startswith(p) for p in CFG["protected"])


# --- gates -----------------------------------------------------------------

def policy(tree: Path) -> list[str]:
    errors = []
    if (tree / "Cargo.toml").exists():
        # What can be built, with every feature of ours and on every platform. Cargo.lock also names optional
        # dependencies of dependencies that nobody turns on, such as ring for rustls.
        graph = sh(["cargo", "tree", "--workspace", "--all-features", "--target", "all", "--edges", "normal,build,dev",
                    "--prefix", "none", "--format", "crate {p}"], tree, check=False)
        names = set(re.findall(r"^crate (\S+) v", graph.stdout, re.M))
        if graph.returncode or not names:
            errors.append("cargo tree failed, so the dependencies cannot be checked:\n" + graph.stdout[-1500:])
        if bad := sorted(names & set(CFG["forbidden_crates"])):
            errors.append(f"dependencies that build or link C code: {', '.join(bad)} (see `cargo tree --target all -i <crate>`)")
    if c_files := git("ls-files", "*.c", "*.h", "*.cc", "*.cpp", "*.S", cwd=tree):
        errors.append(f"non-Rust sources: {c_files}")
    return errors


def branch_policy(tree: Path) -> list[str]:
    errors = []
    changed = git("diff", "--name-only", f"{BRANCH}...HEAD", cwd=tree).splitlines()
    added = set(git("diff", "--name-only", "--diff-filter=A", f"{BRANCH}...HEAD", "--", "port/configs", cwd=tree).splitlines())
    if touched := [f for f in changed if is_protected(f) and f not in added]:  # new comparison cases are welcome
        errors.append(f"protected files were changed, restore them: {', '.join(touched)}")
    if dirty := git("status", "--porcelain", cwd=tree):
        errors.append(f"uncommitted changes:\n{dirty[:800]}")
    return errors


def run_vtc(tests, exe: Path, logs: Path | None = None, jobs: int = 0) -> dict[str, vtc.Result]:
    with locked("vtc"):  # timing-sensitive tests must not compete with another suite
        return vtc.run(sorted(tests), REFERENCE, exe, VTEST, jobs=jobs or CFG["vtc_jobs"], logs=logs)


def gates(tree: Path, acceptance: list[str], strictness: list[str] = ()) -> list[str]:
    """Every problem found, as text an implementer can act on. Empty: accepted."""
    errors = policy(tree)
    if sh(["cargo", "fmt", "--all", "--check"], tree, check=False).returncode:
        errors.append("formatting differs; run cargo fmt --all")
    clippy = sh(["cargo", "clippy", "--workspace", "--all-targets", "--quiet", "--", "-D", "warnings"], tree, check=False)
    if clippy.returncode:
        return errors + ["clippy failed:\n" + clippy.stdout[-5000:]]
    build = sh(["cargo", "build", "--workspace", "--quiet"], tree, check=False)
    if build.returncode:
        return errors + ["build failed:\n" + build.stdout[-5000:]]

    box = {}
    unit = threading.Thread(target=lambda: box.update(
        test=sh(["cargo", "test", "--workspace", "--quiet"], tree, check=False)))
    unit.start()
    exe = tree / "target/debug/haproxy"
    results = run_vtc(set(acceptance) | ratchet(tree, "passing.txt"), exe, tree / "target/vtc-logs")
    unit.join()
    if box["test"].returncode:
        errors.append("cargo test failed:\n" + box["test"].stdout[-5000:])
    for r in results.values():
        # The reference passes these, so a skip means a feature is not advertised.
        if r.status in ("fail", "skip"):
            kind = "acceptance test" if r.test in acceptance else "REGRESSION, this passed before"
            errors.append(f"VTC {r.status} ({kind}): {r.test}\n{r.detail}\nlog: target/vtc-logs/{r.test.replace('/', '_')}.log")
    known = ratchet(tree, "passing-configs.txt")
    for name, diff in configs.compare(known, REFERENCE / "haproxy", exe, REFERENCE, tree).items():
        if diff:
            errors.append(f"REGRESSION, `haproxy -c` output differs from the reference again: {name}\n{diff}")
    if known := ratchet(tree, "passing-strict.txt") | {n for n in strict.expected(REFERENCE)[1] if n.startswith(tuple(strictness))}:
        different = {n: d for n, d in strict.compare(known, REFERENCE, exe).items() if d}
        for name, diff in list(different.items())[:5]:
            errors.append(f"the configuration parser is not as strict as the reference: {name}\n{diff}")
        if len(different) > 5:
            errors.append(f"{len(different)} strictness cases differ in all: {' '.join(list(different)[5:60])}")
    return errors
