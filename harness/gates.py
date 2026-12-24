"""Mechanical acceptance checks. An agent's claim that something works is never
enough: only what passes here is merged."""
from __future__ import annotations

import os
import threading
import tomllib
from pathlib import Path

import configs
import vtc
from common import CFG, PARITY, git, load, path, save, sh

# Timing-sensitive tests must not compete with another worker's suite.
VTC_LOCK = threading.Lock()


def passing(root: Path) -> list[str]:
    file = root / "parity" / "passing.txt"
    return file.read_text().split() if file.exists() else []


def passing_configs(root: Path) -> list[str]:
    file = root / "parity" / "passing-configs.txt"
    return file.read_text().split() if file.exists() else []


def compare_configs(names: list[str] | None, tree: Path, env: dict) -> dict[str, str]:
    ref = path("reference")
    return configs.compare(names, ref / "haproxy", binary(tree, env), ref, tree)


def reference() -> dict[str, str]:
    return load(PARITY / "reference.json", {})


def policy(tree: Path, base: str | None) -> list[str]:
    errors = []
    lock = tree / "Cargo.lock"
    if lock.exists():
        names = {p["name"] for p in tomllib.loads(lock.read_text()).get("package", [])}
        bad = sorted(names & set(CFG["gates"]["forbidden_crates"]))
        if bad:
            errors.append(f"Cargo.lock pulls in crates that build or link C code: {', '.join(bad)}")
    c_files = git("ls-files", "*.c", "*.h", "*.cc", "*.cpp", "*.S", cwd=tree)
    if c_files:
        errors.append(f"non-Rust sources: {c_files}")
    if base:
        changed = git("diff", "--name-only", f"{base}...HEAD", cwd=tree).splitlines()
        touched = [f for f in changed if any(f == p or f.startswith(p) for p in CFG["gates"]["protected"])]
        if touched:
            errors.append(f"protected files were modified: {', '.join(touched)}")
        if git("status", "--porcelain", cwd=tree):
            errors.append("uncommitted changes in the worktree")
    return errors


def binary(tree: Path, env: dict) -> Path:
    return Path(env.get("CARGO_TARGET_DIR") or os.environ.get("CARGO_TARGET_DIR") or tree / "target") / "debug" / "haproxy"


def run_vtc(tests: list[str], exe: Path, logs: Path | None = None) -> dict[str, vtc.Result]:
    with VTC_LOCK:
        return vtc.run(tests, path("reference"), exe, path("vtest"), jobs=CFG["limits"]["vtc_jobs"], logs=logs)


def check(tree: Path, acceptance: list[str], *, base: str | None = None, env: dict | None = None,
          ratchet: bool = True, logs: Path | None = None) -> list[str]:
    """Every problem found, as text an implementer can act on. Empty: accepted."""
    env = env or {}
    errors = policy(tree, base)
    fmt = sh(["cargo", "fmt", "--all", "--check"], tree, check=False, env=env)
    if fmt.returncode:
        errors.append("cargo fmt --check failed; run cargo fmt --all")
    clippy = sh(["cargo", "clippy", "--workspace", "--all-targets", "--quiet", "--", "-D", "warnings"],
                tree, check=False, env=env)
    if clippy.returncode:
        return errors + ["clippy failed:\n" + clippy.stdout[-5000:]]
    build = sh(["cargo", "build", "--workspace", "--quiet"], tree, check=False, env=env)
    if build.returncode:
        return errors + ["build failed:\n" + build.stdout[-5000:]]

    box: dict = {}
    unit = threading.Thread(target=lambda: box.update(
        t=sh(["cargo", "test", "--workspace", "--quiet"], tree, check=False, env=env)))
    unit.start()
    wanted = sorted(set(acceptance) | (set(passing(tree)) if ratchet else set()))
    results = run_vtc(wanted, binary(tree, env), logs) if wanted else {}
    unit.join()
    for name, diff in compare_configs(passing_configs(tree), tree, env).items():
        if diff:
            errors.append(f"REGRESSION, `haproxy -c` output differs from the reference again: {name}\n{diff}")
    if box["t"].returncode:
        errors.append("cargo test failed:\n" + box["t"].stdout[-5000:])
    for r in results.values():
        # The reference passes these, so a skip means a feature is not advertised.
        if r.status in ("fail", "skip"):
            kind = "acceptance test" if r.test in acceptance else "REGRESSION, this passed before"
            errors.append(f"VTC {r.status} ({kind}): {r.test}\n{r.detail}")
    return errors


def discover(tree: Path, env: dict | None = None) -> dict:
    """Measure parity over everything the reference passes; raise the ratchet."""
    exe = binary(tree, env or {})
    wanted = [t for t, s in reference().items() if s == "pass"]
    results = run_vtc(wanted, exe)
    good = sorted(t for t, r in results.items() if r.status == "pass")
    old = set(passing(tree))
    lost = sorted(old - set(good))
    (tree / "parity" / "passing.txt").write_text("\n".join(sorted(old | set(good))) + "\n")
    save(tree / "parity" / "failing.json",
         {t: f"{r.status}: {r.detail[:300]}" for t, r in results.items() if t not in good})
    diffs = compare_configs(None, tree, env or {})
    same = {n for n, d in diffs.items() if not d}
    before = set(passing_configs(tree))
    (tree / "parity" / "passing-configs.txt").write_text("\n".join(sorted(before | same)) + "\n")
    save(tree / "parity" / "failing-configs.json", {n: d for n, d in diffs.items() if d})
    lost += sorted(before - same)
    return {"configs": f"{len(same)} of {len(diffs)}", "reference": len(wanted), "passing": len(good), "new": sorted(set(good) - old), "lost": lost}
