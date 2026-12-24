"""Run upstream VTC regression tests against a haproxy binary, one job per test.

Every test is its own vtest process, so the suite spreads over a bounded pool.
Anything that fails in the pool is run again on its own: a pass there is
reported as `flaky`, never silently as `pass`.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

RUN_TYPES = {"default", "bug", "devel", "slow"}
HEADER = re.compile(r"^#([0-9A-Z_]+)=(.*)$", re.M)


@dataclass
class Result:
    test: str
    status: str  # pass | fail | flaky | skip
    seconds: float
    detail: str = ""
    causes: list[str] = field(default_factory=list)


def discover(upstream: Path, prefixes: list[str] | None = None) -> list[str]:
    """Tests upstream's run-regtests.sh would select by default on Linux."""
    out = []
    for path in sorted((upstream / "reg-tests").rglob("*.vtc")):
        rel = str(path.relative_to(upstream))
        if prefixes and not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in prefixes):
            continue
        head = dict(HEADER.findall(path.read_text(errors="replace")))
        if head.get("REGTEST_TYPE", "default").strip() not in RUN_TYPES or "REGTEST_EXTRA" in head:
            continue
        excluded = head.get("EXCLUDE_TARGETS", "") + "," + head.get("EXCLUDE_TARGET", "")
        if "linux-glibc" in excluded:
            continue
        out.append(rel)
    return out


def haproxy_args(upstream: Path) -> str:
    """The flags this version's own run-regtests.sh uses; older versions fail with newer ones."""
    found = re.search(r'^HAPROXY_ARGS="\$\{HAPROXY_ARGS-(.*?)\}"', (upstream / "scripts/run-regtests.sh").read_text(), re.M)
    if not found:
        raise SystemExit("cannot find HAPROXY_ARGS in scripts/run-regtests.sh")
    return found[1]


def causes_of(log: str, status: str, test: Path) -> list[str]:
    """What the binary itself says is missing. Far more useful than the client's timeout that follows from it."""
    if status == "skip":
        return sorted({f"feature {f}" for f in re.findall(r"feature\((\w+)\)", test.read_text(errors="replace"))}) or ["skipped, see its feature commands"]
    if status != "fail":
        return []
    found = {}
    for alert in re.findall(r"\[ALERT\]\s+\(\d+\) : (.*)", log):
        if m := re.search(r"('[^']+') is not served yet", alert):
            found[f"not served: {m[1]}"] = 1
        elif m := re.search(r"unknown keyword '([^']+)'", alert):
            found[f"unknown keyword: '{m[1]}'"] = 1
        elif "rror(s) found in config" not in alert and "Fatal errors found" not in alert:
            text = re.sub(r"\[?/\S+?:\d+\]?|'[^']*/[^']*'", "#", alert)
            found[f"refused: {text[:150]}"] = 1
    return list(found) or ["runs, but behaves differently"]


def _run_one(test: str, upstream: Path, binary: Path, vtest: Path, logs: Path | None, timeout: int) -> Result:
    tmp = Path(tempfile.mkdtemp(prefix="vtc-"))
    env = dict(os.environ, TMPDIR=str(tmp), HAPROXY_PROGRAM=str(binary), HAPROXY_ARGS=haproxy_args(upstream))
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        env.pop(name, None)
    cmd = [str(vtest), "-b", str(4 << 20), "-k", "-t", str(timeout), "-L", "-q", test]
    start = time.monotonic()
    proc = subprocess.Popen(cmd, cwd=upstream, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout + 20)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, code = proc.communicate()[0], -1
    seconds = time.monotonic() - start
    log = "\n".join(p.read_text(errors="replace") for p in tmp.rglob("LOG")) or out
    status = {0: "pass", 77: "skip"}.get(code, "fail")
    if status == "pass" and "SKIPPING test" in log:
        status = "skip"
    detail = ""
    if status == "fail":
        lines = [l for l in log.splitlines() if l.startswith("----") or "diag" in l[:12]]
        detail = "\n".join(lines[:8]) or f"vtest exited with {code}"
        if logs:
            logs.mkdir(parents=True, exist_ok=True)
            (logs / (test.replace("/", "_") + ".log")).write_text(log)
    shutil.rmtree(tmp, ignore_errors=True)
    return Result(test, status, round(seconds, 2), detail, causes_of(log, status, upstream / test))


def run(tests: list[str], upstream: Path, binary: Path, vtest: Path, *, jobs: int = 6,
        logs: Path | None = None, timeout: int = 10, retry: bool = True) -> dict[str, Result]:
    def job(t: str) -> Result:
        return _run_one(t, upstream, binary, vtest, logs, timeout)

    with ThreadPoolExecutor(jobs) as pool:
        results = {r.test: r for r in pool.map(job, tests)}
    failed = [r for r in results.values() if r.status == "fail"]
    # A broken build fails everything; re-running it all serially says nothing new.
    if retry and len(failed) <= max(12, len(tests) // 10):
        with ThreadPoolExecutor(2) as pool:
            for again in pool.map(job, [r.test for r in failed]):
                if again.status == "pass":
                    again.status = "flaky"
                results[again.test] = again
    return results
