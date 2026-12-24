"""Exercises the harness end to end with a scripted stand-in for `claude`.

    python3 harness/test_harness.py

Uses a throwaway copy of the repository, the real gates and the real reference.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FAKE = r'''#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
text, args = sys.stdin.read(), sys.argv
state = pathlib.Path(os.environ["FAKE_STATE"]); calls = json.loads(state.read_text()) if state.exists() else []
def item(i, touches): return dict(id=i, title=i, goal="g", details="d", subsystems=["x"], upstream_refs=[],
    touches=[touches], acceptance_vtc=[], depends_on=[], priority=1)
def commit(file, body):
    p = pathlib.Path(file); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(body)
    subprocess.run(["git", "add", "-A"], check=True); subprocess.run(["git", "commit", "--allow-empty", "-qm", "x"], check=True)
props = json.loads(args[args.index("--json-schema") + 1])["properties"]
cwd = pathlib.Path.cwd().name; revised = "--resume" in args
session = args[args.index("--resume") + 1] if revised else f"s{len(calls)}"
calls.append([cwd, sorted(props), revised, text[:4000]]); state.write_text(json.dumps(calls))
report = dict(complete=True, summary="done", missing=[], deviations=[])
out = report
if "assessment" in props:
    first = not any("assessment" in c[1] for c in calls[:-1])
    out = dict(assessment="", items=[item("good", "crates/a"), item("fixme", "crates/b"), item("cheat", "crates/c"),
               item("crash", "crates/d")] if first else [])
elif "decisions" in props:
    shas = json.loads(os.environ["FAKE_SHAS"])
    out = dict(decisions=[dict(sha=s, decision="port" if n == 0 else "later", reason="r") for n, s in enumerate(shas)],
               items=[{**item("sync-one", "crates/e"), "commits": shas[:1]}])
elif "verdict" in props:
    out = dict(verdict="accept", findings=[], deviations_approved=["tls differs"] if cwd == "good" else [], follow_ups=[])
elif cwd == "good": commit("crates/hap-core/src/lib.rs", "//! Good.\n")
elif cwd == "fixme": commit("crates/hap-http/src/lib.rs", "//! Fixed.\n" if revised else "//! Bad.\nfn  x( ){}\n")
elif cwd == "cheat": commit("parity/passing.txt", "nothing\n")
elif cwd == "crash": print("boom"); sys.exit(1)
cost = 1.0 * sum(1 for c in calls if c[0] == cwd and "verdict" not in c[1])
print(json.dumps(dict(subtype="success", is_error=False, structured_output=out, session_id=session, total_cost_usd=cost)))
'''


class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="harness-test-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        for name in ("harness", "docs", "parity"):
            shutil.copytree(ROOT / name, self.repo / name, ignore=shutil.ignore_patterns("logs", "__pycache__"))
        for name in ("Cargo.toml", "clippy.toml", "CLAUDE.md", ".gitignore", "rust-toolchain.toml"):
            shutil.copy(ROOT / name, self.repo / name)
        for crate in ("hap-core", "hap-http"):  # not the real crates, so the test stays fast
            (self.repo / "crates" / crate / "src").mkdir(parents=True)
            (self.repo / "crates" / crate / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\nedition = "2024"\n')
            (self.repo / "crates" / crate / "src/lib.rs").write_text("//! x\n")
        for name in ("passing.txt", "passing-configs.txt"):
            (self.repo / "parity" / name).write_text("")
        (self.repo / "harness/state/backlog.json").unlink(missing_ok=True)
        (self.repo / "harness/state/runs.jsonl").unlink(missing_ok=True)
        os.symlink(ROOT.parent / "upstream", self.tmp / "upstream")
        for cmd in (["init", "-qb", "main"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"],
                    ["add", "-A"], ["commit", "-qm", "init"]):
            subprocess.run(["git", *cmd], cwd=self.repo, check=True)
        (self.tmp / "bin").mkdir()
        (self.tmp / "bin/claude").write_text(FAKE)
        (self.tmp / "bin/claude").chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "FAKE_STATE": str(self.tmp / "calls.json")}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def harness(self, *args, **env):
        p = subprocess.run([sys.executable, "-B", "harness/harness.py", *args], cwd=self.repo, text=True,
                           env={**self.env, **env}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.stdout

    def items(self):
        return json.loads((self.repo / "harness/state/backlog.json").read_text())

    def test_run(self):
        # One worker: the fake keeps its call log in a plain file.
        out = self.harness("run", "--max-usd", "100", "--workers", "1", "--no-parity")
        items = self.items()
        status = {k: v["status"] for k, v in items.items()}
        self.assertEqual(status, {"good": "done", "fixme": "done", "cheat": "blocked", "crash": "blocked"}, out)
        calls = json.loads((self.tmp / "calls.json").read_text())
        fixes = [c for c in calls if c[0] == "fixme" and "summary" in c[1]]
        self.assertEqual([c[2] for c in fixes], [False, True], "the revision resumes the session")
        self.assertIn("cargo fmt", fixes[1][3])
        self.assertIn("protected files", " ".join(items["cheat"]["notes"]))
        self.assertFalse(any(c[0] == "cheat" and "verdict" in c[1] for c in calls), "gates come before review")
        self.assertIn("tls differs (good)", (self.repo / "docs/DEVIATIONS.md").read_text())
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=self.repo, text=True, capture_output=True).stdout
        self.assertEqual(dirty, "")
        runs = [json.loads(l) for l in (self.repo / "harness/state/runs.jsonl").read_text().splitlines()]
        self.assertEqual([r["usd"] for r in runs if r["label"].startswith("fixme")], [1.0, 1.0], "cost is not double counted")

    def test_budget_stops_and_requeues(self):
        out = self.harness("run", "--max-usd", "1.5", "--workers", "1", "--no-parity")
        self.assertIn("run finished, $2.00", out)
        self.assertNotIn("active", {i["status"] for i in self.items().values()}, out)

    def test_sync_triage(self):
        up = self.tmp / "upstream/haproxy"
        shas = subprocess.run(["git", "log", "--no-merges", "--format=%H", "-3", "HEAD", "--", "src"], cwd=up, text=True,
                              capture_output=True).stdout.split()[::-1]
        state = self.repo / "harness/state/upstream.json"
        pin = subprocess.run(["git", "rev-parse", f"{shas[0]}^"], cwd=up, text=True, capture_output=True).stdout.strip()
        state.write_text(json.dumps({"pinned": pin, "commits": {}}))
        listing = self.harness("sync", "--dry-run", "--to", shas[-1])
        for sha in shas:
            self.assertIn(sha[:9], listing)
        self.assertEqual(json.loads(state.read_text())["commits"], {}, "a dry run records nothing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
