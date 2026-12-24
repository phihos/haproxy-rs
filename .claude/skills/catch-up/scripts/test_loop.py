"""Tests the loop's hooks and merge path in a throwaway repository, without calling a model.

    python3 .claude/skills/catch-up/scripts/test_loop.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
ITEM = '''title = "t"\nstatus = "ready"\npriority = 1\ndepends_on = []\ntouches = ["{touches}"]
subsystems = []\nupstream = []\nvtc = []\ndetails = "d"\n'''


def run(cmd, cwd, stdin=""):
    p = subprocess.run(cmd, cwd=cwd, input=stdin, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout


class LoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lt-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        for name in (".claude", "docs", "port"):
            shutil.copytree(ROOT / name, self.repo / name, ignore=shutil.ignore_patterns("worktrees", "__pycache__", "items"))
        (self.tmp / "upstream").symlink_to(ROOT.parent / "upstream")
        (self.repo / ".gitignore").write_text("/target\n__pycache__/\n/.claude/worktrees/\n")
        for name in ("passing.txt", "passing-configs.txt", "passing-strict.txt"):
            (self.repo / "port/parity" / name).write_text("")
        for crate in ("hap-core", "hap-http"):  # not the real crates, so the test stays fast
            src = self.repo / "crates" / crate / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text("//! x\n")
            (src.parent / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2024"\n')
        (self.repo / "Cargo.toml").write_text('[workspace]\nresolver = "3"\nmembers = ["crates/*"]\n')
        (self.repo / "port/items").mkdir()
        for name, touches in (("a", "crates/hap-core/"), ("b", "crates/hap-http/"), ("c", "crates/hap-core/src/")):
            (self.repo / f"port/items/{name}.toml").write_text(ITEM.format(touches=touches))
        self.git("init", "-qb", "main")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        run(["cargo", "metadata", "--format-version", "1", "--offline"], self.repo)
        self.git("add", "-A")
        self.git("commit", "-qm", "init")

    def git(self, *args, cwd=None):
        code, out = run(["git", *args], cwd or self.repo)
        self.assertEqual(code, 0, out)
        return out.strip()

    def port(self, *args, cwd=None):
        return run([sys.executable, "-B", str(self.repo / ".claude/skills/catch-up/scripts/port.py"), *args], cwd or self.repo)

    def hook(self, name, **event):
        event = {"session_id": "s1", "cwd": str(self.repo), **event}
        return run([sys.executable, "-B", str(self.repo / f".claude/hooks/{name}.py")], self.repo, json.dumps(event))

    def worktree(self, name):
        tree = self.repo / ".claude/worktrees" / name
        self.git("worktree", "add", "-q", "--lock", "-b", f"w-{name}", str(tree))
        return tree

    def test_goal_holds_until_met(self):
        self.assertEqual(self.hook("goal")[0], 0, "sessions without a goal are left alone")
        self.port("goal", "set", "s1", "latest")
        code, out = self.hook("goal")
        self.assertEqual(code, 2)
        self.assertIn("reference tests do not pass", out)
        self.assertEqual(self.hook("goal", session_id="other")[0], 0)
        self.assertEqual(self.hook("goal", background_tasks=[{"type": "subagent"}])[0], 0, "waiting is not stopping")
        for _ in range(12):
            code, out = self.hook("goal")
            self.assertEqual(code, 2, "stalling is no way out")
        self.assertIn("Nothing landed", out)

    def test_limits_only_when_set(self):
        self.port("goal", "set", "s1", "latest", "--hours", "0.0000001")
        code, out = self.hook("goal")
        self.assertEqual(code, 0)
        self.assertIn("limit the user set", out)

    def test_guard(self):
        self.port("goal", "set", "s1", "latest")
        bash = lambda c, **e: self.hook("guard", tool_name="Bash", tool_input={"command": c}, **e)[0]
        edit = lambda f, **e: self.hook("guard", tool_name="Edit", tool_input={"file_path": str(f)}, **e)[0]
        self.assertEqual(bash("python3 .claude/skills/catch-up/scripts/port.py goal stop"), 2)
        self.assertEqual(bash("rm .git/port-goal.json"), 2)
        self.assertEqual(bash("cargo build"), 0)
        self.assertEqual(edit(self.repo / "crates/hap-core/src/lib.rs"), 2, "the coordinator does not write code")
        self.assertEqual(edit(self.repo / "port/items/a.toml"), 0)
        self.assertEqual(edit(self.repo / ".claude/skills/catch-up/planning.md"), 0, "instructions may improve")
        self.assertEqual(edit(self.repo / ".claude/hooks/goal.py"), 2, "gates may not")
        self.assertEqual(edit(self.repo / "port/config.toml"), 2)
        tree = self.worktree("a")
        me = {"agent_type": "implementer", "cwd": str(tree)}
        self.assertEqual(edit(tree / "crates/hap-core/src/lib.rs", **me), 0)
        self.assertEqual(edit(tree / ".claude/skills/debug-h1/SKILL.md", **me), 0)
        self.assertEqual(edit(tree / ".claude/skills/catch-up/SKILL.md", **me), 2)
        self.assertEqual(edit(tree / "port/parity/passing.txt", **me), 2)
        self.assertEqual(edit(self.repo / "crates/hap-core/src/lib.rs", **me), 2)
        self.assertEqual(bash("python3 x/port.py merge a 1234567", **me), 2)

    def test_scheduling(self):
        self.assertEqual(self.port("ready")[1].split(), ["a", "b"], "c overlaps a")
        self.assertEqual(self.port("start", "a", "b")[0], 0)
        self.assertNotEqual(self.port("start", "c")[0], 0)
        self.port("block", "a", 'needs "x" first')
        self.assertIn('note = "needs \\"x\\" first"', (self.repo / "port/items/a.toml").read_text())
        self.assertEqual(self.port("ready")[1].split(), ["c"])
        self.assertEqual(self.port("supersede", "a", "c")[0], 0)

    def test_gate_and_merge(self):
        lesson = "Nothing new, the item was routine."
        run(["git", "init", "-q", "--bare", "-b", "main", str(self.tmp / "remote")], self.tmp)
        self.git("remote", "add", "origin", str(self.tmp / "remote"))
        self.port("start", "a")
        tree = self.worktree("a")
        stop = lambda msg="done": self.hook("implementer_gate", cwd=str(tree), agent_type="implementer", last_assistant_message=msg)
        self.assertIn("trailer", stop()[1])
        lib = tree / "crates/hap-core/src/lib.rs"
        lib.write_text("//! Bad.\npub fn  x( ){}\n")
        self.git("commit", "-qam", "Add x\n\nItem: a", cwd=tree)
        code, out = stop()
        self.assertEqual(code, 2)
        self.assertIn("cargo fmt", out)
        self.assertEqual(stop("BLOCKED: no idea")[0], 0)
        reviewed = self.git("rev-parse", "HEAD", cwd=tree)
        self.assertIn("NOT MERGED", self.port("merge", "a", reviewed, "--lesson", lesson)[1])
        lib.write_text("//! Good.\n")
        self.git("commit", "-qam", "Fix\n\nItem: a", cwd=tree)
        self.assertIn("Improvement:", stop()[1], "learning is mandatory")
        self.assertEqual(stop("done\nImprovement: added skill x")[0], 0)
        self.assertIn("--lesson", self.port("merge", "a", reviewed)[1])
        self.assertIn("review the difference", self.port("merge", "a", reviewed, "--lesson", lesson)[1])
        (self.repo / "docs/DEVIATIONS.md").write_text("moved\n")
        self.git("commit", "-qam", "main moved")
        code, out = self.port("merge", "a", self.git("rev-parse", "HEAD", cwd=tree), "--lesson", lesson)
        self.assertEqual(code, 0, out)
        self.assertIn('"formatting differs": 1', (self.repo / "port/lessons.jsonl").read_text())
        self.assertEqual((self.repo / "crates/hap-core/src/lib.rs").read_text(), "//! Good.\n")
        self.assertIn('status = "done"', (self.repo / "port/items/a.toml").read_text())
        self.assertFalse(tree.exists())
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("rev-parse", "main"), self.git("rev-parse", "main", cwd=self.tmp / "remote"), "published")
        self.git("remote", "set-url", "origin", str(self.tmp / "gone"))
        code, out = self.port("supersede", "c", "b")
        self.assertEqual(code, 0, "a failed push does not stop the work")
        self.assertIn("push failed", out)

    def test_c_dependencies(self):
        """What can be built counts, however it is pulled in; a name that is only in Cargo.lock does not."""
        def crate(name, more=""):
            home = self.tmp / "ext" / name
            (home / "src").mkdir(parents=True, exist_ok=True)
            (home / "src/lib.rs").write_text("")
            (home / "Cargo.toml").write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n{more}\n[workspace]\n')
            return f'{{ path = "{home}"'
        ring = crate("ring", "[features]\nstd = []") + " }"
        tls = crate("tls", f'[features]\ndefault = ["std"]\nstd = ["ring?/std"]\nring = ["dep:ring"]\n[dependencies]\nring = {{ path = "{self.tmp}/ext/ring", optional = true }}')
        manifest = self.repo / "crates/hap-core/Cargo.toml"
        plain = manifest.read_text()
        check = ("import sys; sys.path.insert(0, '.claude/skills/catch-up/scripts'); import common; "
                 "print(common.policy(common.MAIN))")

        def verdict(more):
            manifest.write_text(plain + more)
            return run([sys.executable, "-B", "-c", check], self.repo)[1].strip()
        self.assertEqual(verdict(f"[dependencies]\ntls = {tls} }}\n"), "[]", "optional and never turned on")
        self.assertIn('name = "ring"', (self.repo / "Cargo.lock").read_text())
        for how in (f"[dependencies]\nring = {ring}\n",
                    f'[dependencies]\ntls = {tls}, features = ["ring"] }}\n',
                    f"[build-dependencies]\nring = {ring}\n",
                    f"[dev-dependencies]\nring = {ring}\n",
                    f"[target.'cfg(windows)'.dependencies]\nring = {ring}\n",
                    f'[features]\nx = ["tls/ring"]\n[dependencies]\ntls = {tls} }}\n',
                    f'[dependencies]\nother = {ring[:-2]}, package = "ring" }}\n'):
            self.assertIn("build or link C code: ring", verdict(how), how)
        self.assertIn("cannot be checked", verdict("[dependencies]\nmissing = { path = \"/nowhere\" }\n"))

    def test_bug_fixes(self):
        up = ROOT.parent / "upstream/haproxy"
        log = self.git("log", "--no-merges", "-400", "--format=%H %s", "--", "src", cwd=up).splitlines()
        fix = next(l.split()[0] for l in log if l.split()[1].startswith("BUG/"))
        other = next(l.split()[0] for l in log if l.split()[1].startswith("MINOR"))
        script = [sys.executable, "-B", str(self.repo / ".claude/skills/catch-up/scripts/port.py"), "decide"]
        decide = lambda **e: run(script, self.repo, json.dumps([{"reason": "a | reason", **e}]))
        self.assertIn("fixes a bug", decide(sha=fix, decision="not-applicable")[1])
        self.assertIn("fixes a bug", decide(sha=fix, decision="already-correct")[1])
        self.assertIn("evidence", decide(sha=fix, decision="not-affected")[1])
        self.assertEqual(decide(sha=other, decision="not-applicable")[0], 0)
        self.assertEqual(decide(sha=fix, decision="later")[0], 0)
        self.assertNotIn("final decision", self.port("status")[1])
        everything = [s["id"] for s in json.loads((self.repo / "docs/analysis/subsystems.json").read_text())] + ["unknown"]
        item = self.repo / "port/items/a.toml"
        item.write_text(item.read_text().replace("subsystems = []", f"subsystems = {json.dumps(everything)}").replace('"ready"', '"done"'))
        self.assertIn("1 bug fixes put off earlier", self.port("status")[1])
        self.assertIn("`later` is not possible", decide(sha=fix, decision="later")[1])
        code, out = decide(sha=fix, decision="not-affected", evidence="crates/x.rs")
        self.assertEqual(code, 0, out)
        page = (self.repo / "docs/NOT-AFFECTED.md").read_text()
        self.assertIn(fix[:9], page)
        self.assertIn("a \\| reason", page)
        self.assertNotIn(other[:9], page)
        self.assertEqual(self.git("status", "--porcelain", "docs"), "", "the page is committed with the decision")

    def test_version_lines(self):
        (self.repo / "port/lines.json").write_text(json.dumps({"3.5": {"support": "stable", "release": "3.5.2"}}))
        self.git("commit", "-qam", "lines", "--allow-empty")
        run(["git", "init", "-q", "--bare", "-b", "main", str(self.tmp / "remote")], self.tmp)
        self.git("remote", "add", "origin", str(self.tmp / "remote"))
        self.git("push", "-q", "origin", "main")
        self.assertIn("not maintained upstream", self.port("cut", "3.1")[1])
        self.assertIn("would inherit its gaps", self.port("cut", "3.5")[1])
        self.assertFalse((self.tmp / "repo-3.5").exists())
        self.git("tag", "v3.5.0")
        self.git("push", "-q", "origin", "v3.5.0")
        code, out = self.port("cut", "3.5")
        self.assertEqual(code, 0, out)
        line = self.tmp / "repo-3.5"
        self.assertEqual(self.git("branch", "--show-current", cwd=line), "3.5")
        config = (line / "port/config.toml").read_text()
        for expected in ('"3.5"', "haproxy-3.5.git", "../upstream/ref-3.5"):
            self.assertIn(expected, config)
        self.assertEqual(list((line / "port/items").iterdir()), [], "plans of another version do not carry over")
        script = str(line / ".claude/skills/catch-up/scripts/port.py")
        self.assertIn("run bootstrap", run([sys.executable, "-B", script, "status"], line)[1])
        (line / "port/lines.json").write_text("{}")
        self.assertIn("goal met", run([sys.executable, "-B", script, "status"], line)[1], "end of life ends the work")


if __name__ == "__main__":
    unittest.main(verbosity=2)
