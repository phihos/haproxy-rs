#!/usr/bin/env python3
"""Deterministic steps of the catch-up loop. Claude plans, writes and reviews;
this measures, records and merges.

  bootstrap              fetch and build the C reference and VTest, record the baseline
  lines                  refresh the supported HAProxy versions and show how far each branch is
  cut VERSION            create the branch and checkout of a supported stable version
  wait-line VERSION      return when that version's own run has ended
  where                  locations of the upstream clone, the reference and VTest
  status [TARGET]        what is left before the goal is met
  pending [N]            next N upstream commits without a decision (default 20)
  decide < JSON          record decisions: [{"sha", "decision", "reason", "item"?, "evidence"?}]
  advance [REF]          move the pin once everything up to REF is decided
  ready                  items that can start now, without overlapping files
  start ITEM...          mark as active and commit, so worktrees contain the item
  requeue ITEM           no agent works on it any more; make it ready again
  block ITEM REASON      it failed; the reason must lead to a different plan
  supersede ITEM BY...   other items cover it now
  check [ITEM]           all gates on the current checkout
  merge ITEM SHA --lesson TEXT
                         SHA is the commit you reviewed; TEXT is what this item taught the
                         loop and which skill now says so, or why nothing changes; rebase the item's branch, run the gates, fast-forward main
  lessons                recorded lessons, and what the gates refused most often
  parity                 run everything the reference passes and raise the ratchet
  progress               history of these measurements
  release                tag main with the upstream version, once it is matched
  goal set SESSION TARGET [--hours H] [--items N] | goal stop
"""
from __future__ import annotations

import argparse
import json
import html
import re
import shutil
import sys
import time
import urllib.request
from collections import Counter

import configs
import messages
import strict
import vtc
from common import (BRANCH, CFG, GIT_DIR, LINE, MAIN, PORT, REFERENCE, UPSTREAM, VTEST, branch_policy, gates, git, items, load, locked,
                    ratchet, reference_tests, run_vtc, save, sh, top, write_ratchet)
from pathlib import Path

STATE, GOAL = PORT / "upstream.json", GIT_DIR / "port-goal.json"
DECISIONS = {"port", "not-applicable", "not-affected", "already-correct", "later"}
FIX_DECISIONS = {"port", "not-affected", "later"}  # a bug is transferred, proven impossible here, or still ahead of us
NOT_AFFECTED = MAIN / "docs/NOT-AFFECTED.md"
SOURCE = ("src/", "include/", "reg-tests/", "doc/configuration", "doc/management")


def commit(message: str) -> None:
    paths = [p for p in ("port", "crates/hap-core/VERSION", "docs/NOT-AFFECTED.md") if (MAIN / p).exists()]
    git("add", "-A", *paths, cwd=MAIN)
    if git("diff", "--cached", "--name-only", cwd=MAIN):
        git("commit", "-q", "-m", message, cwd=MAIN)
        push()


def push(*refs: str) -> None:
    """Publish main and release tags. Offline work goes on; the next push catches up."""
    if "origin" not in git("remote", cwd=MAIN).split():
        return
    for wait in (0, 2, 5, 10):
        time.sleep(wait)
        done = sh(["git", "push", "-q", "origin", *(refs or (BRANCH,))], MAIN, check=False, env={"GIT_TERMINAL_PROMPT": "0"})
        if done.returncode == 0:
            return
        if "[rejected]" in done.stdout:  # someone else pushed; never overwrite that
            break
    print(f"WARNING: push failed, continuing without it. Tell the user:\n{done.stdout[-600:]}")


def resolve(target: str) -> str:
    if target == "latest":
        target = f"{CFG['upstream_remote']}/{CFG['upstream_branch']}"
    return git("rev-parse", f"{target}^{{commit}}", cwd=UPSTREAM)


def undecided(target: str) -> list[str]:
    state = load(STATE, {})
    shas = git("rev-list", "--reverse", "--no-merges", f"{state['pinned']}..{target}", cwd=UPSTREAM).split()
    return [s for s in shas if s not in state["commits"]]


def subject(sha: str) -> str:
    return git("log", "-1", "--format=%s", sha, cwd=UPSTREAM)


def is_fix(sha: str) -> bool:
    return subject(sha).startswith(("BUG", "SECURITY", "CRITICAL"))


def owners() -> dict[str, str]:
    return {f: s["id"] for s in load(MAIN / "docs/analysis/subsystems.json", []) for f in s["c_files"]}


def ported() -> set[str]:
    return {s for i in items().values() if i["status"] == "done" for s in i["subsystems"]}


def subsystems_of(sha: str, owner: dict[str, str]) -> list[str]:
    files = git("show", "--name-only", "--format=", sha, cwd=UPSTREAM).splitlines()
    return sorted({owner.get(f, "unknown") for f in files if f.startswith(("src/", "include/"))})


def due_again() -> list[str]:
    """Fixes put off until their subsystem is ported, which now is."""
    done = ported()
    return [s for s, c in load(STATE, {}).get("commits", {}).items()
            if c["decision"] == "later" and c.get("fix") and set(c["subsystems"]) <= done]


# --- reference ---------------------------------------------------------------

def build_openssl(prefix: Path) -> None:
    """A private static build. Distributions still ship OpenSSL without the QUIC API HAProxy uses."""
    if (prefix / "lib/libssl.a").exists():
        return
    source = prefix.with_name(prefix.name + "-src")
    if not source.exists():
        git("clone", "-q", "--depth", "1", "-b", CFG["openssl"], "https://github.com/openssl/openssl.git", str(source), cwd=prefix.parent)
    sh(["./Configure", "no-shared", "no-tests", "no-docs", "no-apps", f"--prefix={prefix}", "--openssldir=/usr/lib/ssl",
        "--libdir=lib"], source)
    sh(["make", "-j4", "build_sw"], source)
    sh(["make", "install_dev"], source)


def make_options() -> list[str]:
    known = (REFERENCE / "Makefile").read_text()  # older versions lack some options
    options = [o for o in CFG["make"] if o.split("=")[0] in known]
    ssl = UPSTREAM.parent / CFG["openssl"]
    if "define HAVE_OPENSSL_QUIC\n" in (REFERENCE / "include/haproxy/openssl-compat.h").read_text():
        build_openssl(ssl)
        options = [o for o in options if "QUIC_OPENSSL_COMPAT" not in o]
        options += [f"SSL_INC={ssl}/include", f"SSL_LIB={ssl}/lib"]
    elif not any("QUIC_OPENSSL_COMPAT" in o for o in options):
        options = [o for o in options if "QUIC" not in o]  # this version only knows forks of OpenSSL for QUIC
    return options


def build_reference(sha: str) -> None:
    if not REFERENCE.exists():
        git("clone", "-q", str(UPSTREAM), str(REFERENCE), cwd=REFERENCE.parent)
    # The clone's remote branches, not only its local one, which never moves.
    git("fetch", "-q", "--tags", "origin", "+refs/remotes/*:refs/upstream/*", cwd=REFERENCE)
    git("checkout", "-q", "--detach", sha, cwd=REFERENCE)
    sh(["make", "-j4", *make_options()], REFERENCE)
    # The version is observable (-v, version_atleast(), stats), so it is mirrored too.
    version = re.search(r"version (\S+) (\d{4}/\d\d/\d\d)", sh([str(REFERENCE / "haproxy"), "-v"], REFERENCE).stdout)
    (MAIN / "crates/hap-core/VERSION").write_text(f"{version[1]}\n{version[2]}\n")
    results = run_vtc(vtc.discover(REFERENCE), REFERENCE / "haproxy")
    strict.expected(REFERENCE, messages.build(REFERENCE, make_options()))
    save(PORT / "parity/reference.json", {t: r.status for t, r in results.items()})
    # Tests that upstream removed or that now need more must not hold the ratchet.
    write_ratchet("passing.txt", ratchet(MAIN, "passing.txt") & set(reference_tests()))
    print(f"reference is HAProxy {version[1]}, tests: {dict(Counter(r.status for r in results.values()))}")


def bootstrap(args) -> None:
    need = [t for t in ("cargo", "make", "cc", "socat", "git") if not shutil.which(t)]
    need += [h for h in ("openssl/ssl.h", "pcre2.h", "lua5.4/lua.h") if not Path("/usr/include", h).exists()]
    if need:
        sys.exit(f"missing: {', '.join(need)} (Debian: apt-get install build-essential socat libssl-dev libpcre2-dev liblua5.4-dev)")
    UPSTREAM.parent.mkdir(parents=True, exist_ok=True)
    if not UPSTREAM.exists():
        git("clone", "-q", CFG["dev_url"], str(UPSTREAM), cwd=UPSTREAM.parent)
    if CFG["upstream_remote"] not in git("remote", cwd=UPSTREAM).split():
        git("remote", "add", CFG["upstream_remote"], CFG["upstream_url"], cwd=UPSTREAM)
    git("fetch", "-q", "--tags", CFG["upstream_remote"], cwd=UPSTREAM)
    if not VTEST.exists():
        sh(["sh", str(UPSTREAM / "scripts/build-vtest.sh")], UPSTREAM, env={"DESTDIR": str(VTEST.parent)})
    state = load(STATE, {"pinned": resolve("latest"), "commits": {}})
    save(STATE, state)
    build_reference(state["pinned"])
    commit(f"Record the baseline of HAProxy {(MAIN / 'crates/hap-core/VERSION').read_text().split()[0]}")


# --- following upstream --------------------------------------------------------

def pending(args) -> None:
    git("fetch", "-q", "--tags", CFG["upstream_remote"], cwd=UPSTREAM)
    state, target = load(STATE, {}), resolve(args.target)
    owner, done = owners(), ported()
    if again := due_again():
        print("Fixes put off earlier whose subsystems are ported now. Decide each for good (`port` or `not-affected`):")
        for sha in again:
            print(sha, subject(sha))
        print()
    shown, auto = 0, 0
    for sha in undecided(target):
        files = git("show", "--name-only", "--format=", sha, cwd=UPSTREAM).splitlines()
        relevant = [f for f in files if f.startswith(SOURCE)]
        if not relevant:  # CI, build scripts, C developer tools
            state["commits"][sha] = {"decision": "not-applicable", "reason": "no source, test or user documentation change"}
            auto += 1
            continue
        if shown == args.count:
            break
        shown += 1
        subs = sorted({owner.get(f, "unknown") for f in relevant if f.startswith(("src/", "include/"))})
        print(sha, git("log", "-1", "--format=%s", sha, cwd=UPSTREAM))
        print("   ", ", ".join(f"{s} ({'ported' if s in done else 'not ported'})" for s in subs) or "tests or docs only")
        print("   ", " ".join(relevant[:12]))
        if LINE != "dev":
            print("   ", backport_hint(sha))
    save(STATE, state)
    print(f"{shown} shown, {auto} recorded automatically as not touching source, {len(undecided(target))} undecided in total")


def backport_hint(sha: str) -> str:
    """Stable commits are backports; main usually has the port already."""
    origin = re.findall(r"cherry picked from commit ([0-9a-f]{40})", git("show", "-s", "--format=%B", sha, cwd=UPSTREAM))
    if not origin:
        return "not a backport"
    state = json.loads(git("show", "origin/main:port/upstream.json", cwd=MAIN))
    known = state["commits"].get(origin[0])  # the first line names the commit in the development branch
    if known is None:
        return f"backport of {origin[0]}, older than main's first pin: compare the code"
    return f"backport of {origin[0]}: main decided {known['decision']} ({known.get('item') or known['reason']})"


def decide(args) -> None:
    state, known, owner, done = load(STATE, {}), items(), owners(), ported()
    entries = json.load(sys.stdin)
    for e in entries:
        problem = None
        known_sha = sh(["git", "cat-file", "-e", f"{e['sha']}^{{commit}}"], UPSTREAM, check=False).returncode == 0
        if not known_sha:
            problem = "unknown commit"
        elif is_fix(e["sha"]) and e.get("decision") not in FIX_DECISIONS:
            problem = f"this fixes a bug, so the decision must be one of {sorted(FIX_DECISIONS)}"
        elif e.get("decision") == "not-affected" and not e.get("evidence"):
            problem = "`not-affected` needs `evidence`: the Rust code (path) or the test that shows the bug cannot occur"
        elif e.get("decision") == "later" and set(subsystems_of(e["sha"], owner)) <= done:
            problem = "all its subsystems are ported, so `later` is not possible"
        elif e.get("decision") not in DECISIONS:
            problem = f"decision must be one of {sorted(DECISIONS)}"
        elif not e.get("reason"):
            problem = "a reason is required"
        elif e["decision"] == "port" and e.get("item") not in known:
            problem = "`port` needs the id of an existing file in port/items/"
        if problem:
            sys.exit(f"{e.get('sha')}: {problem}; nothing was recorded")
    for e in entries:
        sha = git("rev-parse", e["sha"], cwd=UPSTREAM)
        state["commits"][sha] = {k: e[k] for k in ("decision", "reason", "item", "evidence") if e.get(k)}
        if is_fix(sha):
            state["commits"][sha] |= {"fix": True, "subject": subject(sha), "subsystems": subsystems_of(sha, owner)}
    save(STATE, state)
    document_not_affected(state)
    commit("Record decisions on upstream commits")
    print(dict(Counter(e["decision"] for e in entries)))


def document_not_affected(state: dict) -> None:
    """Upstream bugs that do not exist in this version of the port, for users who look for a fix."""
    cell = lambda text: " ".join(text.split()).replace("|", "\\|")
    found = [(s, c) for s, c in state["commits"].items() if c["decision"] == "not-affected" and c.get("fix")]
    dates = {s: git("log", "-1", "--format=%cs", s, cwd=UPSTREAM) for s, _ in found}
    rows = [f"| {dates[s]} | `{s[:9]}` {cell(c['subject'])} | {cell(c['reason'])} | {cell(c['evidence'])} |"
            for s, c in sorted(found, key=lambda e: (dates[e[0]], e[0]), reverse=True)]
    NOT_AFFECTED.write_text(
        "# HAProxy bugs that do not occur here\n\n"
        "Fixes from upstream that needed no change, because the bug cannot happen in this implementation. Other fixes are\n"
        "ported, or come with the part they belong to; `port/upstream.json` has the decision on every commit. Written by `port.py decide`, do not edit.\n\n"
        "| Date | Upstream fix | Why it does not occur | Evidence |\n|---|---|---|---|\n" + "".join(r + "\n" for r in rows))


def advance(args) -> None:
    state, target = load(STATE, {}), resolve(args.target)
    if left := undecided(target):
        sys.exit(f"{len(left)} commits up to {args.target} have no decision yet")
    if sh(["git", "merge-base", "--is-ancestor", state["pinned"], target], UPSTREAM, check=False).returncode:
        sys.exit("the target does not descend from the pinned commit")
    build_reference(target)
    state["pinned"] = target
    save(STATE, state)
    commit(f"Follow HAProxy to {git('describe', '--tags', target, cwd=UPSTREAM)}")


# --- items ---------------------------------------------------------------------

def ready_items() -> list[str]:
    todo = items()
    out, busy = [], []
    for name, i in sorted(todo.items(), key=lambda kv: (kv[1]["priority"], kv[0])):
        if i["status"] == "active":
            busy += i["touches"]
    for name, i in sorted(todo.items(), key=lambda kv: (kv[1]["priority"], kv[0])):
        if i["status"] != "ready" or any(todo.get(d, {}).get("status") != "done" for d in i["depends_on"]):
            continue
        if any(a.startswith(b) or b.startswith(a) for a in i["touches"] for b in busy):
            continue
        out.append(name)
        busy += i["touches"]
    return out


def item_problems() -> list[str]:
    todo, passing, out = items(), set(reference_tests()), []
    fields = {"title", "status", "priority", "depends_on", "touches", "subsystems", "vtc", "details"}
    for name, i in todo.items():
        if missing := fields - i.keys():
            out.append(f"{name}: missing {sorted(missing)}")
            continue
        if bad := [t for t in i["vtc"] if t not in passing]:
            out.append(f"{name}: the reference does not pass {bad}")
        if bad := [d for d in i["depends_on"] if d not in todo or todo[d].get("status") == "superseded"]:
            out.append(f"{name}: unknown or superseded dependencies {bad}")
        if i["status"] not in ("ready", "active", "done", "blocked", "superseded") or not i["touches"]:
            out.append(f"{name}: bad status or empty touches")
    return out


def ready(args) -> None:
    if problems := item_problems():
        sys.exit("fix port/items first:\n" + "\n".join(problems))
    print("\n".join(ready_items()) or "nothing is ready")


def mark(args) -> None:
    if problems := item_problems():
        sys.exit("fix port/items first:\n" + "\n".join(problems))
    if args.command == "start":
        if bad := [n for n in args.names if n not in ready_items()]:
            sys.exit(f"cannot start now (dependencies, status or overlapping files): {bad}")
        for name in args.names:
            set_status(name, "active")
    elif args.command == "requeue":
        for name in args.names:
            set_status(name, "ready")
    else:
        name, *rest = args.names
        if not rest:
            sys.exit("give the reason" if args.command == "block" else "name the items that cover it")
        if args.command == "supersede" and (bad := [n for n in rest if n not in items() or n == name]):
            sys.exit(f"no such items: {bad}")
        set_status(name, "blocked" if args.command == "block" else "superseded", " ".join(rest))
    with locked("merge"):
        commit(f"{args.command.capitalize()} {', '.join(args.names[:1] if args.command in ('block', 'supersede') else args.names)}")


def set_status(name: str, status: str, note: str = "") -> None:
    file = PORT / "items" / f"{name}.toml"
    line = f'status = "{status}"' + (f"\nnote = {json.dumps(note)}" if note else "")
    text = re.sub(r"^note\s*=.*\n", "", file.read_text(), count=1, flags=re.M)
    file.write_text(re.sub(r"^status\s*=.*$", lambda _: line, text, count=1, flags=re.M))


def refusals(item: str | None = None) -> dict[str, int]:
    """How often the implementer gate refused, by kind of problem."""
    file = GIT_DIR / "port-refusals.jsonl"
    rows = [json.loads(l) for l in file.read_text().splitlines()] if file.exists() else []
    return dict(Counter(k for r in rows if item in (None, r["item"]) for k in r["kinds"]).most_common())


def lessons(args) -> None:
    file = PORT / "lessons.jsonl"
    rows = [json.loads(l) for l in file.read_text().splitlines()] if file.exists() else []
    for r in rows[-15:]:
        print(f"- {r['item']} (refused {sum(r['refusals'].values())}x): {r['lesson']}")
    print("refusals by kind:", refusals())
    skills = git("log", "-8", "--format=%h %s", "--", ".claude/skills", ".claude/agents", cwd=MAIN)
    print(f"latest changes to skills and agents:\n{skills}")


def merge(args) -> None:
    item = items().get(args.item) or sys.exit("no such item")
    tree = next((Path(t) for t in re.findall(r"^worktree (.+)$", git("worktree", "list", "--porcelain", cwd=MAIN), re.M)
                 if Path(t) != MAIN and f"Item: {args.item}" in git("log", "--format=%B", f"{BRANCH}..HEAD", cwd=Path(t)).splitlines()), None)
    if tree is None:
        sys.exit(f"no worktree has commits with the trailer `Item: {args.item}`")
    if len(args.lesson.split()) < 4:
        sys.exit("--lesson: say what the item taught the loop and which skill changed, or why nothing needs to")
    head = git("rev-parse", "HEAD", cwd=tree)
    if not head.startswith(args.sha) or len(args.sha) < 7:
        sys.exit(f"the branch is at {head[:12]}, not at the commit you reviewed; review the difference first")
    with locked("merge"):
        if git("branch", "--show-current", cwd=MAIN) != BRANCH:
            sys.exit(f"the main checkout is not on {BRANCH}")
        if sh(["git", "rebase", BRANCH], tree, check=False).returncode:
            files = git("diff", "--name-only", "--diff-filter=U", cwd=tree)
            git("rebase", "--abort", cwd=tree, check=False)
            sys.exit(f"conflict with {BRANCH} in:\n{files}\nAsk the implementer to rebase onto {BRANCH} and resolve it.")
        # Gate the exact tree that will land.
        if errors := branch_policy(tree) + gates(tree, item["vtc"], item.get("strict", [])):
            sys.exit("NOT MERGED\n\n" + "\n\n".join(errors))
        branch = git("branch", "--show-current", cwd=tree)
        git("merge", "-q", "--ff-only", branch, cwd=MAIN)
        write_ratchet("passing.txt", ratchet(MAIN, "passing.txt") | set(item["vtc"]))
        set_status(args.item, "done")
        with (PORT / "lessons.jsonl").open("a") as f:
            f.write(json.dumps({"item": args.item, "refusals": refusals(args.item), "lesson": args.lesson}) + "\n")
        commit(f"Mark {args.item} as done")
        if GOAL.exists():
            goal = load(GOAL, {})
            save(GOAL, {**goal, "merged": goal.get("merged", 0) + 1, "since_retro": goal.get("since_retro", 0) + 1})
        git("worktree", "remove", "--force", "--force", str(tree), cwd=MAIN)
        git("branch", "-D", branch, cwd=MAIN)
    print(f"merged {args.item}")


def features(exe: Path) -> set[str]:
    """`+NAME` and `-NAME` from the feature list of -vv, with the version it claims."""
    out = sh([str(exe), "-vv"], MAIN, check=False).stdout
    listed = re.search(r"^Feature list : (.*)$", out, re.M)
    version = re.search(r"version (\S+)", out)
    return set(listed[1].split() if listed else []) | {f"version {version[1] if version else 'unknown'}"}


def keywords(exe: Path) -> set[str]:
    """Every registered keyword, with its section, as `haproxy -dKall` lists them."""
    out, section = set(), ""
    for line in sh([str(exe), "-dKall", "-q", "-c", "-f", "/dev/null"], MAIN, check=False).stdout.splitlines():
        if line.startswith("# List of registered"):
            section = line.removeprefix("# List of registered ").rstrip(":")
        elif line.strip() and section:
            out.add(f"{section}: {' '.join(line.split())}")
    return out


# --- measuring -----------------------------------------------------------------

def check(args) -> None:
    here = top(Path.cwd())
    item = items(here)[args.item] if args.item else {}
    errors = gates(here, item.get("vtc", []), item.get("strict", []))
    if here != MAIN:
        errors += branch_policy(here)
    sys.exit("\n\n".join(errors)) if errors else print("all gates pass")


def blockers(results: dict, exe: Path) -> list[dict]:
    """What keeps the tests from passing, by how many need it. `alone`: tests that lack nothing else."""
    lacking = features(REFERENCE / "haproxy") - features(exe)
    needs = {}
    for name, r in results.items():
        if r.status != "pass":
            causes = [c for c in r.causes if not c.startswith("feature ") or "+" + c.removeprefix("feature ") in lacking]
            needs[name] = causes or ["runs, but behaves differently"]
    count = Counter(c for causes in needs.values() for c in causes)
    alone = Counter(causes[0] for causes in needs.values() if len(causes) == 1)
    return [{"cause": c, "tests": n, "alone": alone[c], "examples": [t for t, causes in needs.items() if c in causes][:3]}
            for c, n in sorted(count.items(), key=lambda kv: (-alone[kv[0]], -kv[1], kv[0]))]


def parity(args) -> None:
    sh(["cargo", "build", "--workspace", "--quiet"], MAIN)
    exe, before = MAIN / "target/debug/haproxy", ratchet(MAIN, "passing.txt")
    if sh([str(exe), "-vv"], MAIN, check=False).returncode:
        results = {t: vtc.Result(t, "fail", 0, "the binary does not even run -vv") for t in reference_tests()}
    else:
        results = run_vtc(before, exe)
        results |= run_vtc(set(reference_tests()) - before, exe, jobs=CFG["vtc_jobs_failing"])
    good = {t for t, r in results.items() if r.status == "pass"}
    diffs = configs.compare(None, REFERENCE / "haproxy", exe, REFERENCE, MAIN)
    same = {n for n, d in diffs.items() if not d}
    write_ratchet("passing.txt", before | good)
    write_ratchet("passing-configs.txt", ratchet(MAIN, "passing-configs.txt") | same)
    save(PORT / "parity/failing.json", {t: f"{r.status}: {r.detail[:300]}" for t, r in results.items() if t not in good}
         | {n: d[:1200] for n, d in diffs.items() if d})
    theirs, ours = keywords(REFERENCE / "haproxy"), keywords(exe)
    missing, extra = theirs - ours, ours - theirs
    save(PORT / "parity/missing-keywords.json", sorted(missing))
    save(PORT / "parity/extra-keywords.json", sorted(extra))
    save(PORT / "parity/feature-differences.json", {
        "reference": sorted(features(REFERENCE / "haproxy") - features(exe)), "ours": sorted(features(exe) - features(REFERENCE / "haproxy"))})
    strictness = strict.compare(None, REFERENCE, exe)
    exact = {n for n, d in strictness.items() if not d}
    write_ratchet("passing-strict.txt", (ratchet(MAIN, "passing-strict.txt") & strictness.keys()) | exact)
    save(PORT / "parity/strictness-gaps.json", dict(Counter(strict.group(n) for n, d in strictness.items() if d).most_common()))
    silent = messages.measure(MAIN, REFERENCE, sorted(strict.home_of(REFERENCE)[0].glob("coverage/*")), make_options())
    save(PORT / "parity/uncompared-messages.json", silent)
    save(PORT / "parity/test-blockers.json", blockers(results, exe))
    real = [n for n in strictness if n.startswith("vtc")]
    answers = strict.expected(REFERENCE)[1]
    valid = {n for n in strictness if answers[n].startswith("exit=0\n")}
    with (PORT / "parity/progress.jsonl").open("a") as history:
        history.write(json.dumps({
            "time": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "commit": git("rev-parse", "--short", "HEAD", cwd=MAIN),
            "configs": [len(exact), len(strictness)], "valid_configs": [len(exact & valid), len(valid)],
            "test_suite_configs": [len(exact.intersection(real)), len(real)],
            "tests": [len(good), len(results)], "uncompared_messages": len(silent), "missing_keywords": len(missing)}) + "\n")
    commit("Update parity")
    print(f"parser strictness: {len(exact)}/{len(strictness)} configurations with the same messages and exit code")
    print(f"messages of the reference that no comparison provokes: {len(silent)}")
    print(f"{len(missing)} registered keywords missing, {len(extra)} that this version does not have")
    print(f"tests {len(good)}/{len(results)} ({len(good - before)} new), config checks {len(same)}/{len(diffs)} identical")
    if lost := sorted(before - good):
        print("LOST: " + ", ".join(lost))


def progress(args) -> None:
    """The history of what `parity` measured."""
    file = PORT / "parity/progress.jsonl"
    print(f"{'time':<18} {'configs identical':<21} {'of the valid ones':<21} {'from the test suite':<21} {'tests':<15} messages not compared")
    for line in file.read_text().splitlines() if file.exists() else []:
        p = json.loads(line)
        cell = {k: f"{p[k][0]}/{p[k][1]} ({p[k][0] * 100 / max(p[k][1], 1):.1f}%)" for k in ("configs", "valid_configs", "test_suite_configs", "tests")}
        print(f"{p['time']}  {cell['configs']:<21} {cell['valid_configs']:<21} {cell['test_suite_configs']:<21} {cell['tests']:<15} {p['uncompared_messages']}")


def remaining(target: str) -> list[str]:
    """Everything between here and the goal. Empty: the goal is met."""
    if LINE != "dev" and not supported().get(LINE):
        return []  # unmaintained upstream: nothing more is done here
    state, out, todo = load(STATE, None), [], items()
    if state is None or not (REFERENCE / "haproxy").exists():
        return ["the reference is not built; run bootstrap"]
    sha = resolve(target)
    if left := undecided(sha):
        out.append(f"{len(left)} upstream commits without a decision")
    if state["pinned"] != sha:
        out.append(f"the pin is behind {target}")
    open_items = Counter(i["status"] for i in todo.values() if i["status"] not in ("done", "superseded"))
    if open_items:
        out.append(f"open work items: {dict(open_items)}")
    tests = set(reference_tests())
    if missing := tests - ratchet(MAIN, "passing.txt") - set(CFG.get("accepted_failures", [])):
        out.append(f"{len(missing)} of {len(tests)} reference tests do not pass")
    cases = set(configs.cases(REFERENCE, MAIN))
    if missing := cases - ratchet(MAIN, "passing-configs.txt"):
        out.append(f"{len(missing)} of {len(cases)} config checks differ")
    exact = strict.recorded(REFERENCE)
    if not exact:
        out.append("parser strictness was never recorded; run bootstrap")
    if missing := exact - ratchet(MAIN, "passing-strict.txt"):
        out.append(f"{len(missing)} of {len(exact)} strictness cases: other messages or exit code than the reference")
    if silent := load(PORT / "parity/uncompared-messages.json", ["?"]):
        out.append(f"{len(silent) if silent != ['?'] else 'unmeasured'} messages of the reference that no comparison provokes and no reason excuses")
    missing = load(PORT / "parity/missing-keywords.json", None)
    if missing is None or missing:
        out.append("parity was never measured" if missing is None else f"{len(missing)} registered keywords missing")
    if extra := load(PORT / "parity/extra-keywords.json", []):
        out.append(f"{len(extra)} registered keywords that this version does not have")
    if differ := load(PORT / "parity/feature-differences.json", {"reference": ["never measured"]})["reference"]:
        out.append(f"feature list of -vv differs: {' '.join(differ)}")
    if again := due_again():
        out.append(f"{len(again)} bug fixes put off earlier need a final decision, their subsystems are ported now")
    done = ported()
    skip = set(CFG.get("not_ported", []))
    every = {s["id"] for s in load(MAIN / "docs/analysis/subsystems.json", [])
             if not s["c_files"] or any((REFERENCE / f).exists() for f in s["c_files"])}
    if missing := sorted(every - done - skip):
        out.append(f"{len(missing)} subsystems without finished work: {', '.join(missing)}")
    if LINE == "dev" and not out:  # stable branches are cut from finished work, newest first
        out = [f"version {v}: {s}" for v in supported() if (s := line_state(v)) != "matched"]
    return out


# --- version lines -------------------------------------------------------------

def supported() -> dict[str, dict]:
    """Stable versions upstream still maintains, newest first. Others are not reimplemented."""
    lines = load(PORT / "lines.json", {})
    return {v: lines[v] for v in sorted(lines, key=lambda v: [int(n) for n in v.split(".")], reverse=True)}


def checkout_of(version: str) -> Path:
    return MAIN.parent / f"{MAIN.name}-{version}"


def line_state(version: str) -> str:
    tree = checkout_of(version)
    if not (tree / "port").exists():
        exists = git("ls-remote", "--heads", "origin", version, cwd=MAIN, check=False).strip()
        return "branch exists, no checkout here" if exists else "no branch yet"
    out = sh([sys.executable, "-B", str(tree / ".claude/skills/catch-up/scripts/port.py"), "status"], tree, check=False).stdout
    left = [l[2:] for l in out.splitlines() if l.startswith("- ")]
    return "; ".join(left) if left else "matched" if "goal met" in out else out[-300:]


def lines(args) -> None:
    if LINE != "dev":
        sys.exit("run this on main")
    with urllib.request.urlopen(urllib.request.Request(CFG["versions_url"], headers={"User-Agent": "curl/8"}), timeout=30) as r:
        page = r.read().decode(errors="replace")
    found = {}
    for row in re.findall(r"<tr.*?</tr>", page, re.S | re.I):
        cells = [" ".join(html.unescape(re.sub(r"<[^>]+>", " ", c)).split())
                 for c in re.findall(r"<t[dh].*?</t[dh]>", row, re.S | re.I)]
        if len(cells) > 4 and re.fullmatch(r"\d+\.\d+", cells[0]) and "(" in cells[2]:
            found[cells[0]] = {"support": cells[2], "release": cells[3]}
    kept = {v: d for v, d in found.items() if "unmaintained" not in d["support"]}
    if len(found) < 10 or not 2 <= len(kept) <= 15:
        sys.exit(f"cannot read the version table of {CFG['versions_url']} any more; port/lines.json is unchanged")
    for gone in supported().keys() - kept.keys():
        print(f"{gone} is no longer maintained upstream: no further work on it")
    save(PORT / "lines.json", kept)
    commit("Update the supported HAProxy versions")
    for v, d in supported().items():
        print(f"{v:5} {d['release']:8} {d['support']:32} {line_state(v)}")


def cut(args) -> None:
    v, order, tree = args.version, list(supported()), checkout_of(args.version)
    if LINE != "dev":
        sys.exit("run this on main")
    if v not in order:
        sys.exit(f"{v} is not maintained upstream, so it is not reimplemented. Supported: {', '.join(order)}")
    if tree.exists():
        sys.exit(f"{tree} exists")
    url = git("remote", "get-url", "origin", cwd=MAIN, check=False)
    url = str(MAIN) if url.startswith("error") else url
    git("clone", "-q", url, str(tree), cwd=MAIN.parent)
    for key in ("user.name", "user.email"):
        if value := git("config", key, cwd=MAIN, check=False):
            git("config", key, value, cwd=tree)
    if git("ls-remote", "--heads", "origin", v, cwd=tree):
        git("checkout", "-q", v, cwd=tree)
        print(f"checked out the existing branch in {tree}; run its `port.py bootstrap`")
        return
    # Its own .0 release if we made it, else the next newer version: least to change.
    newer = order[order.index(v) - 1] if order.index(v) else "main"
    base = f"v{v}.0" if git("tag", "-l", f"v{v}.0", cwd=tree) else f"origin/{newer}"
    state = remaining("latest") if newer == "main" else [s] if (s := line_state(newer)) != "matched" else []
    if state and not (newer == "main" and all(s.startswith("version ") for s in state)) and not base.startswith("v"):
        shutil.rmtree(tree)
        sys.exit(f"{newer} is not matched yet, and {v} would inherit its gaps:\n" + "\n".join(state))
    git("checkout", "-q", "--no-track", "-b", v, base, cwd=tree)
    config = tree / "port/config.toml"
    text = config.read_text()
    for key, value in {"line": v, "branch": v, "upstream_remote": v, "reference": f"../upstream/ref-{v}",
                       "upstream_url": CFG["stable_url"].format(version=v)}.items():
        text = re.sub(rf'^({key}\s*=\s*)"[^"]*"', rf'\g<1>"{value}"', text, count=1, flags=re.M)
    config.write_text(text)
    # Everything measured or planned belongs to the version it was measured for.
    for old in [*(tree / "port/items").glob("*.toml"), tree / "port/upstream.json", tree / "port/lessons.jsonl", tree / "docs/NOT-AFFECTED.md",
                *(p for p in (tree / "port/parity").iterdir() if p.name not in ("passing.txt", "passing-configs.txt", "passing-strict.txt"))]:
        old.unlink(missing_ok=True)
    (tree / "port/items").mkdir(exist_ok=True)
    git("add", "-A", cwd=tree)
    git("commit", "-q", "-m", f"Start the {v} branch from {base.removeprefix('origin/')}", cwd=tree)
    print(f"created {tree} from {base}; run its `port.py bootstrap`, then its scripts/run.sh")


def wait_line(args) -> None:
    pid = GIT_DIR.parent.parent / f"{MAIN.name}-{args.version}/.git/port-run.pid"
    while pid.exists() and Path(f"/proc/{pid.read_text().strip()}").exists():
        time.sleep(20)
    print(f"{args.version}: {line_state(args.version)}")


def where(args) -> None:
    print(f"upstream clone: {UPSTREAM}\nC reference (source, tests, ./haproxy): {REFERENCE}\nvtest: {VTEST}")


def status(args) -> None:
    state = load(STATE, None)
    pin = git("describe", "--tags", state["pinned"], cwd=UPSTREAM, check=False) if state else "nothing yet"
    print(f"{BRANCH}: pinned to {pin}, target {args.target}")
    print("\n".join(f"- {r}" for r in remaining(args.target)) or "goal met")
    if GOAL.exists():
        print("active goal:", GOAL.read_text())


def release(args) -> None:
    pinned = load(STATE, {})["pinned"]
    tag = git("describe", "--tags", "--exact-match", pinned, cwd=UPSTREAM, check=False)
    if not tag.startswith("v"):
        sys.exit("the pinned commit is not an upstream release")
    if left := remaining(pinned):
        sys.exit("not matched yet:\n" + "\n".join(left))
    git("tag", "-a", tag, "-m", f"Matches HAProxy {tag}", cwd=MAIN)
    push(BRANCH, tag)
    print(f"tagged {tag}")


def goal(args) -> None:
    if args.action == "stop":
        GOAL.unlink(missing_ok=True)
        print("goal cleared")
        return
    session, target = args.rest
    if target != "latest":
        resolve(target)
    save(GOAL, {"session": session, "target": target, "deadline": time.time() + args.hours * 3600 if args.hours else None,
                "max_items": args.items, "merged": 0, "blocks": 0, "stalls": 0, "head": ""})
    limits = [f"{args.hours:g} h"] * bool(args.hours) + [f"{args.items} merged items"] * bool(args.items)
    print(f"goal: match HAProxy {target}; limit: {' or '.join(limits) or 'none, runs until it is met'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(required=True, metavar="command")
    for fn in (bootstrap, lines, where, ready, lessons, parity, progress, decide, release):
        sub.add_parser(fn.__name__).set_defaults(fn=fn)
    for fn in (status, advance, pending):
        p = sub.add_parser(fn.__name__)
        p.set_defaults(fn=fn)
        if fn is pending:
            p.add_argument("count", nargs="?", type=int, default=20)
        p.add_argument("target", nargs="?", default="latest")
    for name, fn in (("cut", cut), ("wait-line", wait_line)):
        p = sub.add_parser(name)
        p.add_argument("version")
        p.set_defaults(fn=fn)
    p = sub.add_parser("check")
    p.add_argument("item", nargs="?")
    p.set_defaults(fn=check)
    p = sub.add_parser("merge")
    p.add_argument("item")
    p.add_argument("sha")
    p.add_argument("--lesson", required=True)
    p.set_defaults(fn=merge)
    for name in ("start", "requeue", "block", "supersede"):
        p = sub.add_parser(name)
        p.add_argument("names", nargs="+")
        p.set_defaults(fn=mark, command=name)
    p = sub.add_parser("goal")
    p.add_argument("action", choices=["set", "stop"])
    p.add_argument("rest", nargs="*")
    p.add_argument("--hours", type=float, default=0)
    p.add_argument("--items", type=int, default=0)
    p.set_defaults(fn=goal)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
