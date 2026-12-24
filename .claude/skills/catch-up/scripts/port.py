#!/usr/bin/env python3
"""Deterministic steps of the catch-up loop. Claude plans, writes and reviews;
this measures, records and merges.

  bootstrap              fetch and build the C reference and VTest, record the baseline
  where                  locations of the upstream clone, the reference and VTest
  status [TARGET]        what is left before the goal is met
  pending [N]            next N upstream commits without a decision (default 20)
  decide < JSON          record decisions: [{"sha", "decision", "reason", "item"?}]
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
  release                tag main with the upstream version, once it is matched
  goal set SESSION TARGET [--hours H] [--items N] | goal stop
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from collections import Counter

import configs
import vtc
from common import (CFG, GIT_DIR, MAIN, PORT, REFERENCE, UPSTREAM, VTEST, branch_policy, gates, git, items, load, locked,
                    ratchet, reference_tests, run_vtc, save, sh, top, write_ratchet)
from pathlib import Path

STATE, GOAL = PORT / "upstream.json", GIT_DIR / "port-goal.json"
DECISIONS = {"port", "not-applicable", "already-correct", "later"}
SOURCE = ("src/", "include/", "reg-tests/", "doc/configuration", "doc/management")


def commit(message: str) -> None:
    paths = [p for p in ("port", "crates/hap-core/VERSION") if (MAIN / p).exists()]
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
        done = sh(["git", "push", "-q", "origin", *(refs or ("main",))], MAIN, check=False, env={"GIT_TERMINAL_PROMPT": "0"})
        if done.returncode == 0:
            return
        if "[rejected]" in done.stdout:  # someone else pushed; never overwrite that
            break
    print(f"WARNING: push failed, continuing without it. Tell the user:\n{done.stdout[-600:]}")


def resolve(target: str) -> str:
    if target == "latest":
        target = f"origin/{CFG['upstream_branch']}"
    return git("rev-parse", f"{target}^{{commit}}", cwd=UPSTREAM)


def undecided(target: str) -> list[str]:
    state = load(STATE, {})
    shas = git("rev-list", "--reverse", "--no-merges", f"{state['pinned']}..{target}", cwd=UPSTREAM).split()
    return [s for s in shas if s not in state["commits"]]


# --- reference ---------------------------------------------------------------

def build_reference(sha: str) -> None:
    if not REFERENCE.exists():
        git("clone", "-q", str(UPSTREAM), str(REFERENCE), cwd=REFERENCE.parent)
    git("fetch", "-q", "--tags", "origin", cwd=REFERENCE)
    git("checkout", "-q", "--detach", sha, cwd=REFERENCE)
    sh(["make", "-j4", *CFG["make"]], REFERENCE)
    # The version is observable (-v, version_atleast(), stats), so it is mirrored too.
    version = re.search(r"version (\S+) (\d{4}/\d\d/\d\d)", sh([str(REFERENCE / "haproxy"), "-v"], REFERENCE).stdout)
    (MAIN / "crates/hap-core/VERSION").write_text(f"{version[1]}\n{version[2]}\n")
    results = run_vtc(vtc.discover(REFERENCE), REFERENCE / "haproxy")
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
        git("clone", "-q", CFG["upstream_url"], str(UPSTREAM), cwd=UPSTREAM.parent)
    if not VTEST.exists():
        sh(["sh", str(UPSTREAM / "scripts/build-vtest.sh")], UPSTREAM, env={"DESTDIR": str(VTEST.parent)})
    state = load(STATE, {"pinned": git("rev-parse", "HEAD", cwd=UPSTREAM), "commits": {}})
    save(STATE, state)
    build_reference(state["pinned"])


# --- following upstream --------------------------------------------------------

def pending(args) -> None:
    git("fetch", "-q", "--tags", "origin", cwd=UPSTREAM)
    state, target = load(STATE, {}), resolve(args.target)
    owner = {f: s["id"] for s in load(MAIN / "docs/analysis/subsystems.json", []) for f in s["c_files"]}
    ported = {s for i in items().values() if i["status"] == "done" for s in i["subsystems"]}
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
        print("   ", ", ".join(f"{s} ({'ported' if s in ported else 'not ported'})" for s in subs) or "tests or docs only")
        print("   ", " ".join(relevant[:12]))
    save(STATE, state)
    print(f"{shown} shown, {auto} recorded automatically as not touching source, {len(undecided(target))} undecided in total")


def decide(args) -> None:
    state, known = load(STATE, {}), items()
    entries = json.load(sys.stdin)
    for e in entries:
        problem = None
        if e.get("decision") not in DECISIONS:
            problem = f"decision must be one of {sorted(DECISIONS)}"
        elif not e.get("reason"):
            problem = "a reason is required"
        elif e["decision"] == "port" and e.get("item") not in known:
            problem = "`port` needs the id of an existing file in port/items/"
        elif sh(["git", "cat-file", "-e", f"{e['sha']}^{{commit}}"], UPSTREAM, check=False).returncode:
            problem = "unknown commit"
        if problem:
            sys.exit(f"{e.get('sha')}: {problem}; nothing was recorded")
    for e in entries:
        state["commits"][git("rev-parse", e["sha"], cwd=UPSTREAM)] = {k: e[k] for k in ("decision", "reason", "item") if e.get(k)}
    save(STATE, state)
    commit("Record decisions on upstream commits")
    print(dict(Counter(e["decision"] for e in entries)))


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
                 if Path(t) != MAIN and f"Item: {args.item}" in git("log", "--format=%B", "main..HEAD", cwd=Path(t)).splitlines()), None)
    if tree is None:
        sys.exit(f"no worktree has commits with the trailer `Item: {args.item}`")
    if len(args.lesson.split()) < 4:
        sys.exit("--lesson: say what the item taught the loop and which skill changed, or why nothing needs to")
    head = git("rev-parse", "HEAD", cwd=tree)
    if not head.startswith(args.sha) or len(args.sha) < 7:
        sys.exit(f"the branch is at {head[:12]}, not at the commit you reviewed; review the difference first")
    with locked("merge"):
        if git("branch", "--show-current", cwd=MAIN) != "main":
            sys.exit("the main checkout is not on main")
        if sh(["git", "rebase", "main"], tree, check=False).returncode:
            files = git("diff", "--name-only", "--diff-filter=U", cwd=tree)
            git("rebase", "--abort", cwd=tree, check=False)
            sys.exit(f"conflict with main in:\n{files}\nAsk the implementer to rebase onto main and resolve it.")
        # Gate the exact tree that will land.
        if errors := branch_policy(tree) + gates(tree, item["vtc"]):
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
    errors = gates(here, items(here)[args.item]["vtc"] if args.item else [])
    if here != MAIN:
        errors += branch_policy(here)
    sys.exit("\n\n".join(errors)) if errors else print("all gates pass")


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
    missing = keywords(REFERENCE / "haproxy") - keywords(exe)
    save(PORT / "parity/missing-keywords.json", sorted(missing))
    commit("Update parity")
    print(f"{len(missing)} registered keywords missing")
    print(f"tests {len(good)}/{len(results)} ({len(good - before)} new), config checks {len(same)}/{len(diffs)} identical")
    if lost := sorted(before - good):
        print("LOST: " + ", ".join(lost))


def remaining(target: str) -> list[str]:
    """Everything between here and the goal. Empty: the goal is met."""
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
    if missing := tests - ratchet(MAIN, "passing.txt"):
        out.append(f"{len(missing)} of {len(tests)} reference tests do not pass")
    cases = set(configs.cases(REFERENCE, MAIN))
    if missing := cases - ratchet(MAIN, "passing-configs.txt"):
        out.append(f"{len(missing)} of {len(cases)} config checks differ")
    missing = load(PORT / "parity/missing-keywords.json", None)
    if missing is None or missing:
        out.append("parity was never measured" if missing is None else f"{len(missing)} registered keywords missing")
    ported = {s for i in todo.values() if i["status"] == "done" for s in i["subsystems"]}
    skip = set(CFG.get("not_ported", []))
    every = {s["id"] for s in load(MAIN / "docs/analysis/subsystems.json", [])}
    if missing := sorted(every - ported - skip):
        out.append(f"{len(missing)} subsystems without finished work: {', '.join(missing)}")
    return out


def where(args) -> None:
    print(f"upstream clone: {UPSTREAM}\nC reference (source, tests, ./haproxy): {REFERENCE}\nvtest: {VTEST}")


def status(args) -> None:
    state = load(STATE, {"pinned": "?"})
    print(f"pinned to {git('describe', '--tags', state['pinned'], cwd=UPSTREAM)}, target {args.target}")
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
    push("main", tag)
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
    for fn in (bootstrap, where, ready, lessons, parity, decide, release):
        sub.add_parser(fn.__name__).set_defaults(fn=fn)
    for fn in (status, advance, pending):
        p = sub.add_parser(fn.__name__)
        p.set_defaults(fn=fn)
        if fn is pending:
            p.add_argument("count", nargs="?", type=int, default=20)
        p.add_argument("target", nargs="?", default="latest")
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
