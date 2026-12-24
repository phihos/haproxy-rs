#!/usr/bin/env python3
"""Agentic harness that reimplements HAProxy in Rust and keeps it up to date.

  bootstrap            clone upstream, build the pinned C reference and VTest,
                       record which regression tests the reference passes
  run                  coordinator plans and reviews, implementers build in
                       parallel worktrees, gates decide what is merged
  sync                 follow upstream: triage new commits into work items,
                       then move the pin and rebuild the reference
  check [VTC...]       the merge gates, on the current checkout
  parity               run every test the reference passes; raise the ratchet
  status               backlog, parity, upstream lag and spend
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

import gates
import vtc
from agent import RUNS, AgentFailed, Budget, BudgetExhausted, call, prompt
from common import CFG, LOCK, PARITY, ROOT, STATE, Backlog, git, load, log, path, save, sh

UPSTREAM_STATE = STATE / "upstream.json"
SUBSYSTEMS = ROOT / "docs" / "analysis" / "subsystems.json"
MERGE_LOCK = threading.RLock()  # held by everything that moves main


def obj(**props) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


STR, STRS = {"type": "string"}, {"type": "array", "items": {"type": "string"}}
ITEM = dict(id=STR, title=STR, goal=STR, details=STR, subsystems=STRS, upstream_refs=STRS, touches=STRS,
            acceptance_vtc=STRS, depends_on=STRS, priority={"type": "integer"})
PLAN = obj(assessment=STR, items={"type": "array", "items": obj(**ITEM)})
REPORT = obj(complete={"type": "boolean"}, summary=STR, missing=STRS, deviations=STRS)
REVIEW = obj(verdict={"enum": ["accept", "revise", "reject"]}, findings=STRS, deviations_approved=STRS, follow_ups=STRS)
TRIAGE = obj(decisions={"type": "array", "items": obj(
    sha=STR, decision={"enum": ["port", "not-applicable", "already-correct", "later"]}, reason=STR)},
    items={"type": "array", "items": obj(**ITEM, commits=STRS)})


# --- reference build -------------------------------------------------------

def build_reference(commit: str) -> None:
    ref = path("reference")
    if not ref.exists():
        git("clone", "-q", str(path("upstream")), str(ref), cwd=ref.parent)
    git("fetch", "-q", "origin", cwd=ref)
    git("checkout", "-q", "--detach", commit, cwd=ref)
    log(f"building the C reference at {commit[:9]}")
    sh(["make", "-j4", *CFG["upstream"]["make"]], ref, timeout=1800)


def baseline() -> None:
    ref = path("reference")
    results = gates.run_vtc(vtc.discover(ref), ref / "haproxy")
    save(PARITY / "reference.json", {t: r.status for t, r in results.items()})
    log(f"reference baseline: {dict(Counter(r.status for r in results.values()))}")


def bootstrap(args) -> None:
    up = path("upstream")
    if not up.exists():
        up.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", CFG["upstream"]["url"], str(up), cwd=up.parent)
    state = load(UPSTREAM_STATE, {"pinned": git("rev-parse", "HEAD", cwd=up), "commits": {}})
    save(UPSTREAM_STATE, state)
    if not path("vtest").exists():
        sh(["sh", str(up / "scripts/build-vtest.sh")], up, timeout=900, env={"DESTDIR": str(path("vtest").parent)})
    build_reference(state["pinned"])
    baseline()


# --- implement and review --------------------------------------------------

def valid_item(item: dict, known: set[str]) -> str | None:
    ref = gates.reference()
    bad = [t for t in item["acceptance_vtc"] if ref.get(t) != "pass"]
    if bad:
        return f"acceptance tests the reference does not pass: {bad}"
    missing = [d for d in item["depends_on"] if d not in known]
    if missing:
        return f"unknown dependencies: {missing}"
    if not item["touches"]:
        return "`touches` is empty"
    return None


def brief(item: dict) -> dict:
    keys = [*ITEM, "commits", "notes"]
    return {k: item[k] for k in keys if item.get(k)}


def summary_of_backlog(backlog: Backlog) -> list[dict]:
    return [{k: i[k] for k in ("id", "title", "status", "touches", "depends_on", "notes", "follow_ups") if i.get(k)}
            for i in backlog.items.values()]


def plan(backlog: Backlog, budget: Budget, count: int) -> int:
    parity = {"reference passes": sum(s == "pass" for s in gates.reference().values()),
              "we pass": len(gates.passing(ROOT)),
              "identical `haproxy -c` outputs": len(gates.passing_configs(ROOT))}
    text = prompt("plan", parity=parity, backlog=summary_of_backlog(backlog), count=str(count),
                  reference=str(path("reference")))
    session, added = None, 0
    for _ in range(2):
        out, session = call("coordinator", text, PLAN, budget, cwd=ROOT, label="plan", resume=session)
        known = set(backlog.items) | {i["id"] for i in out["items"]}
        problems = {}
        for item in out["items"]:
            why = valid_item(item, known)
            if why:
                problems[item["id"]] = why
            elif backlog.add(item):
                added += 1
                log(f"planned {item['id']}: {item['title']}")
        if not problems:
            break
        text = f"These items were not accepted, the others were. Return corrected versions of only these:\n{json.dumps(problems, indent=1)}"
    return added


def worker_env(slot: int) -> dict:
    return {"CARGO_TARGET_DIR": str(path("worktrees") / f"target-{slot}"),
            "CARGO_BUILD_JOBS": str(CFG["limits"]["cargo_jobs"])}


def make_worktree(item_id: str) -> tuple[Path, str]:
    tree, branch = path("worktrees") / item_id, f"item/{item_id}"
    tree.parent.mkdir(parents=True, exist_ok=True)
    with LOCK:
        if tree.exists():
            git("worktree", "remove", "--force", str(tree))
        git("worktree", "prune")
        git("worktree", "add", "-q", "-B", branch, str(tree), "main")
    return tree, branch


def rebase(tree: Path) -> str | None:
    """Rebase onto main. Returns the conflict, or None."""
    if sh(["git", "rebase", "main"], tree, check=False).returncode == 0:
        return None
    files = git("diff", "--name-only", "--diff-filter=U", cwd=tree)
    git("rebase", "--abort", cwd=tree, check=False)
    return (f"Your branch conflicts with main in:\n{files}\nRun `git rebase main`, resolve the conflicts keeping "
            "both sides' behaviour (for Cargo.lock take main's and let cargo update it), and finish the rebase.")


def merge(item: dict, tree: Path, env: dict) -> str | None:
    """Rebase, run every gate on the exact tree that would land, fast-forward main."""
    with MERGE_LOCK:
        conflict = rebase(tree)
        if conflict:
            return conflict
        errors = gates.check(tree, item["acceptance_vtc"], base="main", env=env, logs=ROOT / "harness/logs")
        if errors:
            return "After rebasing onto main:\n" + "\n\n".join(errors)
        git("merge", "-q", "--ff-only", f"item/{item['id']}")
        known = set(gates.passing(ROOT))
        (PARITY / "passing.txt").write_text("\n".join(sorted(known | set(item["acceptance_vtc"]))) + "\n")
        return None


def record_deviations(item_id: str, texts: list[str]) -> None:
    if texts:
        with LOCK, (ROOT / "docs/DEVIATIONS.md").open("a") as f:
            f.writelines(f"- {t} ({item_id})\n" for t in texts)


def commit_state(message: str) -> None:
    with MERGE_LOCK, LOCK:
        git("add", "-A", "harness/state", "parity", "docs")
        if git("status", "--porcelain", "harness/state", "parity", "docs"):
            git("commit", "-q", "-m", message)


def work(item: dict, slot: int, backlog: Backlog, budget: Budget) -> None:
    """One attempt at one item: implement, gate, review, revise, merge."""
    iid, env = item["id"], worker_env(slot)
    backlog.set(iid, attempts=item["attempts"] + 1)
    tree, branch = make_worktree(iid)
    accept = " ".join(item["acceptance_vtc"])
    text = prompt("implement", item=brief(item), branch=branch, acceptance=accept, reference=str(path("reference")))
    session, reason = None, "no attempt finished"
    for round_no in range(CFG["limits"]["review_rounds"] + 1):
        report, session = call("implementer", text, REPORT, budget, cwd=tree, label=f"{iid}#{round_no}",
                               resume=session, env=env)
        errors = gates.check(tree, item["acceptance_vtc"], base="main", env=env, logs=ROOT / "harness/logs")
        if git("rev-parse", "HEAD", cwd=tree) == git("merge-base", "main", "HEAD", cwd=tree):
            errors.append("nothing was committed")
        source, feedback = "the merge gates", "\n\n".join(errors)
        if not errors:
            review, _ = call("coordinator", prompt("review", item=brief(item), report=report, base="main",
                                                   reference=str(path("reference"))),
                             REVIEW, budget, cwd=tree, label=f"review {iid}#{round_no}")
            if review["verdict"] == "accept":
                feedback = merge(item, tree, env) or ""
                source = "the merge onto main"
                if not feedback:
                    record_deviations(iid, review["deviations_approved"])
                    backlog.set(iid, status="done", follow_ups=review["follow_ups"] + report["missing"],
                                notes=[report["summary"]], merged=git("rev-parse", "HEAD"))
                    commit_state(f"harness: {iid} merged")
                    git("worktree", "remove", "--force", str(tree))
                    git("branch", "-D", branch)
                    log(f"MERGED {iid}")
                    return
            else:
                source, feedback = "the coordinator's review", "\n".join(f"- {f}" for f in review["findings"])
                if review["verdict"] == "reject":
                    reason = f"rejected: {feedback}"
                    break
        reason = f"{source}: {feedback}"
        log(f"{iid}#{round_no} needs work ({source}): {feedback[:200]!r}")
        text = prompt("revise", id=iid, source=source, feedback=feedback[:16000], acceptance=accept)
    backlog.note(iid, f"attempt {item['attempts']} failed, last obstacle: {reason[:2000]}")
    backlog.set(iid, status="blocked" if item["attempts"] >= CFG["limits"]["item_attempts"] else "ready")


def run(args) -> None:
    if git("status", "--porcelain"):
        sys.exit("commit or stash your changes first: the harness merges into main")
    if git("branch", "--show-current") != "main":
        sys.exit("run this from the main branch")
    backlog, budget = Backlog(), Budget(args.max_usd)
    for item in backlog.by_status("active"):  # left over from an interrupted run
        backlog.set(item["id"], status="ready")
    workers, deadline = args.workers or CFG["limits"]["workers"], time.monotonic() + args.max_minutes * 60
    slots, running, started, dry = list(range(workers)), {}, 0, False
    try:
        with ThreadPoolExecutor(workers) as pool:
            while True:
                closing = (budget.spent >= budget.limit or budget.stop or time.monotonic() > deadline
                           or (args.max_items and started >= args.max_items))
                while slots and not closing:
                    item = backlog.next_ready()
                    # Plan on facts: with work in flight, plan only once it lands.
                    if item is None and not running and not dry:
                        dry = plan(backlog, budget, workers * 3) == 0
                        commit_state("harness: plan")
                        continue
                    if item is None:
                        break
                    backlog.set(item["id"], status="active")
                    slot = slots.pop()
                    log(f"start {item['id']} on slot {slot}")
                    running[pool.submit(work, item, slot, backlog, budget)] = (item, slot)
                    started += 1
                    if args.max_items and started >= args.max_items:
                        break
                if not running:
                    break
                for fut in wait(running, return_when=FIRST_COMPLETED).done:
                    item, slot = running.pop(fut)
                    slots.append(slot)
                    dry = False
                    try:
                        fut.result()
                    except BudgetExhausted as e:
                        log(f"{item['id']}: {e}")
                        backlog.set(item["id"], status="ready", attempts=max(0, item["attempts"] - 1))
                    except (AgentFailed, RuntimeError) as e:
                        log(f"{item['id']} failed: {e}")
                        backlog.note(item["id"], str(e)[:1000])
                        done = item["attempts"] >= CFG["limits"]["item_attempts"]
                        backlog.set(item["id"], status="blocked" if done else "ready")
    except BudgetExhausted as e:
        log(f"stopping: {e}")
    finally:
        for item in backlog.by_status("active"):
            backlog.set(item["id"], status="ready")
        commit_state("harness: run state")
    log(f"run finished, ${budget.spent:.2f} spent")
    if args.parity:
        parity(args)
        commit_state("harness: parity")


# --- upstream sync ---------------------------------------------------------

def subsystem_map() -> dict[str, str]:
    return {f: s["id"] for s in load(SUBSYSTEMS, []) for f in s["c_files"]}


def sync(args) -> None:
    up, state, backlog = path("upstream"), load(UPSTREAM_STATE, None), Backlog()
    if state is None:
        sys.exit("run bootstrap first")
    git("fetch", "-q", "--tags", "origin", cwd=up)
    target = git("rev-parse", args.to or f"origin/{CFG['upstream']['branch']}", cwd=up)
    if sh(["git", "merge-base", "--is-ancestor", state["pinned"], target], up, check=False).returncode:
        sys.exit(f"{target[:9]} does not descend from the pinned {state['pinned'][:9]}")
    shas = git("rev-list", "--reverse", "--no-merges", f"{state['pinned']}..{target}", cwd=up).split()
    todo = [s for s in shas if s not in state["commits"]]
    log(f"{len(shas)} upstream commits since the pin, {len(todo)} not triaged")
    owner = subsystem_map()
    ported = {s for i in backlog.by_status("done") for s in i["subsystems"]}
    pending = []
    for sha in todo:
        files = git("show", "--name-only", "--format=", sha, cwd=up).splitlines()
        relevant = [f for f in files if f.startswith(("src/", "include/", "reg-tests/", "doc/configuration", "doc/management"))]
        if not relevant:  # CI, build scripts, C developer tools
            state["commits"][sha] = {"decision": "not-applicable", "reason": "no source, test or user documentation change"}
            continue
        subs = sorted({owner.get(f, "?") for f in relevant if f.startswith(("src/", "include/"))})
        pending.append({"sha": sha, "subject": git("log", "-1", "--format=%s", sha, cwd=up), "files": relevant,
                        "subsystems": {s: "ported" if s in ported else "not ported" for s in subs}})
    if args.dry_run:
        for c in pending:
            print(c["sha"][:9], c["subject"], c["subsystems"])
        return
    budget, size = Budget(args.max_usd), CFG["limits"]["sync_batch"]
    try:
        for start in range(0, len(pending), size):
            triage(pending[start:start + size], state, backlog, budget)
            save(UPSTREAM_STATE, state)
            commit_state("harness: triage upstream commits")
    except BudgetExhausted as e:
        sys.exit(f"triage stopped, progress is saved: {e}")
    state["pinned"] = target
    save(UPSTREAM_STATE, state)
    build_reference(target)
    baseline()
    commit_state(f"harness: follow upstream to {target[:9]}")
    log(f"pinned to {target[:9]}; `run` implements the {len(backlog.by_status('ready'))} ready items")


def triage(batch: list[dict], state: dict, backlog: Backlog, budget: Budget) -> None:
    text = prompt("triage", commits=batch, upstream=str(path("upstream")))
    session, wanted = None, {c["sha"] for c in batch}
    for _ in range(3):
        out, session = call("coordinator", text, TRIAGE, budget, cwd=ROOT, label=f"triage {batch[0]['sha'][:9]}+{len(batch)}",
                            resume=session)
        decided = {d["sha"]: d for d in out["decisions"]}
        in_items = [s for i in out["items"] for s in i["commits"]]
        ported = {s for s, d in decided.items() if d["decision"] == "port"}
        problems = []
        if set(decided) != wanted:
            problems.append(f"undecided: {sorted(wanted - set(decided))}; unknown: {sorted(set(decided) - wanted)}")
        if sorted(in_items) != sorted(ported):
            problems.append("the shas in `items` must be exactly the `port` commits, each once")
        # The reference is rebuilt after triage, so new tests are not in the baseline yet.
        bad = [i["id"] for i in out["items"] if not i["touches"] or i["id"] in backlog.items]
        if bad:
            problems.append(f"empty `touches` or an id already in use: {bad}")
        if not problems:
            break
        text = "Return the complete answer again with these problems fixed:\n" + "\n".join(problems)
    else:
        raise AgentFailed(f"triage stayed inconsistent: {problems}")
    for item in out["items"]:
        backlog.add(item)
    for sha, d in decided.items():
        item = next((i["id"] for i in out["items"] if sha in i["commits"]), None)
        state["commits"][sha] = {"decision": d["decision"], "reason": d["reason"], **({"item": item} if item else {})}
    log(f"triaged {len(batch)}: {dict(Counter(d['decision'] for d in decided.values()))}")


# --- reporting -------------------------------------------------------------

def check(args) -> None:
    errors = gates.check(ROOT, args.vtc, logs=ROOT / "harness/logs")
    print("\n\n".join(errors) if errors else "all gates pass")
    sys.exit(bool(errors))


def parity(args) -> None:
    sh(["cargo", "build", "--workspace", "--quiet"], ROOT)
    r = gates.discover(ROOT)
    log(f"parity: {r['passing']} of the {r['reference']} tests the reference passes, {r['configs']} config checks identical")
    if r["new"]:
        log("newly passing: " + ", ".join(r["new"]))
    if r["lost"]:
        log("LOST: " + ", ".join(r["lost"]))


def status(args) -> None:
    backlog, state = Backlog(), load(UPSTREAM_STATE, {"pinned": "", "commits": {}})
    runs = [json.loads(l) for l in RUNS.read_text().splitlines()] if RUNS.exists() else []
    ref = sum(s == "pass" for s in gates.reference().values())
    up = path("upstream")
    behind = git("rev-list", "--count", "--no-merges", f"{state['pinned']}..origin/{CFG['upstream']['branch']}", cwd=up)
    unported = [s for s, c in state["commits"].items()
                if c["decision"] == "port" and backlog.items.get(c.get("item"), {}).get("status") != "done"]
    print(f"parity    {len(gates.passing(ROOT))} of {ref} reference tests")
    print(f"upstream  pinned {state['pinned'][:9]}, {behind} commits behind the last fetch, {len(unported)} triaged but not ported")
    print(f"backlog   {dict(Counter(i['status'] for i in backlog.items.values()))}")
    print(f"spend     ${sum(r['usd'] for r in runs):.2f} in {len(runs)} agent calls")
    for i in backlog.items.values():
        if i["status"] != "done" or args.all:
            print(f"  {i['status']:8} {i['id']}: {i['title']}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(required=True, metavar="command")
    sub.add_parser("bootstrap").set_defaults(fn=bootstrap)
    p = sub.add_parser("run")
    p.add_argument("--max-usd", type=float, required=True, help="no new agent call starts beyond this")
    p.add_argument("--max-items", type=int, default=0)
    p.add_argument("--max-minutes", type=float, default=600, help="start nothing new after this")
    p.add_argument("--workers", type=int)
    p.add_argument("--no-parity", dest="parity", action="store_false")
    p.set_defaults(fn=run)
    p = sub.add_parser("sync")
    p.add_argument("--to", help="upstream commit, tag or branch (default: tip)")
    p.add_argument("--max-usd", type=float, default=50)
    p.add_argument("--dry-run", action="store_true", help="list the commits only")
    p.set_defaults(fn=sync)
    p = sub.add_parser("check")
    p.add_argument("vtc", nargs="*")
    p.set_defaults(fn=check)
    sub.add_parser("parity").set_defaults(fn=parity)
    p = sub.add_parser("status")
    p.add_argument("--all", action="store_true")
    p.set_defaults(fn=status)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
