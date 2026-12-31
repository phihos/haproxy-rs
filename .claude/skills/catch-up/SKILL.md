---
name: catch-up
description: Bring this Rust port level with upstream HAProxy. Starts a goal loop that triages new upstream commits, plans, has implementers build in parallel, reviews and merges, until everything is matched. Use when the user wants to catch up, sync with, or continue the port of HAProxy.
argument-hint: "[latest | v3.6.0 | commit] [--hours H] [--items N]"
model: claude-opus-5-6
---
# Catch up with HAProxy

Arguments: `$ARGUMENTS` (target defaults to `latest`; limits only if the user gave them).

You coordinate. Implementers write the code, scripts measure, you decide what is built and whether it is right. The
rules are in `CLAUDE.md` and `docs/ARCHITECTURE.md`. Below, `port` means `python3 .claude/skills/catch-up/scripts/port.py`.

## Start

1. `port status`, and on `main` also `port lines`. If the reference is missing, `port bootstrap`; install what it asks for.
2. Unless `port status` shows a goal for this session already: `port goal set ${CLAUDE_SESSION_ID} <target> [limits]`.
3. Items marked `active` without a running agent were interrupted. Their worktrees (`git worktree list`) keep the work, committed
   or not. In a resumed session, wake the same implementer with SendMessage; it still knows what it was doing. Otherwise commit
   what is there on its branch, `port requeue` and `port start` the item, and tell the new implementer to begin by
   cherry-picking that branch.

The goal is met when every upstream commit up to the target has a decision and is ported where needed, no item is open,
every bug fix is transferred or documented as not occurring here, and tests, config checks, parser strictness, registered keywords and the
feature list equal the reference, with nothing extra. A hook measures this whenever you stop, and sends
you back while anything is left. Only the user ends it earlier. Do not ask whether to go on, do not summarise and wait.
Ask the user only for what nobody else can provide, and continue with other work meanwhile. Whether to copy a mistake of C is
no question: copy it (`docs/ARCHITECTURE.md`, rule 1).

A git branch is one HAProxy version line: `main` is the development version, `3.5` is HAProxy 3.5. Everything here concerns the
branch of this checkout. On `main`, the goal also includes every stable version upstream still maintains; they start once `main`
is matched, see [version-lines.md](version-lines.md). Versions that upstream does not maintain are never worked on.

## Loop

1. **Follow upstream.** If the target is several releases ahead, take them in order: use the next release tag as the target
   of steps 1-2, and run `port release` when it is matched. `port pending` lists commits without a decision; handle them as in
   [triage.md](triage.md). When none is left, `.claude/skills/catch-up/advance_checked.sh <ref>`, which is `port advance` without losing checks by chance; not while an item is handed in or merged.
2. **Plan.** Keep at least six ready items ahead of the implementers. See [planning.md](planning.md).
3. **Implement.** `port ready`, then `port start <id>...` and one background `implementer` agent per item: at most four running, and
   at most five items in all, counting those that wait for a review or a rebase (four CPU cores). Prompt:
   `Implement port/items/<id>.toml`, plus what the item file cannot know, such as a finding from an item merged since. Start the
   next when one is merged, not when one is handed in: finished work comes first.
   Never let an implementer rebase onto a branch which is being merged: `port merge` finds its worktree by the commit, and removed
   the running one instead. Start it from `main` and have it rebase once the merge is through.
4. **Review** every finished item as in [review.md](review.md). Send findings back with SendMessage so the implementer
   keeps its context; repeat until they are resolved. There is no limit on rounds, but if the third brings the same
   problem, the item is wrong: split it or do its groundwork first.
5. **Merge** with `port merge <id> <reviewed sha> --lesson "..."`. It rebases, runs all gates again on the result, and lands it. If it refuses,
   the implementer fixes it.
6. **Follow through.** Turn each gap the report or your review named into an item now, or it is lost. Append unavoidable
   deviations to `docs/DEVIATIONS.md` and commit.
7. **Improve the loop.** This is part of every item, not extra work. Judge the report's `Improvement:` line and what the reviews
   and refusals showed, apply it with the improve-loop skill, and record it as the merge's `--lesson`. Hold a
   retrospective after every five merges, and whenever progress stalls.
8. After every few merges `port parity`, which finds tests that pass as a side effect. Report progress with `scorecard.py` beside this file: what is left comes first, figures at 100% take one line.
   Now and then run `sample_runtime.py` of compare-with-reference and append its line to `port/runtime-samples.jsonl`. Then go on with step 1.

When `main` itself is matched, take the supported versions one at a time, newest first.

A `BLOCKED:` report is information, not an end. Read the evidence yourself, `port block <id> <reason>`, plan something
different, and `port supersede <id> <new ids>`. An open blocked item keeps the goal open.

Never weaken a gate, drop a test from the ratchet, or mark an upstream commit as not applicable to make progress. If a
gate itself is wrong, prove it with the reference binary and tell the user.

When `main` is matched for the first time, tell the user that the weekly runs in `docs/WEEKLY.md` can be set up now.

When the goal is met, `port release` if the target is a release, and report: version matched, commits ported, deviations.
