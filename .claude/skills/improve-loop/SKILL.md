---
name: improve-loop
description: Turn what was learned while porting into new or better skills, so later items go faster and need fewer revisions. Use after every item, in retrospectives, and whenever the same problem shows up twice.
---
# Improve the loop

Every item must leave the way of working at least as good as it found it. `port` means
`python3 .claude/skills/catch-up/scripts/port.py`.

## What is worth a change

- The same gate refusal, review finding or question came up twice (`port lessons` counts refusals).
- Something took many steps to find out and will be needed again: how to trigger a behaviour in the reference, how to read a
  failing VTC, where C hides a default.
- A sequence of commands was typed by hand more than once: make it a script in a skill's `scripts/`.
- A skill was wrong, ignored, or loaded when it did not help.

One-off facts belong in the code or a comment. If nothing qualifies, say so; an invented improvement costs every later agent
context. That is a valid outcome of an item, but not of five in a row.

## Where it goes

| Learned | Change |
|---|---|
| how to do or debug a kind of task | a skill of its own: `.claude/skills/<verb-noun>/SKILL.md`, helpers in its `scripts/` |
| planning, triage or review missed something | `planning.md`, `triage.md`, `review.md` in catch-up (coordinator) |
| every implementer needs it for every item | `.claude/agents/implementer.md` (coordinator), a line or two |
| a design rule | `docs/ARCHITECTURE.md` (coordinator) |

Improve an existing skill before adding another. Hooks, settings, the scripts of catch-up and `port/config.toml` are
closed: they decide what is correct. A skill must not suggest a way around them either.

## A good skill

Frontmatter `name` and a `description` that says what it does and when to use it; agents choose by that line alone. The body:
the shortest instructions that work, under 100 lines, commands that were run and work as written, no history of how it was found. Verify
it by following it once.

## Retrospective (coordinator, every five merges or when progress stalls)

1. `port lessons`, and the refusals by kind. What cost the most rounds since last time?
2. Fix the cause of the largest one or two: a sharper plan, an earlier check, a helper, a clearer instruction.
3. Did the changes of the previous retrospective help? Keep, correct or delete them. Merge overlapping skills and remove
   those nobody used.
4. A change made for speed is measured on everything it touches before it is committed: builds, unit tests, VTCs, strictness, load.
5. Commit with the reason: `Improve loop: <what> because <evidence>`.
