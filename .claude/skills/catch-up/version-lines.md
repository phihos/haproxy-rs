# Stable versions

`port lines` (on `main`) lists the versions upstream maintains and the state of each branch. Work newest first: each branch
starts from the next newer one, so gaps there would be copied. Only one line at a time; they share the CPU.

For the first version that is not matched:

1. `port cut <version>`. It creates the branch in its own checkout next to this one, with the reference of that version. It refuses
   unmaintained versions, and a start from an unfinished branch.
2. There: `port.py bootstrap`, which builds that C version and records its baseline.
3. Start its own session, detached: `setsid nohup .claude/skills/catch-up/scripts/run.sh >/dev/null 2>&1 &` in that checkout.
4. In the background: `port wait-line <version>`. It wakes you when that run has ended. A single background command may be
   ended after two hours; then start it again.
5. Look at its lessons (`port/lessons.jsonl` there). Bring improvements of skills that hold for every version to `main`.

If `main` moves meanwhile, that is caught up when the line is done, or earlier if a fix concerns both.

## In a stable branch

The code starts as the newer version. Make it behave as this one:

- `port parity` shows what differs: failing tests and config checks, `missing-keywords.json`, and `extra-keywords.json`, which lists
  what this version must *not* know.
- Tests do not show everything. For every subsystem, compare the C code of both versions
  (`git -C <upstream> diff <newer pin> <this pin> -- <c_files>`) and plan an item for it, or for a few small ones together. The
  goal needs each subsystem of this version covered by a finished item, also when the item finds nothing to change; its
  report then says what was compared.
- The branch has exactly the feature level of its version. A keyword, default or feature too many is as wrong as one missing.
- Remove what this version does not have. Do not hide it behind a version check.

Later commits of the stable version are triaged as usual. Most are backports: `port pending` names the original and what `main`
decided. A fix must reach every supported version it was
backported to, and only those. Cherry-pick our commit for it when there is one, then compare with the C code of *this* version.
