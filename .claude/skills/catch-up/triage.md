# Triage upstream commits

`port pending 20` shows the oldest commits without a decision, with the subsystems they touch and whether those are ported.
Read each one: `git -C <upstream> show <sha>` (`port where`), and the Rust code it concerns. Decide:

- `port`: observable behaviour changes, fixes included, and the Rust code has or needs the same change. Create the item
  first; related commits share one. Name the shas in `upstream`, new or changed `.vtc` files in `vtc` after `port advance`.
- `not-applicable`: the cause cannot exist here (C memory management, refcounts, build system, pure C refactoring), or only
  comments change. The reason names what makes it impossible. For security and protocol fixes, check the Rust code.
- `already-correct`: the Rust code already behaves this way. The reason names the place.
- `later`: touches only subsystems not ported yet. They are written from the newer source anyway.

Record them: `port decide <<'E'` with a JSON list of `{"sha", "decision", "reason", "item"}`. Reasons are read by people
months later: one specific sentence. Do not decide from the subject line alone, except for `later`.

A new C file belongs to no subsystem: add it to `docs/analysis/subsystems.json`.
