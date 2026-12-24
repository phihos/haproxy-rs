# Triage upstream commits

`port pending 20` shows the oldest commits without a decision, with the subsystems they touch and whether those are ported.
Read each one: `git -C <upstream> show <sha>` (`port where`), and the Rust code it concerns. Decide:

- `port`: observable behaviour changes, fixes included, and the Rust code has or needs the same change. Create the item
  first; related commits share one. Name the shas in `upstream`, new or changed `.vtc` files in `vtc` after `port advance`.
- `not-affected`: the commit fixes a bug that cannot occur here. `reason` says what caused it in C and what rules it out here, so
  that a user looking for this fix understands it. `evidence` names the Rust code or, better, a test that would show the bug;
  if the bug has an observable trigger, add that test (as an item) instead of arguing. It is published in
  `docs/NOT-AFFECTED.md` of this branch.
- `not-applicable`: not a fix, and nothing to do here: build system, pure C refactoring, comments.
- `already-correct`: not a fix, and the Rust code already behaves this way. The reason names the place.
- `later`: touches only subsystems not ported yet. They are written from the newer source anyway.

**Bug fixes** (`BUG/...`) allow only `port`, `not-affected` and `later`. A fix is transferred with its test: if upstream has none,
the item adds a unit test that fails without the fix. "Rust prevents it" holds for memory errors, not for the logic error behind
them: a C use-after-free is often a wrong state transition that shows here as a hang, a leak or a wrong answer. Look for that.
When the subsystem of a fix put off as `later` is ported, `port pending` brings it back for a final decision.

Record them: `port decide <<'E'` with a JSON list of `{"sha", "decision", "reason", "item", "evidence"}`. Reasons are read by people
months later: one specific sentence. Do not decide from the subject line alone, except for `later`.

A new C file belongs to no subsystem: add it to `docs/analysis/subsystems.json`.
