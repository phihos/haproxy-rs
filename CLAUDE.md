# haproxy-rs

HAProxy reimplemented in idiomatic Rust with no C dependencies and identical observable behaviour.

- `docs/ARCHITECTURE.md` is binding: crates, runtime model, libraries, rules.
- A branch is one HAProxy version line: `main` is the development version, `3.5` is HAProxy 3.5. Only versions that upstream
  maintains exist here.
- `docs/analysis/` describes the C code: subsystems, runtime behaviour, how the tests drive the binary, keywords.
- The specification is the C source at the pinned commit (`../upstream/ref` next to the main checkout), then its
  `doc/configuration.txt` and `doc/management.txt`. Do not rely on memory of HAProxy.
- What C does is right, its mistakes included: copy them, also when they look like bugs or weaken security, and do not ask whether
  to. Details and the only limit: rule 1 of `docs/ARCHITECTURE.md`.
- `/catch-up` runs the loop that builds this and follows upstream. Its scripts are in `.claude/skills/catch-up/scripts/`;
  `port.py status` shows what is missing, `port.py check [item]` runs all gates on the current checkout.
- Improving the way of working is part of every item: `.claude/skills/improve-loop/`. Gates, hooks and the parity data are off
  limits for that.
- `port/` holds the pin and the decision on every upstream commit, the work items, and the parity ratchet: what passed once
  must keep passing.
- Commit messages: imperative subject, then why. No AI model names.
