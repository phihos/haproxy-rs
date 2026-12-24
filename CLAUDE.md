# haproxy-rs

HAProxy reimplemented in idiomatic Rust with no C dependencies and identical observable behaviour.

- `docs/ARCHITECTURE.md` is binding: crates, runtime model, libraries, rules.
- `docs/analysis/` describes the C code: subsystems, runtime behaviour, how the tests drive the binary, keywords.
- The specification is the C source at the pinned commit (`../upstream/ref` next to the main checkout), then its
  `doc/configuration.txt` and `doc/management.txt`. Do not rely on memory of HAProxy.
- `python3 harness/harness.py check [reg-tests/....vtc]` runs all gates. `parity/` holds what must keep passing.
- Never edit `harness/`, `parity/`, `docs/ARCHITECTURE.md` or `docs/DEVIATIONS.md` as an implementer.
- Commit messages: imperative subject, then why. No AI model names.
