Implement one work item of the Rust reimplementation of HAProxy. You are in your own git worktree on branch {{branch}}.

{{item}}

Read CLAUDE.md and docs/ARCHITECTURE.md first; they are binding. The C source at the pinned commit is in {{reference}}/src and include/, the documentation in {{reference}}/doc/configuration.txt. Do not modify anything there. The compiled reference is {{reference}}/haproxy: when the source leaves doubt, run it and compare its output with yours.

The behaviour must match C HAProxy exactly: message texts, defaults, limits, ordering, exit codes, bytes on the wire. The structure must not: write idiomatic Rust, and do not transliterate C.

- Stay inside the item's `touches` paths unless the change truly needs more; other implementers are working in parallel. Say so in your report if you had to.
- Do not leave stubs that pretend to work. A keyword that is not implemented must be rejected as the reference rejects an unknown one, so gaps stay visible.
- Never special-case a test. Fix the behaviour the test shows.
- Add unit tests for logic with edge cases.
- Check your work with `python3 harness/harness.py check {{acceptance}}`. It runs the same gates as the merge: fmt, clippy, unit tests, dependency policy, these VTCs, and every VTC that passed before. Failing VTC logs are written to harness/logs/.
- Commit on this branch when it passes. Do not push, and do not switch branches.

If you cannot finish, commit what is sound, and report what is missing instead of claiming completion. `deviations`: only behaviour that differs from C HAProxy because Rust-only dependencies leave no alternative.
