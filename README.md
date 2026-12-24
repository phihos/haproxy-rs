# haproxy-rs

A reimplementation of [HAProxy](https://www.haproxy.org/) in Rust, without C dependencies, that aims to behave
exactly like the original. Work in progress: `python3 harness/harness.py status` shows how far it is.

## How it is built

`harness/` drives Claude Code headlessly. A coordinator (Opus) plans work items, reviews changes and triages upstream
commits. Implementers (Sonnet) each write one item in their own git worktree. Whether a change lands is decided by
gates, not by an agent: fmt, clippy, unit tests, no C dependencies, HAProxy's own regression tests run against our
binary, and `haproxy -c` output compared with the C build. Whatever passed once must keep passing.

Needs Rust, Python 3.11+, git, a signed-in `claude` CLI, a C compiler with the OpenSSL, PCRE2 and Lua 5.4 headers (only
to build the C reference), and `socat` (used by many tests).

    python3 harness/harness.py bootstrap              # fetch and build the C reference and VTest
    python3 harness/harness.py run --max-usd 100      # plan, implement, review, merge
    python3 harness/harness.py status

## Following upstream

    python3 harness/harness.py sync                   # triage new upstream commits, move the pin
    python3 harness/harness.py run --max-usd 50       # port what needs porting

`sync --to v3.6.0` stops at a tag, `--dry-run` only lists. The decision and reason for every upstream commit are kept in
`harness/state/upstream.json`.

Models, limits and gates are set in `harness/config.toml`. `python3 harness/test_harness.py` tests the harness itself
without calling a model.

Licensed under GPL-2.0-or-later, like HAProxy.
