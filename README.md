# haproxy-rs

A reimplementation of [HAProxy](https://www.haproxy.org/) in Rust, without C dependencies, that aims to behave exactly
like the original. Work in progress; the current state is one command away:

    python3 .claude/skills/catch-up/scripts/port.py status

## Versions

| Branch | Follows |
|---|---|
| `main` | HAProxy's development version |
| `3.5`, `3.4`, ... | that stable version, while upstream maintains it; created once `main` is matched |

Each branch has exactly the feature level of its HAProxy version, and gets its bug fixes. Fixes for bugs that cannot occur here are
listed with the reason in [docs/NOT-AFFECTED.md](docs/NOT-AFFECTED.md).

`port.py lines` shows the supported versions and how far each branch is. Versions that upstream no longer maintains are not
reimplemented.

## Catching up with HAProxy

Open Claude Code in this directory, in auto mode so it can work unattended, and run:

    /catch-up                      # up to the tip of HAProxy's master
    /catch-up v3.6.0               # up to a release, which then gets the same tag here
    /catch-up latest --hours 6     # with a limit; there is none by default

Unattended, without a terminal: `.claude/skills/catch-up/scripts/run.sh [target]`. It also resumes a session that dies before
the goal is met, for example at a usage limit.

It triages new upstream commits, plans work items, lets implementers build them in parallel worktrees, reviews, merges,
and does not stop until everything is matched. `main` is pushed to `origin` after every step. `/stop-catch-up` ends it earlier; `/catch-up` picks up where it stopped.

| Part | Role |
|---|---|
| `.claude/skills/catch-up/` | the coordinator's workflow (Opus), and the scripts that measure, record and merge |
| `.claude/agents/implementer.md` | writes one item in its own worktree (Sonnet) |
| `.claude/hooks/implementer_gate.py` | an implementer is not finished until every gate passes |
| `.claude/hooks/goal.py` | the session does not stop until the goal is measured as met |
| `.claude/hooks/guard.py` | implementers cannot touch tests or gates; the coordinator cannot write code or end the goal |
| `.claude/skills/improve-loop/` | how agents must turn what they learn into new or better skills; gates and hooks stay out of reach |
| `port/` | the upstream pin, the decision and reason for every upstream commit, work items, parity |

What counts as matched: every upstream commit up to the target is decided and ported where needed; the regression tests, `haproxy -c`
output and registered keywords equal those of the C build; every subsystem is done.
HAProxy 3.2 and newer are measured against a C build with OpenSSL 3.5, which runs their complete test suites. 3.0 and 2.8 only
support QUIC there through a compatibility layer, and 2.6 without it, so those branches prove less about QUIC.

Needs Rust, Python 3.11+, git, socat, a C compiler and the PCRE2, OpenSSL and Lua 5.4 headers. The C parts only build the
reference. `python3 .claude/skills/catch-up/scripts/test_loop.py` tests the loop itself without calling a model.

`cargo build --release` gives a complete binary. For about 10 to 20% less CPU per request, build a release with a profile:
`rustup component add llvm-tools`, then `scripts/release/build.sh`. It builds, runs a training load on the loopback interface
and builds again, which takes about two to three release builds' time; the result is `target/release-pgo/haproxy`.

Licensed under GPL-2.0-or-later, like HAProxy.
