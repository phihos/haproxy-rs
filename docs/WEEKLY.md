# Weekly catch-up in the cloud

Status: agreed, not set up yet. It starts once `main` is matched (`port.py status` lists only `version ...` lines, or nothing).

1. **Trial.** Start one cloud session with this repository only, and the prompt below. Watch it: do the hooks run, does the reference
   build, do pushes to `main` and the version branches arrive?
2. **Schedule.** If the trial works, create a weekly scheduled task that starts a fresh session with the same repository,
   environment and prompt. Ask the owner for day and time.

Requirements:

- This is the only repository of the session. Otherwise the hooks in `.claude/settings.json` do not load, and nothing enforces
  the goal and the gates.
- Network access to github.com, git.haproxy.org, www.haproxy.org, code.vinyl-cache.org, crates.io and the Ubuntu mirrors.
- Branch rules on GitHub let the session push to `main`, the version branches and tags.
- Packages: `apt-get install -y socat libssl-dev libpcre2-dev liblua5.4-dev`, by the environment's setup script or the session.

Prompt:

> Install missing packages (`apt-get install -y socat libssl-dev libpcre2-dev liblua5.4-dev`), then run `/catch-up latest`. You may push
> directly to `main`, to the version branches (`3.5`, `3.4`, ...) and release tags `v*` of this repository; do not use a
> `claude/` branch. Never force-push. Finish with a report: upstream commits per branch and what was decided, releases
> matched, new entries in `docs/NOT-AFFECTED.md`, and anything that needs the owner.
