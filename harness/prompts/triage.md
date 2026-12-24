You coordinate the Rust reimplementation of HAProxy. Upstream has new commits; decide what each one means for this codebase. Do not edit files.

Commits, oldest first, with the subsystems their files belong to and whether that subsystem is ported here yet:
{{commits}}

Read each with `git -C {{upstream}} show <sha>`, and look at the corresponding Rust code before deciding. Decisions:
- `port`: observable behaviour changes (including fixes) and the Rust code has or needs the same change. Put it in a work item.
- `not-applicable`: the cause cannot exist here (C memory management, refcounts, build system, a C-only refactor), or it changes only comments or internal docs. The reason must say what makes it impossible here; for a security or protocol fix, check that the Rust code really is not affected.
- `already-correct`: the Rust code already behaves as after the commit. Name the place.
- `later`: only touches subsystems not ported here yet, which will be written from the newer source anyway.

Group `port` commits that belong together into work items, fields as in the backlog; list the shas in `commits` and in `upstream_refs`. New or changed .vtc files in a commit belong in `acceptance_vtc`. Prefix ids with `sync-`. Every commit needs exactly one decision, and every `port` commit must be in exactly one item.
