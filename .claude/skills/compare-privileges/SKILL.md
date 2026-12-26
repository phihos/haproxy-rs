---
name: compare-privileges
description: Start the reference haproxy and ours as root, as nobody, with file or ambient capabilities and with a reduced bounding set, and diff what /proc says of every process and thread (ids, capability sets, NoNewPrivs, root, user namespace, FDSize). Use for work on user/group, chroot, setcap, capabilities, no-new-privs, descriptor limits or master-worker process setup.
---

# Privileges of the running processes

`python3 .claude/skills/compare-privileges/privileges.py <reference>/haproxy target/debug/haproxy [name...]`
(as root; `SHOW=1` also prints the cases which agree). A case is one `sc(...)` line: how it is started, the file capabilities of its
copy of the binary, lines for `global`, the section and the server, and the arguments. All cases take about two minutes, so run
them in the background.

- Copies are stripped first (a debug binary is 130 MB, stripped a tenth), and each case removes its own: copies for every case
  filled the disk once. File capabilities work on a stripped copy. `setcap` on the copy only, never on a file of the system.
- `/proc/<pid>/status` shows the first thread only: compare every `task/*/status`. `capset()` and `PR_SET_NO_NEW_PRIVS` change one
  thread, and our first thread is not one of those that serve.
- To take a capability from root: `setpriv --bounding-set=-net_raw ...` (the permitted set of a root process is made from the
  bounding set at `exec`). To give some to another user: file capabilities, or `setpriv --inh-caps=+x --ambient-caps=+x`.
- Started by another user without a `chroot` line, haproxy moves into a new user namespace (the opportunistic chroot), and `/proc`
  then shows the sets of that namespace. Add `chroot /` or `set-dumpable` to the case to see what was kept.
- A request which succeeds proves little about kept capabilities: a `usesrc` of a local address works without any. Read CapEff.
