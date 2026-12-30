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
- `nobody` reaches neither the scratchpad nor a home directory: binaries and files of such a run go into a `mktemp -d` right
  below `/tmp` with mode 755, removed afterwards.
- Once the threads run, a process without `insecure-fork-wanted` can make no more: a thread of ours made later fails for a
  user other than root, now and then. Make every one before `seal_process()`.
- A request which succeeds proves little about kept capabilities: a `usesrc` of a local address works without any. Read CapEff.

## Where the threads may run, and what each process is limited to

`python3 .claude/skills/compare-privileges/placement.py <reference>/haproxy <ours> FIRST LAST` starts random `global`
sections under `taskset`, some with a made-up `/sys/devices/system` (`unshare -m`, the trees of
`compare-with-reference/scripts/topology.py`), and compares `Cpus_allowed_list` of every thread of every process, their limits,
`show info` and the messages of the start. `--show ... SEED` prints one case. Three hundred cases take about four minutes. Give
it a stripped copy named `haproxy`.

- A thread that `cpu-map` leaves out keeps what the thread which created it had, which in C is thread 1's: only a case
  where thread 1 is mapped and another is not shows it.
- With `-W` the master is bound to the usable processors of the topology, which differs from what it had only under a
  made-up tree.
- The reference starts and then answers nothing for some `thread-group` lines which give a group lower threads than an
  earlier group has; with a `-dc` run of it use `timeout -s KILL`, since it then ignores SIGTERM too.
- `-W` with thread groups: the master's socket pair has one listener in the worker (thread 1 of group 1), which counts in
  `maxsock` and so in the automatic `maxconn`.

## Descriptors

`descriptors.py HAPROXY` lists `/proc/<pid>/fd` after the start, `descriptor_limits.py HAPROXY` provokes the limits.

- C holds one descriptor for each listener, whatever the number of threads, and three for each thread. Ours holds one per
  thread more, the signal driver which tokio's `process` feature adds to each runtime, and a handful for the process: the
  limit on descriptor *numbers* is raised by those (`startup.rs`, `max_fd`), the rlimit is not. So where the rlimit
  cannot be had, ours serves that many connections fewer. A new descriptor per thread or per listener at the start needs
  a reason.
- The opportunistic chroot takes `/bin/sh` from an external check: `chroot /` in a case which runs one.


## Reading what differs

Every case agrees but `root-noprealloc`, whose `FDSize` is 1024 for ours: `grow_descriptor_table` gives the table its
room before there are threads. Anything else is a fault of ours, however old: that a build from before differs in the
same way only says that it is not new. A thread made with `std::thread` gets neither `NoNewPrivs` nor its processors
unless it takes them itself (`on_thread_start`).
