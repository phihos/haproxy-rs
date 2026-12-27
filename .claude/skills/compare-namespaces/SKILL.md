---
name: compare-namespaces
description: Run the reference haproxy and ours with `namespace` bind and server lines inside a mount and network namespace of their own, and diff what clients of each namespace, the servers, the logs and /proc see; also a reload, master-worker, missing privileges, QUIC and threads. Use for work on namespaces or on anything that makes sockets.
---

# Network namespaces

`timeout 200 python3 -B .claude/skills/compare-namespaces/compare.py <reference>/haproxy target/debug/haproxy [case...]`
(as root; `SHOW=1` prints what agrees too). `lab.py` is what a script of your own imports:

- There is no `ip`. `unshare -m -n` as root, then a tmpfs on `/run` of that mount namespace, and each namespace is
  `unshare -n mount --bind /proc/self/ns/net /run/netns/<name>`. Nothing shows outside, and it all goes with the processes.
- `lo` is up after one ioctl (`SIOCSIFFLAGS`). No veth pair is needed: each namespace has its own 127.0.0.1.
- `os.setns()` moves the calling thread only; a socket stays in the namespace it was made in.
- `/proc/net` is the main thread's namespace: read `/proc/thread-self/net/...` after `os.setns()`.
- A `socket()` which fails for another reason than a lack of something (`EINVAL`, a file of `/run/netns` which is no
  namespace) ends in `500 IC` at once in C (cases `internal`, `not_a_namespace`).
- With more than one thread the order of connection counts in a log line and the round robin's first server vary between runs
  of C itself: cases which compare them set `nbthread 1`, and `balance source` where servers differ.
- In C a connection's own QUIC socket is made in the process's namespace, so a `quic4@` bind line in a namespace
  only answers with `tune.quic.fe.sock-per-conn force-off`. Ours does the same.
- `check_fails` differs in the first `is DOWN` line only: C's `info` says `(Inappropriate ioctl for device)` there if the
  failure's own `send_log()` was the first line the logger wrote to a `stdout`/`stderr` which is no terminal (its `isatty()`
  leaves `ENOTTY`). Without a logger, on a terminal, or once a line has gone out, it says `Invalid argument`. `show stat`
  and later runs agree.

# Source addresses and keys of connections

`timeout 500 python3 -B .claude/skills/compare-namespaces/source.py <reference>/haproxy target/debug/haproxy [case...]`
(as root, about 100 s): `source`, `usesrc`, `tcp-md5sig` and `tfo` for streams, checks, agents, peers, rings, log
backends, SPOE and FastCGI, told apart by the address the server sees. In an own network namespace `usesrc` needs nothing
set up (`IP_TRANSPARENT` takes any address of `lo`), and `TCP_MD5SIG` (option 14) on the listener makes it take only
those who sign.

`leak.py <haproxy> [seconds]` runs connections between namespaces to every kind of end and prints descriptors and VmRSS;
run it for both side by side. The two `setns()` of a connection cost about 1 us together (measured alone): too little
to show in the CPU time per connection of a shared machine.
- QUIC servers: `%bi` of an attempt which times out is `-` or the source address by chance, in the reference too.

`random_connect.py <reference> <ours> [seed [cases]]` mixes servers which fail in every way with ones which answer and
compares log lines and `show stat` (C against itself: 0 differ; `FIRST=n` shows cases, `ONLY=n ALL=1` one in full).
