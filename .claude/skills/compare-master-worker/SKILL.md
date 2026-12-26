---
name: compare-master-worker
description: Run the reference haproxy and ours as master and worker (-W, -Ws, -S, reload, failing reloads, dying workers, sd_notify, daemon) and diff what the master CLI answers, what is printed and how they exit; count lost connections over many reloads. Use for any work on crates/haproxy/src/master, -x/_getsocks, or anything that must survive a reload.
---

# Compare master-worker behaviour

    python3 scripts/scenarios.py <reference dir>/haproxy target/debug/haproxy [NAME...]
    python3 scripts/reload.py <binary> 30      # once per binary, compare

`scenarios.py` runs each scenario in its own directory and diffs the two. The order of master and worker lines
right after a fork is a race in both; a difference of that kind goes away on a second run.

Traps:

- A `-S` or `stats socket` path needs `unix@`; without it the address is read as host:port.
- Start test processes with a minimal environment: `show env` prints all of it.
- `NOTIFY_SOCKET` must be an absolute path, else nothing is sent and both sides agree on silence.
- `-c` never creates the master CLI, so its `-S` errors only appear in a running master.
- `vtest` runs one test by hand with `HAPROXY_PROGRAM=$PWD/target/debug/haproxy vtest -Dhaproxy_version=... x.vtc`.
- A chrooted process (the default for root) cannot open `/dev/null` any more. Open it before.
- Rust's stack-overflow handler swallows the first `SIGSEGV` or `SIGBUS` which is sent; `main` sets both back to the
  default. A new binary of the workspace which is signalled in a comparison needs the same.
