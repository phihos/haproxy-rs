---
name: compare-master-worker
description: Run the reference haproxy and ours as master and worker (-W, -Ws, -S, reload, failing reloads, dying workers, sd_notify, daemon) and diff what the master CLI answers, what is printed and how they exit; count lost connections over many reloads. Use for any work on crates/haproxy/src/master, -x/_getsocks, or anything that must survive a reload.
---

# Compare master-worker behaviour

    python3 scripts/scenarios.py <reference dir>/haproxy target/debug/haproxy [NAME...]
    python3 scripts/reload.py <binary> 30      # once per binary, compare

`scenarios.py` runs each scenario in its own directory and diffs the two. Master and worker write to
one output in no fixed order, so runs of messages are compared per writer; a difference of order within one writer is real.

Traps:

- `reload.py` listens on a fixed port: run the two binaries one after the other.
- `abns@` binds the whole `sun_path`, padded with zeros; a script connects by name to `abnsz@` only.

- A `-S` or `stats socket` path needs `unix@`; without it the address is read as host:port.
- Start test processes with a minimal environment: `show env` prints all of it.
- `NOTIFY_SOCKET` must be an absolute path, else nothing is sent and both sides agree on silence.
- `-c` never creates the master CLI, so its `-S` errors only appear in a running master.
- `vtest` runs one test by hand with `HAPROXY_PROGRAM=$PWD/target/debug/haproxy vtest -Dhaproxy_version=... x.vtc`.
- A chrooted process (the default for root) cannot open `/dev/null` any more. Open it before.
- Rust's stack-overflow handler swallows the first `SIGSEGV` or `SIGBUS` which is sent; `main` sets both back to the
  default. A new binary of the workspace which is signalled in a comparison needs the same.

## What scenarios differ in by themselves

C differs from itself in these too, so repeat before reading a difference as ours: an old worker ends before or after
the reply to a reload and the next `show proc` (`max-reloads`, `bad-global-section`); master and worker write their
startup lines in either order, which renumbers `P0`/`P1`; `user; mcli-debug-mode on` is left unanswered in about 7 of
100 runs. Running scenarios beside each other needs a network namespace each: they share ports 18441 and 18442, and one
run's connections then reach the other (`cumulated conns` differs). There is no `ip` here: bring `lo` up with the
`SIOCSIFFLAGS` ioctl before `exec` under `unshare -n`.

## `HAPROXY_MWORKER_REEXEC`

C asks its environment for it again and again, so `unsetenv`/`resetenv` of a global section change the process list,
`-D` on reload, `quiet` and whether a failed reload ends the master. `python3 -B scripts/reexec.py <reference> <ours>`.

## The environment children and scripts see

    python3 -B scripts/environment.py <reference haproxy> <ours> ['plain W ok' ...]

- As root, C's worker chroots into an empty directory unless the configuration says otherwise (`chroot /`): an
  external check or `io.popen` at run time then fails with `ENOENT` in both, which looks like a broken script.
- An external check gets `PATH` empty unless the backend has `external-check path`: name `/bin/cat` in full.
- `SSLKEYLOGFILE` is gone for everything read after the global options; a master has it back after a reload only
  for the next program, and one which could not read the new global options keeps it.

## Listeners which move, pause and are counted

All as root in a network namespace of their own, so copies of one can run side by side (with `side.py`, prefix
`BASE=1`, else it runs them in turn).

    python3 -B scripts/takeover.py OLD NEW [plain|groups|byshard [ROUNDS]]   # -x between any two, under load
    python3 -B scripts/pause.py HAPROXY [CASE...]     # SIGTTOU/SIGTTIN, disable/enable, soft stop, maxconn
    python3 -B scripts/states.py HAPROXY [plain|groups|byshard]   # show stat/info/fd around limits and shutdowns

    python3 -B scripts/takeover_udp.py REFERENCE OLD NEW   # datagrams and QUIC requests during eight takeovers

Run `takeover.py` for all four pairings and compare each with C to C. With many threads which socket of a shard
gets a connection is the kernel's choice, and `CurrStreams`/`Jobs` of ours may still count the CLI connection just
before. A C process which is replaced stays about 2.5 s if its `peers` section names a peer which does not answer.
A registered socket which was paused and resumed stays readable for tokio for good (`Listener::is_stale`): a path
which looks without accepting must notice it, or one thread spins and the watchdog ends the process.

## When does the old process end

`scripts/softstop_clients.py <reference haproxy> <ours>` shows what HTTP/1, HTTP/2, TCP and TLS clients see around
`SIGUSR1` (kept or closed, GOAWAY, `hard-stop-after`). C closes at once only what is idle as the stop begins; a
connection which becomes idle later is kept. In a unit test, close the client before the stop.
`scripts/softstop_waiting.py REF OURS` adds what is logged and counted, for `close-spread-time`, which C applies
at each look of a mux at its timer: also to half a head, to one idle after the stop and after a late handshake.
`grace` is a `global` keyword.

    python3 -B scripts/softstop.py <reference haproxy> <ours> [case.lua...]

`scripts/softstop_race.py <haproxy> 4 40` stops at the moment a response has arrived.

Each case of `softstop/` starts both, keeps something open (a script's socket, a subscription, a waiting command),
sends `SIGUSR1` and reports how long the process lives and what it says. What holds C's process is `jobs`:
sessions (those of Lua sockets and of the httpclient too) and every asynchronous event subscription until its end
has been handled; `hard-stop-after` shuts the streams. A CLI connection whose client does not close stays until
`stats timeout` in C (ours does not yet keep it): a driver must close it, or C never ends for a reason of its own.

## How long the old process takes

    quiet.sh unshare -n python3 scripts/endtime.py <haproxy> LABEL [--modes usr1,reload,cli] [--strace]

Milliseconds from the signal to the worker's exit and to the master's line; `cli` also says how often the answer to
`reload` already holds `Former worker`. That answer comes from `_loadstatus`, which looks every 50 ms, so it holds the
line unless the new worker became ready just before a look: how long a start takes modulo 50 ms decides how often
`max-reloads` and `bad-global-section` of `scenarios.py` show the commonest output, more than how fast the old worker
ends (compare `after ready`). Measure optimised builds only: a debug worker takes twice as long to start.

## `mcli-debug-mode`

`scenarios.py ... mcli-debug-mode`. The master forwards each command of a line on its own, so no setting of one command
reaches the next. Its `show info` gives `Maxsock` 2 * maxconn + 35 + 11 per `-S`.
