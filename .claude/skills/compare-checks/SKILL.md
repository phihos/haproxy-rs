---
name: compare-checks
description: Run health checks of the reference haproxy and ours against scripted servers that change their behaviour on a time line, and diff log messages, CLI answers, the bytes and connection ends each server sees and the times of the checks; load test many checked servers. Use for any work on crates/hap-proxy/src/checks, server state changes, option *-check, tcp-check, http-check, observe, track, slowstart or agent checks.
---
# Compare health checks with the reference

```sh
cargo build                                   # at the root: a build inside a crate leaves the binary stale
python3 -B .claude/skills/compare-checks/scripts/checks.py \
    .claude/skills/compare-checks/scripts/cases_checks.py [name-part] [-v] [--only ref|ours]
python3 -B .claude/skills/compare-checks/scripts/load.py BINARY 1000 8 ok      # once per proxy
python3 -B .claude/skills/compare-checks/scripts/load.py BINARY 200 6 mixed    # hang, flood, drip, close
```

For anything that changes what Lua's `core.event_sub` is told (state changes, checks, the CLI's server commands):

```sh
python3 -B .claude/skills/compare-checks/scripts/events.py <reference haproxy> target/debug/haproxy
```

`scripts/external_load.py BINARY 600 10 hang [threads]` runs many external checks: runs a second, CPU and page faults
of the proxy, waits of requests beside them and the results. Lateness shows as `check passed` of a script which always
runs past its time; with `nbthread 1` the reference shows some too. `scripts/external_leak.py BINARY 30 KIND` watches
memory, descriptors and processes over some ten thousand runs.

A child is made with `CLONE_VM | CLONE_VFORK` (`process/launch.rs`): std's `Command` forks as soon as it has a
`pre_exec`, which copies the page tables (400 us and 1300 page faults a run here, 60 us and none so) and waits for the
program. The thread still waits for `exec()`, about a millisecond on a busy machine, so starts take turns. To time such
candidates, a program of a few dozen lines which starts `/bin/true` beside threads which write their memory and reads
`getrusage()` tells in seconds what a whole proxy run hides.

`checks.py` describes the case form in its header. `-v` shows everything both said, which is the quickest way to learn a
behaviour before writing it. About 100 cases take three minutes.

`cases_agent_random.py` makes random agent answers (`SEED=1 N=60`); run it with `OURS=<reference>` first, which must
give no difference. Ask `show stat` no later than 2s, or `lastchg` differs by the second it falls into.

Other case files: `cases_agent.py` (agent answers, their CLI commands, added servers), `cases_external.py` (external
checks, with their scripts), `cases_socks.py` (checks and traffic through a scripted SOCKS4 proxy, which a server of
`servers` plays), `cases_init.py` (the health and state each server starts with; compare `show servers state`, the logs
are random there). A case may add `args` (argv), `before` (a callable) and POST `requests` `(at, path, body)`.

`scripts/tls_checks.py` is for checks over TLS: a Python TLS server says whether each connection resumed a session and how
the proxy ended it (answer, silence, close, FIN, garbage, failed verification, versions, ALPN). It runs both binaries itself.

`cases_timing.py` has answers which are late, dripping, half-closed or never come, under each combination of
`inter`, `timeout check`, `connect` and `server`. In C the check's deadline is set at each connect step and never
renewed by what is read or written.

## Cases which differ now and then

`OURS=.. scripts/repeat.py CASES.py r71204,r71218 10 [dir]` runs each case with the reference twice and ours once, in
turns, and prints how often each comparison differed. Only a case clearly more often different with ours is worth a
look; 10 rounds leave 2 against 5 open, 30 settle it. Compare with a `quick` or release build: the debug binary reaches
its first check some 20 ms later, which shifts every case whose requests or CLI questions are timed by the clock.

A layer 4 check of a server is never accepted by a scripted server (`tcp-smart-connect` leaves the last ACK out, and the
reset removes it): a case which waits for a connection needs a check which sends or expects something.

The first checks are timed from the end of the configuration (`Shared::checks_from`, C's `now_ms` in `start_checks()`),
not from the start of the loop: what `register_init` takes lets those whose time has passed run at once.

## What many checked servers cost at rest, and when the checks arrive

`scripts/wake.py <reference> c=<reference> ours=BINARY` gives `epoll_wait` calls, context switches and CPU a second for 100
and 1000 servers, `inter` 100ms and 2s, one thread and four. C reads `now_ms` once a turn of its loop, so all which end in
one turn are armed for one millisecond and batches gather; adjacent ones merge as the sleeps overshoot, which takes tens of
seconds (`--settle=60`: 4 s after the start the figures say little). C sleeps `next - now_ms` with the `now_ms` of the last
poll, so it oversleeps by the turn's work and merges sooner than tokio, which sleeps from the current time: 2 batches of 100
checks in C where ours has a few more, the same at 1000 servers. The same oversleep is why C's timers come later than ours
under load. Count on a `quick` build: a debug build's longer turns merge sooner and flatter the figure. A time which a check
is armed from comes from `checks::now`, never from `Instant::now()`.

A shipped build kept from earlier in the day is no base here when checks have changed since: a build of main from before
`checks-idle` made a change of pacing look like 120 switches a second fewer with no client at all. Compare the row without
a client first; base, twin and new must agree there unless the change is meant to reach it.

Pacing by the connections of each thread instead of the process's was tried (`checks-pace`) and not taken: with one idle
client nothing changes at 100 servers at 1, 2 and 4 threads; at 1000 servers it saves a fifth to a third of the context
switches and costs about a tenth more CPU.

A thread-local count of connections no command shows. To see that one comes back to zero, print it for a while from where it changes, run every end of a connection over all kinds of
listener (HTTP/1, HTTP/2, TLS, QUIC through a `server quic4@` of the same process, reverse HTTP, stats socket,
`log-forward`, peers) with `nbthread 4`, and take the last line of each thread.

`scripts/times.py c=<reference> ours=BINARY --secs=600 [--spread=20]` shows the spread at the start, the gaps (with
`fastinter`, `downinter`, agent checks) and the drift, both builds at once. C itself drifts 1 to 4 ms a check.

`scripts/syscalls.py` gives the system calls of one check, each build in turn, and `scripts/strikes.py` when a check
with `timeout check 1ms` is given up (1.1 ms after the connect in both, January 2027). A proxy which ends at start (a
backend with no frontend) gives empty figures, and `strace -p` on it says "Operation not permitted".

Where a check's CPU goes: `callgrind` of the shipped build counts what `memcpy` moves (a byte is an instruction), and
`RUSTC_BOOTSTRAP=1 cargo rustc -p hap-proxy --lib -- -Zprint-type-sizes` (3 minutes) says which futures are big. A run's
future of 11 kB was moved 11 kB a check. Box the steps which few checks take, and take `self` by reference: a future of
an `async fn(self)` holds it twice. Line tables for `perf`: `RUSTC_WRAPPER` adding `-Cdebuginfo=line-tables-only
-Cstrip=none` to `scripts/release/build.sh --profile FILE` (9 minutes).

Tried and left: one sleep a thread for all checks, which falls behind by the work of each turn as C's does. With 100
servers every 100 ms it did not gather them into fewer batches than tokio's timers do (5 to 8 a 100 ms after 30 s, C 3).

`--kind=agent` of `syscalls.py` (`--check=agent` of `wake.py`) has the reference answer agent checks with a Lua
service (`agent_server.py`). `scripts/beside.py` gives the latency of requests beside many checks, and
`scripts/waits.py` splits the returns of `epoll_wait` into events, timers which started checks and timers which
did nothing: with 100 servers every 100 ms the reference has one batch an interval, ours three, plus about a dozen
empty returns a second where tokio's wheel hands a timer down a level.

While a thread serves clients, its checks start one at a time and it looks at its sockets after every 16
(`checks/pace.rs`): with tokio alone, a request which arrives while a batch is queued waits for all of it (p99 2 to
4 ms beside 1000 servers at 100 ms, 0.3 to 0.5 ms paced, C 2 ms; 8 to 64 starts a look differ little). Pacing
without clients was tried and left out: the ends of a batch spread over its length, so do the next due times, and an
idle thread wakes 2 to 3 times as often, for the same CPU.

Any `strace` of a busy proxy (`wake.py`'s `epoll_wait` column, `waits.py`) makes a `connect` some ten times slower
and so changes the batches which it counts: judge a change of scheduling by the CPU and context switches which
`wake.py` reads from `/proc`, and by `beside.py`.

`scripts/wake_side.py <reference> c=<reference> base=.. twin=.. new=..` runs all builds at once, round after round:
use it to compare builds, as the load of the machine moves `wake.py`'s figures, taken in turn, by half.
`scripts/instructions.py` gives the instructions of one check (9,000 in C, 12,600 in ours, January 2027: a quarter
of a millisecond of CPU a second at 1,000 checks, so wake-ups and system calls are what counts).

A thread takes a run of neighbouring checks (`thread_of`), as only checks which fall due within a turn of one
thread gather into one wake-up: dealt one by one, four threads woke twice as often as one. A change of where
checks run is judged at 1, 2 and 4 threads. With a client connected the checks are paced, which must not take a small batch apart more than it must
(`checks/pace.rs`): starts count since the last sleep. The p99 of `beside.py` at one thread moves between 0.3 and 2.4 ms
for one build on a shared machine: a twin and several runs before a number of starts is judged by it.

## How C reads a check's connection, and how it ends

One `recv` where it comes back short; an end which the poller has reported by then is taken without another
(`raw_sock_to_buf`). A close drains only a descriptor the poller calls ready, and one with a reported end is not
read at all (`sock_drain`): it gets a FIN, the others a reset. Ours does the same with `take_heard_end` and
`drain_before_close`. `scripts/with_end.py <ref> <ours>` sends answer and end in one packet. Which of reset and
FIN the reference sends then is chance (up to a third resets in some runs of a case): run a case many times before
calling it a difference, and never from one run. `connect-several` of `cases_timing.py` differs in about half of the
runs of any build: its CLI question meets a check under way.

## `check-reuse-pool`, `show activity` and checks by thread

- `scripts/cases_reuse_random.py` (`SEED=1 N=80`) puts random reuse settings in front of HTTP/1 and HTTP/2 servers, with
  traffic over the same pool. Which thread keeps an idle connection is chance in both, so cases which ask
  `show servers conn` set `nbthread 1` (the default here is 4).
- The `check_started`, `check_running` and `check_active` rows of `show activity` show which checks hold a turn under
  `tune.max-checks-per-thread`. Where a check runs is chance in C: compare totals and rates, over several runs.
- A case's `global` lines configure both: `checks.py` says `refused` and counts them when neither starts, and `-v` or the
  `SAMPLE` line's `reached` shows whether anything ran at all. Twenty "same" of a refused configuration prove nothing.
- With `check-reuse-pool`, ask between two checks (`inter 300ms`: at 1.4s, not 1.25s), and compare the reference with
  itself on the same seed: an HTTP/2 server which sends HEADERS and DATA apart races, and under load so does the CLI.
- A script of your own in the directory of another must not be named like a module (`dis.py`, `csv.py`): every script
  beside it then imports it.
- A QUIC server's HTTP check sends its request in C; a test server refuses one without a `host` header, which reads as
  "Socket error". Give `http-check send hdr host a` before concluding anything from a check over QUIC.

## QUIC, TLS with peers of its own, `rhttp@`, load

- `scripts/quic_checks.py [name-part] [-v]`: the reference as the QUIC server (its `quic` traces give the frames of each
  check connection) in front of a scripted HTTP/1 application. `SEED=1 N=40 quic_checks.py random`. A case's `commands`
  go to the CLI (`add server`). Stream chunk sizes of a long request and how many checks fit into the time differ.
- `scripts/rhttp_checks.py BINARY`: a check before and after the device of a reverse connection has come and gone.
- `scripts/quic_load.py`, `scripts/reuse_load.py` (TLS, FastCGI, peers which stall): the reference then ours per kind,
  with memory and descriptors. `scripts/overload.py BINARY`: checks done beside slow servers under
  `tune.max-checks-per-thread`; run it several times in turn, the reference's own figures move by a quarter.
- `ssl_sess` and `ssl_failed_handshake` of a server count check handshakes too. A server added over the CLI takes another
  path for almost every setting: compare the answer, the log and whether its checks pass.

## `observe` and how server connections end

`scripts/observe_random.py SEED CASES` puts random `observe`/`retries`/`retry-on`/`on-error` settings in front of a
scripted HTTP/1 or HTTP/2 server whose behaviour the request's path chooses per attempt, and diffs answers, logs, warnings,
counters and how the proxy ended every server connection. Start with the matrix, which says at once which behaviour is
wrong: `--each` (one behaviour per case), then `--each 2 all-retryable-errors`, `--each --down` (who is still counted on the
server when it goes down) and `--each --second` (on a kept connection). `--only N` repeats one case. The reference differs
from itself in 2 to 4 of 100 random cases; a server which sends and shuts without a pause is a race.

- C resets a server connection unless it has read the server's end, or closes a connection it has no complaint about: one
  whose response is sent again for its status, and a failed TLS handshake of an HTTP (not `mode tcp`) stream.
- `traffic-proxy-v2` of `cases_socks.py` sometimes ends `closed` where it ends `reset` alone: the reference's own race.

## Server state files

`scripts/statefile_fields.py` and `scripts/statefile_reload.py` (absolute paths in `REF` and `OURS`; about a minute each).
The first writes lines field by field, so it reaches what no dump contains; the second dumps after random CLI commands and
loads into a changed configuration. A server which was down when the file says STARTING keeps the effective weight of
the first step (`throttle`, `weight`) until something computes it anew.
`CMAINT` is not part of `SRV_ADMF_MAINT`, and `srv_set_fqdn` changes nothing without `resolvers`.

## Messages at start and on the CLI

`scripts/server_messages.py $REF $OURS` (absolute paths, under a minute) compares what both say about state files which
cannot be used, `email-alert` without Lua, and `add server` and `set server` with every refusal it knows. `-c` shows none
of it. Its stats socket needs an absolute path: a refused configuration gives two equal outputs and a false "same", so
look at what it printed when a case is new.

## Traps of timing

- A command sent at the moment of a periodic check gives either state in either proxy: give cases about commands
  `inter 5s`, or keep commands away from multiples of `inter`.
- `lastchg` and `downtime` count whole seconds from different origins; the script hides 0 to 2.
- A CLI answer at 0.05s may or may not see the first check in progress (`* INI`): delay the server's reply.
- The time of a check moves by the durations of the ones before it, so "ask between two checks" cannot be a time of the
  clock: give the case `after` (server, n, delay). Not for layer 4 checks, whose connections the server never accepts.
- The server's quiet moment (0.05s) plus one pause of 0.05s is 100ms: a `timeout check` of that length is a coin toss.

## How the reference behaves where guessing goes wrong

- A server which took nothing from a `default-server` starts with health 0 although it is up, so the first good check
  says `1/2 DOWN` and `show stat` may say `UP -1/3`.
- A check connection neither offers nor keeps a TLS session.
- A check connection is reset, unless the server closed first; between two `connect` steps of an HTTP check the first one
  is closed with a FIN.
- The custom expect rules of the protocols record their result and the end of the ruleset records another, so one run can
  raise the health twice.
- `set server .. check-addr` refuses every address (`str2sa_range` without options), `check-port` answers nothing.
- A slowstart ends with a second `Server x is UP.` message.
- Two `http-check send` in one ruleset without a `connect` between make `-c` of the reference crash after its alert.
- `expect custom` and http-check lines in a frontend inheriting a check from `defaults` crash it too.

- The `PATH` of an external check is empty: a script which names `sleep`, `mkdir`
  or `env` without their directory runs none of it and still "passes". Both
  proxies run at once, so what a script remembers goes under `$PPID`.
- External checks as root fail with "No such file or directory" in the reference: it chroots by default. Say
  `chroot /` in `global`.
- The reason in brackets after a failed check is whatever `errno` still holds: "(Message too long)" comes and goes
  between two runs of the reference.
- One case which differs only in the end of the last connection (`closed` against `reset`) was still in flight when the
  run ended: repeat it.
- A machine may have no IPv6: `socket()` then fails in both.

## Not covered by the script

Reload in master-worker mode, TLS checks with certificates (the `tcp-check-ssl`, `tls_health_checks` VTCs do), queued
requests (run `compare-http-exchanges/scripts/queues.py` after any change to server states).

## Before handing in (any item)

- A build of an older commit for comparison gets a target directory of its own: with `CARGO_TARGET_DIR` shared between
  two source trees cargo takes the other tree's libraries for fresh ones.

- `port/items/*.toml` and `docs/DEVIATIONS.md` are protected: put the wanted change into the report. The merge replays every
  commit, so a later restore is not enough: squash until no commit of the branch touches them.
- `websocket.vtc` failing with `504 == "502"` comes from a long `TMPDIR` around `port.py check`; the reference fails the
  same way. Run the check without `TMPDIR` of your own.
- A `REGRESSION` on `port/configs/lua-keywords.cfg` whose outputs differ only in the clock of Lua's `[info]` line is chance
  (the two runs fell into different seconds): run the gates again.

`scripts/admin_states.py` changes states, weights and health of tracked and tracking servers at random over the CLI and compares the answer and the
warnings of every step: run a few seeds side by side, each with a directory of its own, after any change of server states.

`scripts/traces.py <ref> <ours> <lo> <hi>` (or `show <seed>`) compares the lines of `trace check` over random checks.

## Slowstart

- The `weight` column of `show stat` is the effective weight, so a slowstart is followed without traffic with
  `set server ... health down|stopping|up`. C computes the first weight and the first dequeue of a server which comes
  up from the time of the change before, the later steps from this one.
