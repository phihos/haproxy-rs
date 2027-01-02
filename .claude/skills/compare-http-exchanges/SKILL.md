---
name: compare-http-exchanges
description: Send raw bytes, split and broken ones included, through the reference haproxy and ours to scripted servers and diff what client and server see; also compare which server each request reaches. Use for any work on the runtime (framing, rules, timeouts, errors, load balancing, connection modes).
---
# Compare exchanges with the reference

```sh
cargo build
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py \
    .claude/skills/compare-http-exchanges/scripts/cases_h1.py          # all cases
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py \
    .claude/skills/compare-http-exchanges/scripts/cases_rules.py       # rule actions, maps aside
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py CASES.py name-part
python3 -B .claude/skills/compare-http-exchanges/scripts/random_rules.py 1   # waits, sizes, rewrites
python3 -B .claude/skills/compare-http-exchanges/scripts/balance.py 30 1   # which server, every algorithm
python3 -B .claude/skills/compare-http-exchanges/scripts/server_states.py R O 1 60  # state changes: who gets it, show stat
python3 -B .claude/skills/compare-http-exchanges/scripts/stuck.py          # slow and stuck peers, with times
python3 -B .claude/skills/compare-http-exchanges/scripts/limits.py         # maxconn, CPU at the limit
python3 -B .claude/skills/compare-http-exchanges/scripts/timeouts.py -v    # what starts a timeout anew
```

`LOG=1 exchange.py CASES.py` also diffs the log: give CONFIG `log stdout format raw daemon`, `log global` and a
`log-format` without times (`%ST %tsc %B %U`). Status, termination state and byte counts often differ where client and
server see the same.

Why the reference does something: run it by hand with `-dt h1:state:minimal` (or `h1:data:advanced`, which shows the HTX
blocks; sources `h1`, `h2`, `stream`; `-dt help`). The traces name the line of C which refused or closed. Data which
"passes" only without `tune.disable-fast-forward` (`-dZf`) never goes through HTX.

A `-db` process killed while its server script still sleeps says nothing about how a stream would have ended: give the
client a `wait` beyond the timeouts, and make one server script close early and one stay, since a client's end often
only shows once the server answers the half-close.

`timeouts.py` runs some 46 peers which send in pieces (heads, chunk sizes, trailers, H2 frames, FastCGI records,
uploads, tunnels, request heads) at once, in 15 seconds. A timeout in C counts from the last time something complete
was handed on (`sc_ep_report_read_activity`), not from the last byte read, and a write counts for the reading side too
unless `option independent-streams`: give a wait a deadline from that time, never a fresh `timeout()` per read. A read which brings only framing (a chunk's size line or
line end) is no such thing: a future which returns for it starts the caller's time anew.

**Several files or builds:** `scripts/cases.sh OUT_DIR "BUILD..." FILE...` runs all of them at the same time and prints per file and build
which cases differ. 24 files take 3 minutes instead of 17, with the machine at a load below 2. Give it your build and the one you
started from in one call: what differs in both is not yours. Builds which are both named `haproxy` print alike: compare `OUT_DIR/NAME.1` and `.2`. Repeat a case that differs only there alone, by name: a few race.

`pieces_quic_httpclient.py` does the same for answers from a QUIC server and to the internal HTTP client (Lua's
`core.httpclient`), with a silent server, pauses over and under `timeout server`, and an early close.

## Output of stalled HTTP/2 clients

`scripts/h2stalled.py 400 BINARY...` (name the reference too) gives kB a connection for windows shut, default and open,
one and ten streams, cache and server; `scripts/h2sums.py BINARY 30 SEED` checks every body while clients are slow, stall,
resume, give small windows and leave (about two minutes: end it with `timeout 250`, not less).

dhat cannot open its output file once haproxy has set its descriptor limit: give the configuration `chroot /`, as these
scripts do. A buffer which is live "nowhere" in the code is one a connection kept empty: look at capacities, not lengths.

## Server states

`server_states.py REF OURS FIRST SECONDS [http|tcp|log]` draws backends of every algorithm and commands (health, maint,
drain, weight 0, `add server`, some with checks or agents) and reads after each who gets four requests or messages and
what `show stat` says; `SEED reduce` gives the shortest commands which still differ, `SEED show` every step. One process
per sequence and nothing waits without a check, so some hundred a minute. What C counts for a backend (`tot_weight`,
weights under `sticky`) depends on which transitions recompute a server's weight, which only such sequences show.

## Options that change headers

`exchange.py cases_options.py` (address headers, `except`, header name restrictions, `http-send-name-header`,
`checkcache`, retries), `cases_options_proxy.py` (the addresses of the PROXY protocol) and `cases_forwarded.py` (`option
forwarded`; only the client's port differs from run to run). `ratelimits.py` floods a frontend under `maxconnrate`,
`maxsessrate` and `maxsslrate` with connections that rules refuse and prints what each side counted: C counts
connections at accept, the process's sessions only once the accept has kept them, a frontend's sessions after its
`tcp-request session` rules. A case's `config` may open a
`bind` line of its own with `{fe}`. The sandbox has no IPv6 sockets: give IPv6 sources with `set-src` or a PROXY line.
There is no `ss`; see which socket options both set with `strace -f -e trace=setsockopt`.

## Variables

`scripts/vars.py SEED...` (ranges as `1-200`, about 2 s a seed) draws rules on every scope for eight frontends each,
with `tune.vars` limits, keep-alive requests and early ends, and diffs answers and log lines. C's order of
`dump_all_vars` is random: ask for one name. `-dM0` on the reference makes its runs repeat.

## Fetches about connections, streams and messages

`scripts/connfetch.py` asks both for the value of each such fetch over HTTP/1, HTTP/2 and HTTP/3 clients, HTTP/1 and
HTTP/2 servers and `mode tcp`, in request and response rules and in the log, and counts per kind how many had a value.
`--show` prints what the reference says. The reference is the HTTP/3 client (a `quic4@` gateway). `fc_unacked` and what
follows from it in the size of headers may differ from run to run.

`scripts/htxblocks.py SEED` rewrites headers and the request line at random and diffs every block as `internal.htx*`
shows it, which tells whether our message has C's layout.

- Allocate all ports of one configuration while holding the sockets: two equal ports make `SO_REUSEPORT` answer with
  the other frontend, which looks like a random difference.

## Acknowledgements and packets

`scripts/packets.py PORT` gives segments per request and the time of GET, POST in one and two writes and uploads. Run it
for the reference and for ours in front of a server which answers every request, and with `no option tcp-smart-accept`
in the frontend for the other behaviour of the same binary (on loopback a client which waits for an ACK loses 40 ms).
Which `TCP_QUICKACK` calls a request gets: `strace -D -f -o OUT -e trace=setsockopt haproxy -f CFG -db` (`-D`: the pid
you start is haproxy's, so killing it ends the run), send one request per case and read what the file grew by.
`bind`, `listen` and `connect` in the trace say whose descriptor it is. Ports which another run may also use get a
second listener (`SO_REUSEPORT`) without an error, and half of the answers are then the other one's.

## A client which comes back at once

`scripts/reconnect.py BINARY` asks each new connection what it was counted with, right after the client closed the one
before (`fe_conn` at accept and at the request, `dst_conn`, `conn_cur`, `maxconn` of 1), per protocol and `nbthread`.
C accepts inside the loop which polls, before it has ended anything: at `tcp-request connection` it says 2 about as
often as not, in `mode tcp` at the data too, and only an HTTP request of one thread always says 1. Run the reference
beside yours and compare rates; with four threads they move with the load (2 % to 25 %), so take several turns in
alternation. What makes ours differ is the order of accepts and polls: `strace -f -s 120 -e
trace=epoll_wait,accept4,close,recvfrom,sendto`, and look for an `accept4` which succeeds while an older descriptor is
open and no `epoll_wait` came in between. A count of turns (`tune.maxaccept`) belongs to one wake, not to the task.

`scripts/accept_rules.py BINARY` (deterministic; diff two runs, and C's two runs for what is random in it) holds,
drops and repeats connections against `tcp-request connection` and `session` rules, `maxconn` and PROXY headers, and
prints what clients, log, table and counters saw.

C's listener callback runs inside the poller loop, before any tasklet: within one poll a new connection is accepted,
and its rules run, before an old one ends, whichever event came first. Ours keeps that with `behind_what_is_ready()`
where a session ends. To learn which lock a thread spins on (`sched_yield` in `strace -c`, which `strace -k` cannot
unwind): a file `x.gdb` with `catch syscall sched_yield`, `commands`, `bt 8`, `continue`, `end`, `run -db -f a.cfg`,
and `gdb -batch -x x.gdb BINARY`. A `BINARY` which is a shell script around `strace` leaves haproxy running when the
script's `kill` comes: look with `pgrep -af` afterwards.

What one piece of a body costs: `icount.py` in the `fcgi` (`MPX=1 CONNS=20 SIZE=1048576/8184`) or `h2up`
(`SIZE=1048576`) mode and again with `SIZE=100`, the difference by the number of pieces, per function (`sum OUT N self`
of both). Take the before from a build made as the after is (`quick` and the shipped profile differ by a fifth), and
from the commit one starts from: a term which an older build showed was already gone. A filter of any kind sends a
wait down the path with boxes, so count with `fcgi-app` or a filter too, not only a plain server.

`scripts/fdstate.py BINARY` gives what `show sess all` and `show fd` say of each connection's descriptor after a
request which came at once, late, split or on a kept connection (`FD_POLL_IN`), and of transfers nobody reads
(`ACTIVE_W` of a blocked write, `READY_R` of a full read), which hap-net notes per descriptor. Whether a
server's first answer had to be waited for is a race with a fast server: C reads it only when its poller says so.

An accepted socket is registered with the runtime when it first has to wait (`hap-net/src/fd.rs`). Two things
follow from it, and both need a look when the place of a first wait moves. A connection which stays has to be
registered before its response is written (`register()` as the head is read), or the client which closes and comes
back is accepted before the end of the old one is seen: `reconnect.py` then says `[2/2]` for most of one thread.
And a read which does not wait (`left_already`) registers for nothing on a connection nobody has waited on; ask
`is_unwaited()` first. Who waits at a limit is woken after everything of the ended connection is let go
(`Slot::end`), else `maxconn 1` shows `src_conn_cur` 2.

`scripts/perfcount.sh BINARY THREADS` counts system calls, context switches and CPU per new connection with
tracepoints. Do not count this with `strace`: it slows the threads until no two are woken for one connection, and
both the failed `accept4`s and the sleeps vanish. `perf record -e cpu-clock` (the binary is under
`/usr/lib/linux-tools/*/`) shows them as `finish_task_switch`.

System calls and CPU need not move together. Ours accepts under one lock where C takes none: removing it took the
`sched_yield`s away and cost CPU per connection, as the threads woken for nothing went to sleep at once instead of
being there for the next connection. A change to who waits for whom is measured by CPU per connection
(`newconn.py`, `THREADS=1,2,4`, with a twin) before it is called a gain.

A build of the state before beside yours: `git archive <base> | tar x -C DIR/src`, `cp -a target/quick DIR/target/`,
then `find DIR/src -name '*.rs' -exec touch {} +` before `CARGO_TARGET_DIR=DIR/target cargo build --profile quick`.
Without the touch cargo takes the copied artifacts of your own sources for the old ones and says `Finished` at once.
`icount.py` needs the binary unstripped, else its lists are addresses. `icount.py sum` cannot read a dump made with
`--dump-instr=yes`, which `locked.py` needs: make two. `track` of `icount.py` is `track-sc` with a rate, `track3` three
counters, `stickon` `stick on src`; `saturate.py` has more forms (`SCENARIO=track-*`). `stick_mem.py NAME=BINARY...` gives
the memory of an entry, `stick_exact.py` the counts under four threads. A whole table of these times 3 threads and 3
builds takes over 15 minutes, past what a background command gets by default: give it a longer `timeout`.
The base with a profile, beside your own: `git archive main | tar x -C DIR/src`, and there
`CARGO_TARGET_DIR=DIR/target scripts/release/build.sh --out FILE`; two such builds at once take 12 minutes, as one does. A queue's
order shows in `%sc` of the one which gave a slot: one server with `maxconn 1` which answers late, several requests,
and `log-format "%sc %bq %sq %ST"` beside C.

`scripts/newconn.py ROUNDS NAME=BINARY...` (under `quiet.sh`) gives new connections a second, CPU per connection and
the p50 and p99 of a light client beside them, in the clear and with TLS; `KINDS=keep,h2,h2keep` adds connections of
a few requests and HTTP/2 (`conns.rs`). TLS with and without resumption, one connection at a time:
`compare-tls-handshakes/scripts/hscost.py C ship twin ec-X25519`.

A gap in CPU per connection of a few us is most likely the machine: equal builds differ by 15 us at five requests a
connection when others are at work (item short-kept looked for 13 us and found none). Look at user and system time apart,
count system calls per connection (`perfcount.sh`), and sample with `perf record -e cpu-clock` (kernel symbols
resolve; `perf stat` has no cycles or cache misses here). A network of its own, where nobody else's segments are counted
in `/proc/net/snmp`: `unshare -n` and then bring `lo` up with the `SIOCSIFFLAGS` ioctl (there is no `ip`).

The `epoll_ctl` DEL before a close cannot be left out under tokio (1.55): `AsyncFd` deregisters as it is dropped, and
where that fails, as it does for a descriptor closed first, it keeps the registration's memory. It costs about 0.25 us.

Where a new connection's cost lies: `strace -f` of four connections made one after another, ours beside C, shows the
calls in order (counts of `perfcount.sh` hide which is extra; `grep -v SIG` would drop every `send`). In January 2027
that showed an `epoll_ctl` pair and a turn of the poller which C does not make. Who makes the poller ask: `gdb -batch`
with `catch syscall epoll_ctl`, `bt 30` on a debug build.

`newconn.py` says how many connections failed (`conns.rs` prints done and failed). Instructions of a whole connection:
`icount.py BINARY retclose|retfive|h2new ir 2000` (`KEEP=n`); `retfive` less `retclose` is four kept requests. Compare
the shipped build: a plain one has a third more. A buffer zeroed for a connection shows as `calloc` and `memset`, not as
a function of ours (4 kB were a seventh of an HTTP/2 connection); which allocations are large, which callgrind does not
say: `gdb -p PID -batch` with `break malloc if $rdi > 1032`, `bt 8`, then `continue`, on a debug build.

## Timers

Every timer comes from `runtime::timer`, never from `tokio::time` (a unit test sees to it). C rings at the millisecond
`now_ms` + length; `timer` arms a deadline at the last millisecond of its grid at or before it, and each thread's runtime and each clock of whole
milliseconds start on one grid (`timer::on_the_grid`, `timer::on_grid`): a new ms clock does the same, or what it works
out to wait ends a millisecond short by its own reckoning. A deadline which is compared with the time is asked with
`timer::is_over`; `deadline <= Instant::now()` after a wait for it is not yet true and the loop spins.

`scripts/timers.py NAME=BINARY...` gives how long each kind of timer takes (p10, median, p90, shortest), `--load=N`
beside h2load, `--wakeups=5` the returns from `epoll_wait` a second. A TCP check which only connects is reset before a
scripted server accepts it: give it `option tcp-check`, `tcp-check connect` and a `send`.
`timeline.py` mostly waits: give it `WORKERS=8` or more (200 cases with 3 workers took 11 minutes, with 8 under 5).
Figures at rest miss what a change costs others on the machine: a spin while starting made the first health check of
`tcp-check_min-recv.vtc` lose twice as often (`compare-checks/scripts/first_check.py`). A rate limit whose turns are
timers needs its sends and CPU compared besides its rate.
A script's waits are counted by `hap-lua`, which has no access to the grid: `hap_lua::api::cut_time_with` gives it one, and
a new wait of `hap-lua` adds its length to `tick_now()`, or it rings a millisecond late.
A change of timers shows only at moments, so compare the same seed on the build from before and the reference with
itself: a fifth of the random HTTP/2 cases differ by timing for either build.

## A wait of a millisecond

`scripts/close_slot.py BINARY [h2|qmux|log|fcgi]`: how long a connection which the proxy closes itself keeps its
place (`maxconn 1`, a peer which does not close its side). The reference needs 0.05 to 0.1 ms; above 1 ms something
waits for a timer. A timer of no length from `runtime::timer` is over at once, but it still goes through the timer
driver: use `runtime::at_once` for a write or another future, and `runtime::discard_arrived` for the drain before a close
(it asks the system, as `sock_drain()` does, also where the runtime has not heard of the data yet).

## Instructions of one side of a proxy

`icount.py BINARY keep ir 3000 K` and `... h2up ir 3000 U`, then `icount.py sum U 3000 diff K`, leaves what the server's
protocol costs, function by function; do the same with the reference and set the two beside each other. `sum OUT N callees
PATTERN` says where a large function spends it. A connection's task which shows with a large self count is looping: count
its turns (the calls of `poll_notified` or `run_task` per request) and print its events in a debug build before guessing.
To the HTTP/2 server one request is now four turns: taken back, head written, answer read, stream gone. Two more were
writes which the loop waited for although the socket took them at once, and one a `Notify` permit left behind.

## Data: what a simulation of the cache shows and what it does not

- `footprint.py stalls BINARY` lists the loads which wait for a narrower store before them (a value built in pieces and
  moved whole), by load and store; no simulated cache shows these. `waits` counts those which lie apart, since the
  pieces of one copy wait together: price that figure, not the loads. A dependent wait is some 15 cycles (measured
  here; a line from the second level cache some 20), so fifty of them are a quarter of a microsecond at most. A kept
  request, December 2026: ours 238 loads in 73 waits, C 27 in 20. `footprint.py data` gave ours 701 data lines a
  request (509 written), C 374 (199): ours lie in a few large futures, the request's box and the forward, not in one field.
- Source lines and types want names in the binary: `CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none`
  gives lines (15 minutes), but no types; a dump of `icount.py` with `VALGRIND=--dump-instr=yes SIM=yes` then has the
  data misses by line (positions are `instr line`).
- What the allocator costs needs no build: preload a `malloc` and `free` which keep a list per chunk size of up to
  2 kB for each thread (`((size_t*)p)[-1] & ~7` is the size, `__libc_malloc` fills them) and time both with
  `saturate.py`. A kept request, December 2026, 11 allocations: nothing beyond the noise. A shim which logs sizes and
  callers must open its file anew for each line (haproxy closes inherited descriptors) and needs `chroot /`.
- There is no hardware counter in the sandbox (`perf_event_open` of cycles and caches fails).
- A crude experiment is one build with the limit or the step read from an environment variable: both sides of the
  comparison are then the same machine code.

## Several threads

`THREADS=1`, `2` and `4` of `saturate.py` with `twin=COPY` beside C (7 rounds where the answer is near 10%), then the same
with `SCENARIO=track|leastconn|queue|cache`; `newconn.py` and `perfcount.sh` for new connections; `performance.py` measures 1
and 4 threads in one record; `thread_counts.py` for counters, reuse and `maxconn`. A figure which is as far from C at one
thread as at four is no thread's cost: look at the ratio at one thread first. `PERF=1` of `saturate.py` prints system calls
per request: contention shows as `futex`, `sched_yield` or `write` (a wake of another thread), and as a share of userspace
which grows with the threads (`RECORD=DIR`, `perf report --sort dso`; `atomics.py`). December 2026: none of these did.

The load generator and the server share the four cores, so at 4 threads the proxy is not saturated and `req/s` says little;
`driver us` is what h2load took per request. A server with `maxconn` under 40 connections at 4 threads is another regime in
C: it opens hundreds of connections and finds a slot free for a third of the requests (`lbtot`), at one thread both nearly
never; CPU there was 8 times ours. Do not read `lbtot` or `connect` of such a run as a fault.

A p99 at saturation with 4 threads says where the kernel put the threads, not what the proxy does. The load generator has
cores 2 and 3; C's threads may settle two a core on 0 and 1 and leave them to it, ours one a core, two of which then wait
while h2load runs. January 2027, cache hits, p99: C 0.65 ms and ours 1.5; each thread pinned to a core of its own
(`GLOBAL="cpu-map 1/1 0;;cpu-map 1/2 1;;cpu-map 1/3 2;;cpu-map 1/4 3"`), C 1.6 and ours 1.35. So before a tail is
followed into the code: `RPS=` (a rate below what the machine can do, where ours was level with C or better), the pinned
run, and `thread_waits.py`, which gives each thread's wait for a core and where it ran. The load of other agents moves all
of these by a factor of five; take a twin and believe only rounds at a load below 4.

## Stick tables

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py .claude/skills/compare-http-exchanges/scripts/cases_stick_rules.py
STEPS=40 python3 -B .claude/skills/compare-http-exchanges/scripts/stick.py 1 2 3        # entries after random clients
python3 -B .claude/skills/compare-http-exchanges/scripts/stick_servers.py 1 2 3 4       # which server `stick` chooses
python3 -B .claude/skills/compare-http-exchanges/scripts/stick_load.py target/debug/haproxy 10000   # nothing stays held
```

Without `show table`, a second frontend which answers with `table_*` fetches in a header reads the entries. To compare
counts, let each side read the same things in the same order:

- Give the server time to answer before a client closes, half-closes or resets, and before it sends what ends an HTTP/2
  connection; let a scripted server pause before it closes.
- Read a client's connection dry before closing it: unread bytes make the close a reset.
- A small table evicts from random places; keep it large enough where entries are compared.
- Python threads under `RLIMIT_AS` fail to start long before the memory is used; limit `RLIMIT_DATA` instead.

## Glitch thresholds of HTTP/1

`scripts/h1-glitches.py <ref haproxy> <our haproxy> [seed]` runs requests and responses with glitches under
`tune.h1.{fe,be}.glitches-threshold` 0 to 8 and diffs statuses, `connection: close`, which server connection answered,
the table and the log. A keyword which `-c` takes is not one which acts: a threshold needs a run at 1. To see counters
and `term_events` too, add them to the log format and ask `show stat`; the reference itself varies the order of log lines
of two connections now and then, so run a lone difference again.

## Waiting times under load

```sh
S=.claude/skills/compare-http-exchanges/scripts
.claude/skills/catch-up/quiet.sh python3 -B $S/busyload.py BINARY REF/haproxy [--kind h1,down] [--conns 20]
```

`busyload.py` keeps a proxy at work with one kind of client at a time and measures how long new connections (HTTP/1,
HTTP/2, TLS), a CLI command and a health check wait for their answer, with the work done beside it. Run builds in turns
under `quiet.sh`, the reference among them: on a loaded machine the figures move by a factor of ten. Its clients use
processor time too, so read the proxy's `cpu` column: well below 100 % says that the clients or the machine were the
limit. An HTTP/2 newcomer must wait for the HEADERS of its answer; the SETTINGS come at once and tell nothing.
Where the time of a thread goes: time each poll in `watchdog::Moving` behind an environment variable (a throwaway
patch) and sum it by the type of the task. A task which reads until there is nothing left shows as few long polls.
A change which makes tasks give up their turn costs throughput: measure MB/s with one connection and with many, and
remember that a read behind `biased; .. ready(())` must not wait for a turn (`Reader::fill_now`).

## CPU a MB of bodies

`scripts/bulk_streams.py ROUNDS C=REF/haproxy B=before A=after` (release builds, under `quiet.sh`): uploads and
downloads of HTTP/2 and HTTP/3 clients and of HTTP/2 servers, with 1 and 10 streams and 1 and 4 threads; `SIZE=` the
bytes of a body. A high user
time with few instructions is copies and allocations: `compare-quic-interop/runtime/sample.py PID SECONDS` on a release
build (`perf_event_open` works, `perf` is missing) shows `memmove` and `__default_morecore`; what HTTP/2 writes is
kept in the spare buffers of `h1/spare.rs`, since a buffer grown anew for each write showed as both. callgrind of a
proxy needs `maxconn` set, or it cannot write its file.

## HTTP/2 from clients

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/h2frames.py \
    .claude/skills/compare-http-exchanges/scripts/cases_h2_frames.py          # SHOW=1: the reference only
python3 -B .claude/skills/compare-http-exchanges/scripts/h2load.py target/debug/haproxy 25 1   # once per proxy
python3 -B .claude/skills/compare-http-exchanges/scripts/h2flood.py target/debug/haproxy       # once per proxy
```

`h2frames.py` sends raw frames, so no HTTP/2 library is needed, and diffs frames, server and log lines. Case files:
`cases_h2.py` (messages, timeouts, flow control), `_frames` (invalid ones), `_abort`, `_rules`, `_more` (header blocks,
trailers, windows), `_stop` (soft stop, idle timers), `_upgrade`, `_streams`, `_filters` (Lua waits, compression,
tunnels), `_services` (Lua services), `_tune`. `TLS=1` runs `h2load.py` over ALPN. What differs for good: how a body is
cut into DATA frames (`big`, `max-frame`, `large`), which follows the reads from the server. A field sent without Huffman and without the table keeps requests readable in a diff.

Run a random case file against the reference twice before ours: a case which differs between C and C goes by timing and
the generator is at fault (a write after the end had been seen, a reset at once behind a request, two waits as long as
each other). Server connections which `unordered` groups differently mean one side reused a connection and the other not.

What the reference does, where guessing goes wrong:

- When the client's GOAWAY leaves no stream, the connection goes once the frame at hand has been read to its end
  (`h2_process` reads again while it is within one): a write larger than a buffer is answered to its end.
- A difference in how many frames come back is often the reads: trace both with a wrapper for `REF=`/`OURS=` which
  runs `strace -D -f -o FILE -e trace=recvmsg,recvfrom,sendmsg,sendto,shutdown HAPROXY "$@"` (`-D`, or `terminate()`
  stops the tracer and leaves the proxy) and compare the sizes. C reads with `recvmsg`, ours with `recvfrom`.
- To an HTTP/1 server, the first piece of a body which had arrived with the head leaves room for the head; to an HTTP/2
  client, what a read left over and what has arrived since make one DATA frame.
- Errors found while the preface or the first SETTINGS are awaited send no GOAWAY. A connection error resets the
  streams with code 0 after it; a stream error of HEADERS which opens no stream logs a session line `PR-- <BADREQ>`.
- The GOAWAY of an idle timeout comes twice, the second after `client-fin` (at once if bytes are unread).
- A stream reset before its task ran is logged `CR--`, status -1 if the request was whole.
- What an error, a reset or a close behind a request does goes by whether the stream has taken all of it: C
  demultiplexes a whole read before the stream runs, and until the stream's buffers are empty an error of one stream is
  only `ERR_PENDING`, which a connect does not look at (`Conn::gone_seen` has the rules). Every HTTP/2 stream is
  `TX_NOT_FIRST`: a connect timeout is RST_STREAM 7, not a `503`.
- `cases_h2_overtaken.py` is the matrix for that (760 cases: server up, hanging, dead or behind a pause; body sizes;
  trailers; how the client ends; same write or later); a name filters it (`h2frames.py cases_h2_overtaken.py
  pause.5.`). `overtaken_h1.py <haproxy>` is the same for HTTP/1 with and without a trace or Lua filter; diff two runs.
  Bodies larger than a buffer with a close or reset differ from C to C in about 9 cases.
- An error of the connection is not told to a stream which an error of its own or a reset has closed before: such a
  stream still connects, sends nothing and logs `-1 CH`. `cases_h2_gone.py` is that matrix (body sizes times kinds of
  end; the reference agrees with itself on all of it).
- C reads 16337 bytes into an empty buffer and what is free into one with something in it: a frame of 16000 bytes
  behind a head is cut in two, and a stream which is gone answers each part.
- A connection error behind a stream which looked over (`GOAWAY` with code 5 where ours refused or reset the next
  stream): frames behind a full stream buffer wait until the stream goes, and then find it closed. `-dt
  h2:developer:complete -dt haterm:developer` on the reference (2>FILE in a wrapper for `REF=`) names the frame and
  the state it met; the same options on ours give the same lines to compare. A backtrace shows nothing in our builds.
- `JOBS=8` can give a case the port of a neighbour (`client trailing b'HTTP/1.1 200 ...`): take 4, and repeat such.
- A comparison case of `cases_h2_random.py` is repeated alone with its name as argument (`h2frames.py cases_h2_random.py r352`,
  same `SEED` and `N`); `SHOW=1` runs the reference only, whatever `OURS` says.
- A client which takes nothing gets RST_STREAM CANCEL after `timeout client`, `cL--` with the response all in.
- `reject` rules send RST ENHANCE_YOUR_CALM and GOAWAY; `silent-drop` keeps the connection, mute.
- Trailers are decoded only once the stream has taken the data before them.
- Empty CONTINUATION frames are joined away and cost nothing; a block which fills the buffer is INTERNAL_ERROR.

## Small requests beside large transfers

`scripts/turns.py` counts the turns of the loop (below), `scripts/turnsums.py BINARY THREADS SECONDS SEED` checks every byte of
bodies over HTTP/1, HTTP/2, TLS and `mode tcp` while small exchanges keep the turns short; `scripts/h1mixed.py ROUNDS NAME=BINARY...` (under `quiet.sh`, `THREADS=`, `KINDS=down,up`) gives p50 and p99 of small
requests beside eight transfers of 1 MB, their throughput and the proxy's CPU a GB. What a small request waits for is
the length of a turn: `perf record -e syscalls:sys_enter_epoll_wait,syscalls:sys_exit_epoll_wait,syscalls:sys_exit_recvfrom,...`
of the proxy for a second, then per stretch between two `epoll_wait`s the reads and bytes (C: one read of each busy
connection, `recvmsg`). Take three rounds at least when others work on the machine: single rounds differ by a factor
of three. December 2026: a turn of one read for all matched C's p50 and cost 15 to 20 % of bulk CPU (the resumption of
the task), so turns are short only while exchanges of at most 64 kB are among the work (`h1::exchange_passed`).

January 2027, tried and dropped (item h1-bulk-last): keeping the two reads and letting only two, or four, of the large
transfers back between two looks for events (a queue of the thread released by one task) cut a turn of the loop from
150 us to 40, and cost 20 to 30% more CPU a GB and 10 to 20% of the throughput without a p50 which the noise of the
machine did not cover. `trace` of a turn: `/usr/lib/linux-tools-*/perf record -e syscalls:...` works, `perf` in the path
does not; the reference reads and writes with `recvmsg`/`sendmsg`.

January 2027 (item bulk-turns): what kept small requests waiting beside HTTP/2 transfers was no read's length but
`h1::back_of_queue` in a loop: a connection which has read its share and re-queues itself comes back before the sockets are
asked, which the runtime does only every `tune.runqueue-depth` (280) tasks, so eight such connections held a small request
for milliseconds. Loops which can go on for ever wait with `h1::next_turn`, which also looks for events while small
exchanges are about. p50 beside HTTP/2 uploads went from 13 to 7.4 ms (C 5.1) on a loaded machine, CPU a GB down 8%.

January 2027 (item bulk-turns-rest): a loop which yields to nothing but the runtime's budget looks the same as long
turns. `mode tcp` is `tcp/pipe.rs`, not `stream/tunnel.rs` (which is for upgraded HTTP), and an HTTP/2 server
connection read up to 13 buffers a turn. Count it before reading code: `perf record` with `sys_enter_epoll_wait`,
`sys_exit_epoll_wait` and `sys_enter_recvfrom`/`sendto` for a fixed number of transfers, with and without a light load
beside (`LIGHT`), and give the time from exit to enter, time-weighted, and the sizes of the sends. Shorter turns of
HTTP/2 doubled the WINDOW_UPDATE writes until these waited for what follows them.

`stall_memory.py` figures move with the machine, for the reference too: on one day `h2-unread` of C gave 68 and, ninety
minutes later, 167 kB a connection, ours 83 and 189. Compare only runs of the same minute, C among them.

A figure of `h1mixed.py` moves with the machine's load by a factor of four, both proxies alike: compare within one run, with
a twin, and read the load first. Whether the length of a turn matters is told quickest by an environment variable in `Reader::owes_turn`, one `quick` build
and two wrapper scripts, but only a build with the release profile decides: in January 2027 one read a turn instead of two
took a fifth off the p50 beside compressed bodies in a `quick` build and nothing in a release build.

## What a byte of a large body costs

Count before changing: a shim in your scratch directory (C, never in the tree) which wraps `memcpy`, `memmove`, `recv*`,
`send*`, `epoll_wait` and `madvise` through `dlsym(RTLD_NEXT)`, adds calls, bytes and a histogram of sizes into a file
mapped shared, and is preloaded into either proxy. Snapshot around an `h2load` of a few hundred 1 MB bodies, after a
warm-up, and divide by the MB: copies per byte, writes per MB and how many are tiny, without the slowdown of `strace`.
For who copies, let it call `backtrace_symbols_fd` for every 500th large copy of a debug build and resolve the
`(+0x...)` with `addr2line -f -C`. Page faults are field 10 of `/proc/PID/stat`: 124 a MB was glibc giving memory back
(`madvise`) between two frames. Seen so: a `Vec` made and dropped for each frame, a `drain` which moves a whole frame
to take its header off, a window update written by itself after each frame.

Calls are not time: have the shim add up `__rdtsc()` around each call too, and say the order of several ideas by it. Seen so:
what was a matter of copies was worth 0.01 to 0.05 ms a MB, the sends to the server 0.5.

`MSG_MORE` does not show in bytes and hardly in `strace -c`: a send of 48 bytes behind one of 16 kB costs as much as a large one
when it is a segment of its own, and almost nothing when the flag holds both back. `scripts/cork.py HAPROXY [name-part...]`
shows which parts of a request wait (1.2 s for 1.0 s), per kind of client and also without fast-forwarding. What C forwards
past its stream (HTTP/1 with a length, the inside of a chunk) goes as the part before it; everything else of an unfinished
request waits (`Writer::holds`). `RANDOM=seed N=150 cork.py BINARY` sends random requests cut anywhere;
`cork_compare.py REF.txt OURS.txt` lists those where the server has something later than from C (none may be).
`h2_head_waits.py BINARY` covers what can go wrong while a head waits for its first data. `strace -e trace=sendto,sendmsg -v` shows the flag on each send (C uses `sendmsg`).
Held data is lost with a reset, so how much a server receives of an aborted request depends on it, and on the peer's
window: what is more than half of it leaves all the same (32 kB on loopback). `crates/haproxy/tests/leaving.rs` sees
this: run it after a change here. A debugging print of the proxy is lost under `-q`, and as root it cannot open files
behind its `chroot`: `let _ = std::fs::metadata(format!("/DBG {x}"));` shows in `strace -e trace=statx,sendto` in order.

## Sizes of the DATA frames towards a client

- With the client's window closed for a while, the frame sizes show how much the message of the response held: C keeps
  nothing free for rules in front of a body it forwards (`tune.maxrewrite` applies to the head only), so what the client
  left grows to the whole buffer. A DATA size which is short by about 1000 is that reserve; by 8, a block's header.

## Where the difference is only when something happens

- C's demultiplexer does nothing without a byte of input, its mux sends before it sets its timer (a GOAWAY which the
  socket takes leaves the old deadline), and an applet sees a client's half-close as an error only where it reads
  after it. Two frames that ours sends and C sends once, or later, are of this kind: pair a case with sleeps between
  every piece and print each received byte with its time, against both.
- `silent-drop` as root puts the socket in repair mode, where every write fails: nothing shows on the wire, so look at
  `strace -f -e trace=setsockopt,sendmsg,close` of the reference. `rst-ttl 7` shows on loopback what
  happens to the connection afterwards. Under `strace`, `kill` ends strace and leaves haproxy: end it by its own name.
- What the peer learns of a mute socket is in the kernel: data which was not acknowledged before the close is sent
  again and answered with a reset. The reference sets `TCP_QUICKACK` before `TCP_REPAIR`; strace the other side for
  `ECONNRESET` and when it comes.

## `mode haterm`

`haterm_random.py SEED N` (HTTP/1), `SEED=1 N=300 JOBS=8 h2frames.py cases_haterm_h2_random.py` and
`cases_haterm_h2.py` (HTTP/2), `haterm_limits.py` (counters, maxconn, bytewise), `haterm_memory.py HAPROXY h1|h2`
(`PROXY=1`: the same clients at an ordinary proxy, which tells what is haterm's own), and `haterm.py` of
compare-quic-interop (HTTP/3). `sample_runtime.py --areas haterm` runs the three random ones. C's `time=` is mostly 0
and bytes counted differ by its digits. C's HTTP/2 mux keeps a stream blocked by a window of 0 for ever, except where
the request's end came behind the head within the same millisecond.

## HTTP/2 to servers

```sh
for f in h2b h2b_more h2b_reuse h2b_checks h2b_interim; do            # SHOW=1: the reference only; name parts filter
  python3 -B .claude/skills/compare-http-exchanges/scripts/h2backend.py \
      .claude/skills/compare-http-exchanges/scripts/cases_$f.py; done
python3 -B .claude/skills/compare-http-exchanges/scripts/h2bload.py target/debug/haproxy 25 1   # once per proxy
python3 -B .claude/skills/compare-http-exchanges/scripts/h2bclose.py target/debug/haproxy fin 1000 60000   # once per proxy
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py \
    .claude/skills/compare-http-exchanges/scripts/cases_early_answers.py   # 101 and interim responses, HTTP/1 server
```

`h2bclose.py` is for data lost when a server sends and closes at once (`close`, `fin`, `TLS=1`, `J=`). A reference test
which fails only now and then: `.claude/skills/catch-up/repeat_test.py`; to see the system calls of a failing run, give
`HAPROXY_PROGRAM` a shell script which runs ours under `strace -f -tt -o FILE.$$`, and loop `vtest` until it fails. A
scripted server which answers in two writes may be reset between them by one proxy and not the other: write the whole
answer at once unless the case is about the two.

`h2backend.py` puts scripted HTTP/2 servers (frames, any order, byte by byte) behind both proxies and diffs the clients'
bytes, the frames of each server connection, numbered as they arrive, and the log lines. `h2bload.py` checks every answer
of many HTTP/1 and HTTP/2 clients over few server connections while the server resets, closes, stalls and breaks frames
(`MODES=`, `TUNE=`, `TLS=1`, `listen` lines as arguments), and prints what is left counted afterwards. Left to expect:

- Which WINDOW_UPDATE a server gets for a stream follows what the proxy read in one go: write head and data in one `both()`
  where it matters, and read the others as noise. DATA cuts differ likewise.
- `overlap-then-new-never` (one RST_STREAM more of ours) and, now and then, which of two connections a session takes next.

`h2windows.py BIN` and its `--compare` say in which DATA frames a download from an HTTP/1 server reaches an HTTP/2 client,
over windows from 1 byte to 16 MB and the settings which size them: run it for anything which changes how much of a body is
read or framed at once. Compare builds of one profile only: a debug build differs from a release one in some 15 of 1900
cases by arrival times alone (windows of 100 bytes).

A build from before, of your own, when the tree has changed already: `git archive main` into your directory and build it with
a `CARGO_TARGET_DIR` of its own (`cp -a target/quick` there first, and `touch` the sources). In the worktree's own `target`
its crates have the same hashes as yours: cargo calls them fresh and hands you the other build's binary.

`h2download_load.py BIN SECONDS` and `h2upload_load.py BIN SECONDS` check every body in each direction under odd
windows, splits, resets and closes. Run one of them after any change to who reads how much of a body: the scripted
cases passed with a download which lost its end and spun, and with one which stalled behind a window.
A rare reset is the proxy's own answer to something: the download script prints the log line (`PD--` is a response it
refused) and `show errors`, whose buffer and `msg state` name the parser and the place. A fault of 1 in 30,000 answers
needs three runs side by side of 100 s or more, on the reference as well.

A body in pieces, how large and by whose read:

- C's producer asks the other side's multiplexer for room and reads that much: HTTP/1 sources fast-forward into
  HTTP/2 (`h1_fastfwd`, `h2_nego_ff`: room is what the windows, the frame size and the last output buffer allow, the
  frame goes out at once). HTTP/2 and FastCGI sources copy through the channel, and FastCGI has no fast-forward.
- For 60 kB from an HTTP/1 server to HTTP/2 the frames are 15235, 16375, 16375, 12015: the first is what the
  channel holds beside the head and `tune.maxrewrite`, each other one a read of its own.
- `REF=` of `h2frames.py` and `h2backend.py` may be a script which runs a proxy under
  `strace -f -o FILE -e trace=recvmsg,sendmsg,recvfrom,sendto`: that shows both sides' reads and writes for a case.
  An `eprintln!` shows in their logs with `SHOW=1 REF=target/debug/haproxy`.
- `bulk.py` downloads catch a write per frame which `icount.py` with small bodies does not.

What the reference does, where guessing goes wrong:

- `proto h2` without TLS takes the request before it is connected: a refused server is `502 SH` with no retry, a silent
  one `504 sH` after `timeout server`; `timeout connect` does not run.
- A new connection under `http-reuse always` is shared while it connects; one that only a session may use is not.
- A response the mux cannot take is `PH`; a reset stream, a closed connection or a stream past GOAWAY is `SH`/`SD`, on a
  reused connection a silent end of the client's. GOAWAY with 0 leaves the streams waiting.
- Checks: a `http-check connect` step ignores `check-proto` unless it says `default`.

`h2bconns.py HAPROXY [name-part]` counts the server connections made under concurrent streams and what each carried,
per client kind, `http-reuse` mode and server limit; `G="maxconn 30"` puts the proxy under descriptor pressure, where
idle connections are killed and refused. The counts hold still in the reference (run it twice), the shares of the
refilled (`h2-roll`) cases do not.

`cases_h2b_tune.py` has `tune.h2.*`, filters, `bs.*`/`bc_*` and checks in front of an HTTP/2 server;
`cases_h2b_split.py` sends what the server of cases_h2b.py says byte by byte (run it with OURS as the reference too;
upload DATA frame sizes differ with or without the split). For TLS, PROXY v2 or unix servers, use the reference itself
as the origin and log `%[ssl_fc_alpn]`, `%[fc_pp_authority]` there. `observe_random.py` differs from itself in a third
of its cases at load average 10 or more: run `OURS=` the reference beside yours, and look at `uptime`.
`h2btunnels.py BINARY` loads WebSockets and CONNECT tunnels over an echoing HTTP/2 server; `h2bcert.py BINARY`
commits a server's client certificate under a live connection, also with a request half sent. `side.py` starts its commands together and the last
one meets more load: swap the order before a count of one more or two means anything.

`cases_h2b_tunnel_end.py` has tunnels which the server ends first; `h2bsyn.py BINARY "http-reuse safe"` counts the
sockets left to a server which never answers the SYN (a `listen(0)` whose backlog is filled). Started as root, the
reference chroots into an empty directory unless `global` says `chroot /`: a unix socket server is ENOENT without it.
How long an abandoned connection lives goes by `timeout server`, not by `timeout connect`: look 1, 4 and 10 s later.

## Load balancing

`balance.py ROUNDS SEED [mode...]` has a mode per algorithm: random server lines, `hash-type`, `allbackups`, thread
groups, commands on the stats socket between the requests, held streams. All but `random` (shares, read them side by
side) must be identical. `leastconn` only takes a step where C has no draw to make: among servers of equal load C
picks one of three queues by chance.

## When which server differs after commands

- `balance.py` names at most three cases; `ALL=1` prints every step up to the difference with the reference's answer.
  Set the same `CHANGES` when you rebuild a case in a script of your own, or the steps are others.
- To see why the reference chose, attach `gdb -q -batch -p PID -x FILE` to it: it has symbols, and `commands` blocks on
  `assign_server_and_queue`, `process_srv_queue` or `pendconn_add` print its state (`ready_srv`, `lbprm`, queue
  lengths) without changing what it does. The warmup task of a server with `slowstart` looks at the queues every
  second, so what a queued request meets depends on where that tick falls.
- Instructions instead of seconds: `valgrind --tool=lackey --basic-counts=yes`, ended with SIGINT, prints
  `guest instrs`; run once with few and once with many commands and take the difference. callgrind and cachegrind
  write nothing here, as haproxy lowers the descriptor limit below their output file.
- Where the time goes, with no perf here: a release build with `CARGO_PROFILE_RELEASE_DEBUG=1
  CARGO_PROFILE_RELEASE_STRIP=none` (13 minutes on a shared machine: start it first), then one gdb attached to the
  loaded process with `handle SIGINT stop print nopass` and a hundred times `-ex continue -ex 'thread apply all
  bt 45'`, while the driver sends it SIGINT every 0.1 s. Count the frames of the stacks; samples lean towards the
  ends of system calls. `strace -f -c` of both, stopped by a signal to haproxy and not to strace, shows first
  whether the calls differ at all.
- `strace` slows a loaded proxy so much that every wait brings a full batch. To count and time the calls at saturation,
  preload a shim from your scratch directory (never the tree) which wraps libc's `recv`, `sendmsg`, `epoll_wait` and so
  on and counts in a file mapped shared: the reference takes over the signals, so it cannot be asked to dump. Kept
  requests, 40 and 400 connections, December 2026: both receive twice and send twice a request and touch `epoll_ctl`
  alike; ours has 0.07 polls with no timeout a request, and each of its sends costs more where it wakes a slower peer.
- Started as root haproxy chroots into an empty directory: what a file of the system is read for late (time zones)
  is not found, though the same run as another user finds it.

## Many certificates, reloads, log forwarding, tokens, templates, maps

`uses.py` has one row a run (its first lines say which), each within about a minute, every binary in turn: `certs` and
`ca` (servers and `crt-list` lines which verify with the system's authorities), `reload`, `logfwd`, `tokens`,
`templates`, `maps`, `start`. A DIR keeps the certificates between runs.

- Give configurations the system's authorities (`/etc/ssl/certs/ca-certificates.crt`, 115 of them): a test CA of one
  certificate hid 500 kB a server.
- A proxy left behind by a script which died answers for the next one on the same port, which then is ready in 0.00 s:
  `pgrep -af 'haproxy .*\.cfg'`.
- Under valgrind ours does not get to its start where it uses TLS: graviola panics on the CPU it is shown. For time
  spent loading, compare sizes and variants of the configuration instead.

## Lists of expressions

`scripts/regex_lists.py` (its docstring has the rows and the method) measures `-m reg` lists against the reference and,
with `big`, what ten times the size does under changes. A figure "above a plain request" of one run after another was
noise of several microseconds either way: all binaries up at once, asked in turns, the least of 15 rounds.

## What rules and Lua cost

`scripts/rules_cost.py LABEL=BINARY...` (reference first) has one frontend a kind of rule, converter, matching method,
variable scope and Lua script, and prints what each adds above a plain request; its docstring holds the first table.
`--kinds '^v-txn$' --prof OUT` gives instructions a request under callgrind, which do not move with the load, unlike
the times: judge one change by them and read the functions from `OUT.LABEL.2` minus `OUT.LABEL.1` (unstripped
binary; `nm -n -C` names the addresses callgrind leaves).

- `scripts/rules_prof.py OUT.LABEL --minus BASE.LABEL --requests N` lists those functions: what a kind spends
  above its plain one, beside the same list of the reference.
- The kinds `w-*` are shapes a plain rule set does not have (many header lines, a long cookie, large captures,
  expressions which go back a lot, fetches of a body), each with its own `plain-*` request. A client may send
  101 header lines at most: more are a 400 from both sides, and a figure of nothing.
- A `--profile quick` build takes 12 to 16 minutes on a loaded machine: make every change you can foresee first.
- `callgrind_control` does not find a running haproxy (so `--instr-atstart=no` counts nothing): two runs, one with
  twice the requests, and their difference.
- With `maxconn` set haproxy lowers its descriptor limit and callgrind writes an empty dump; a child of the
  reference writes one of its own (`--callgrind-out-file=F.%p`, take the largest).
- One `CARGO_TARGET_DIR` for two source trees of this workspace takes the second for built already when its files are
  older than the first build: `touch` what differs.

## Compression and other filters that change bytes

`exchange.py cases_compression.py` compares the compressed bytes. They are the same only where both proxies flush at
the same places, so a case sends small pieces with pauses; for big bodies compare the decoded content, which
`compload.py BINARY SECONDS SEED [listen lines...]` does under load on four threads (once per proxy; a later `global`
and its keywords may be given as the last lines). The reference's `show info` rates move with when it is asked, its
`show stat` counters do not. A script that ends with `os._exit` (to leave server threads behind) must flush stdout.

## Queues, retries, redispatch

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/queues.py 80 1    # limits, priorities, commands, clients leaving
python3 -B .claude/skills/compare-http-exchanges/scripts/retries.py 100 1  # failing servers, retry-on, redispatch
BASE=10000 python3 -B .claude/skills/compare-http-exchanges/scripts/retry_matrix.py BINARY SEED  # all retry-on x bodies
python3 -B .claude/skills/compare-http-exchanges/scripts/retry_memory.py BINARY 300 post16k      # VmRSS per held request
```

`retry_matrix.py` takes `MODE=tls|h2|h2tls` for TLS and HTTP/2 servers; run the four modes of one binary in turn and the
binaries side by side (`side.py -t 900`, about two minutes). What differs between two runs of the reference, so compare it
with itself: the lengths received before a reset, `stall` on an HTTP/2 server (`502 SH` or `504 sH`) and, over `alpn h2`,
a client closed without an answer (`-1 CC--`) in about one retried case of ten.

`queues.py` goes one step at a time against servers which hold each request until it is released, so which request
reaches which server, `qcur` after every step, counters and log lines must be identical; `-v` shows the steps, `KEEP=`
limits the algorithms (`leastconn` and `random` have draws and are left out). Run it after any change to slots, queues or
server states. It found that C serves no queue when a server leaves drain or gets a new weight.

- What a queued request costs (item queue-cost): `SCENARIO=queue saturate.py` and `icount.py BINARY queue ir` with
  `CONNS=40` against `keep`. At one thread a request under `maxconn 8` executes hardly more instructions than one
  which finds its server free (+340), yet costs 11 us against 4 more than C: the proxy works in batches of 4 requests
  in place of 17, and each stream is polled once more, both of which show in time only. The stream waits for a turn of
  the driver after a grant (0.06 `epoll_wait` a request, 0.8 us): without it, or with `back_of_queue`, `%sc` of the
  log line of the stream which gave the slot already counts the next one, which `queues.py` shows.
- A queue orders by 20 bits of C's millisecond counter, which wraps 20 s after boot: emptied, it goes by the bits as
  they are, so scripts with `set-priority-offset` see another order than the one it serves in.
- Streams woken from a queue at once must each see the connections of those before gone (`%ac`, `%fc`): higher numbers
  than the reference's mean that something waits between the log line and the end of the session. `tokio::time::timeout`
  of `Duration::ZERO` around a read waits for a turn of the runtime; `Transport::try_read` does not.
- Which the reference does first, a write or a log line: `strace -f -tt -s 40` of one request with a `udp@` log server.
  Its first line comes with the making of the socket, so compare the order, not the times.
- C keeps a request for a layer 7 retry only if it is whole when it is first written to the server
  (`sc_conn_send`): what the multiplexer has read by then counts, also what arrived while the stream waited in a
  queue or for a slow connect. A body which follows the head in a write of its own is retried by chance, in the
  reference about every second time at 0 s and hardly ever from 50 us on, on loopback: compare rates over 60
  tries with gaps of 0 to 20 ms, not single cases. Waits which make it certain: `wait-for-body`, a Lua sleep,
  `maxconn 1` on the server with a held request.
- A retried status leaves the connection as the response's head says (`Connection`, HTTP/1.0, length): check
  with a server which says `close` and does not close at once, else the close hides it.
- HTTP/3 clients: put a second reference in front with a `server ... quic4@... alpn h3` line and drive it with
  plain HTTP (compare-quic-interop). Give each side its own log file when both run at once.
- `retries.py`: the reference dies of `SIGFPE` (`broken ... -8`) where `option redispatch -N` and `retries` add up to a
  modulo by zero. `interim` servers send and close at once: whether C then sees the close with the interim response
  (`0 SD`, no retry) or after it (retried, else `502 SH`) is chance, about 2 in 3 the former; ours always takes the former
  then. Pause between the two to make both sides do the same.
- C's "reused" flag stays with a stream: after one attempt on a kept connection every later one counts `reuse`, also
  one which connects, and a server's close then aborts the client without a status.
- Counters which are easy to get wrong: a server which closes before its response is whole counts `eresp` twice; a
  layer 7 retry on the same server counts `wretr` twice.

## Cookies and persistence

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/cookies.py 60 1       # HTTP
python3 -B .claude/skills/compare-http-exchanges/scripts/cookies.py 60 1 tcp   # persist rdp-cookie, use-server
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py \
    .claude/skills/compare-http-exchanges/scripts/cases_persistence.py
```

`cookies.py` compares what each client gets (which holds what the server got), the log lines and `show stat`;
`ONLY=n` runs one configuration again. Traps which cost time:

- Without a `balance` line the algorithm is `random`: the two proxies never agree. Name one.
- A scripted comparison on a fixed port can reach another agent's proxy (`SO_REUSEPORT` lets both bind). Use free ports.
- A held stream still open when the proxy is stopped is logged in either order: end them one by one first.
- `show servers conn` prints counts as unsigned.
- C's `!(flags & (TX_CK_DOWN|TX_CK_EXPIRED|TX_CK_OLD))` tests all the bits of the field: true only for no state.
- Differences of timing, not of behaviour: with `checks`, which server recovers first ("2 active" against "1 active");
  with `cache`, `bout` off by a byte or so (an `age` of one digit more); `Connection refused` for ours is a port race.
  Run the case again with `ONLY=n` three times before reading code.
- A limit of one size (head, body kept for `retry-on`): find the largest accepted by binary search on both, with a
  `%rc %U` log for retries. The difference names its cause: 8 is one block, 1024 is `tune.maxrewrite`.

## Server connections

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/reuse.py [name-part] [-v]   # which connection, idle counts
python3 -B .claude/skills/compare-http-exchanges/scripts/reuseload.py BINARY always  # 4 threads; once per proxy
```

`reuse.py`'s server numbers connections and requests (`c2r3`), so reuse shows in the body; its steps can also send
CLI commands. Under load compare the two histograms of `reuseload.py`: the `408`s are the server's junk taken for an
answer, as often in the reference. The reference closes idle server connections with a reset. Which thread
gets a new client connection is chosen as C chooses, but which one accepts it is chance in both: cases with
`nbthread` compare answers and shares, not the thread of one request.
`ppreuse.py BINARY [mode]` is the check that a connection opened with a PROXY header never serves another client: four
threads, addresses from `accept-proxy` and `set-src`, a TLV per request. Run it after any change to what names a
connection (`idle::Key`). Note that a TLV format of `%[req.hdr(..)]` is empty in both proxies; go through a variable.
`srcreuse.py BINARY REFERENCE` is the same for `source ... usesrc` (every form, HTTP/1 and HTTP/2 servers, root
needed); run it after any change to the key or to when a server connection is closed: a source port is free only once
the socket of the connection before is closed, and ending a task that waits (also `timeout(Duration::ZERO, ..)`, a
timer tick) makes the next request fail with `no free ports`. With `usesrc client` a test client on the same host
must set `SO_REUSEADDR`, or the proxy cannot bind its address at all (in the reference too).
What a socket was given before `connect()`: `strace -f -e trace=setsockopt,socket,bind,connect -o out BINARY -db`,
grouped by descriptor, for both.

## What is passed on and not understood

`scripts/tunnels.py N=ours B=before T=twin C=../upstream/ref/haproxy` times small exchanges through `mode tcp` (plain, TLS
at the bind line, TLS to the server), new connections, routing by SNI and WebSockets over HTTP/1 and HTTP/2, a minute a
binary; `--idle 2000` gives kB a tunnel, idle and after a burst each way, `--leave 20` clients which go at any time,
`--strace` the system calls an exchange. An exchange is cheap and the load is Python, so compare CPU and distrust p99.

Memory of a tunnel: `DHAT=FILE tunnels.py X=target/debug/haproxy --idle 60 --rows tcp`, or without the script under
`valgrind --tool=dhat` with `chroot /` in `global` (the file cannot be written otherwise), then `dhat_live.py FILE 61`.
`dhat_diff.py` of two files, one connection and N, leaves out what the process holds anyway. Under valgrind
our binary does not come up with a certificate on a bind line, so `tls` rows are plain there. What `--idle`
shows after the downward burst is mostly freed memory which glibc keeps (it moves with N, by 20 kB a
connection): `gdb -batch -p PID -ex 'call (int)malloc_trim(0)'` and read VmRSS again before looking for an owner.
A future as large as the sum of two of its parts holds one twice: an `async` block which is moved into `select!`,
`pin!(name)` or a function which takes it by value; pin it where it is made. `typesize.py` needs
`CARGO_INCREMENTAL=0`, or it prints nothing after an edit.

January 2027 (item tunnel-own-task): a standing HTTP/1 tunnel holds no exchange. `forward` leaves the server's
side in `Stream::standing`, `serve_request` ends with the stream parked (`stream/park.rs`: the struct without what
it borrows), and `stream::run_tunnel` resumes it on the connection. What runs during a tunnel must not expect the
frames of `serve_request`, `phases` or `forward`. Two traps of this kind of change:
- `parked.resume(..)` on a `Box` which stays in scope keeps its room (1.4 kB here) for as long as the future lives:
  move out in a function which takes the box.
- A function of its own for the code behind an exchange costs every request some 80 instructions (HTTP/2 300):
  where two paths need the same tail, write it as a macro (`ending!`). Check with `icount.py` before and after; the
  HTTP/1 counts hold to +-5, HTTP/2 to +-30. `BODY=100 CLIENT=plain` with mode `keep` is a kept POST.

## Splicing

```sh
S=.claude/skills/compare-http-exchanges/scripts
python3 -B $S/splice_random.py target/debug/haproxy 1 45      # every body of random exchanges
python3 -B $S/splice_stall.py target/debug/haproxy 8          # once per proxy
python3 -B $S/splice_speed.py target/release/haproxy REF/haproxy 1024,65536,1048576 1,4   # [tcp]
```

- That bytes came through a pipe shows in `TotalSplicedBytesOut` of `show info` and in `h1_spliced_bytes_in/out` of
  `show stat typed`; a test which only checks the bodies passes without any splicing.
- The reference splices only where both sides are raw and nothing wants to see the data. Head and first body bytes of
  one read are copied, so exact counts differ from run to run; compare which direction has any.
- A vtest run of an upstream file: `HAPROXY_PROGRAM=target/debug/haproxy vtest REF/reg-tests/...vtc`.

A scripted server must serve further requests on a connection or close it: one which answers once and keeps it open
looks like a proxy which hangs on its next request, in the reference too (idle connections are reused across clients
and across `core.httpclient` calls). A script's local variable which still refers to a socket keeps it open.

## What the threads share

- With several thread groups, `bind ... thread 1/1` and `thread 2/1` put a request into a group of your choice, so that
  order between groups is comparable: `scripts/group_queues.py BINARY SEED`.
- Contended locks, without perf: an `LD_PRELOAD` shim (written in your scratch directory, never in the tree) which
  hooks `syscall` (futex waits) and `sched_yield` (parking_lot spinning), keeps a histogram of `backtrace()` and is
  symbolised with `addr2line -i` on a build with `CARGO_PROFILE_RELEASE_DEBUG=1`. haproxy blocks signals and, as root,
  chroots: dump from a thread of the shim's own, read its environment in the constructor, and configure `chroot /`.
  The same `chroot /` is needed for `valgrind --tool=callgrind` to write its file.
- Python clients are too slow to make threads contend: a small epoll load generator with pipelining is.

## What a request costs

`scripts/reqcost.py <haproxy> keep|close` prints processor time per request, which holds still on a shared machine
where requests a second do not, and with `ir` instructions per request under valgrind, which hold still to a
fraction of a percent under any load. To measure an older commit, `git archive <commit> | tar -x` into a scratch directory
and build there with a `CARGO_TARGET_DIR` of your own; `touch` every `.rs` file of each tree first, or cargo takes the
build of the tree before for fresh (the files carry the commit's time).
Where code stands counts too: cutting one module into several, with no other change, took 6 % off the instructions of
a request in `target/debug` (rustc splits its codegen units along modules, which changes what is inlined). A few per cent
after a change of files is not yet the change's doing.

A build from before comes from a `git worktree` of the older commit with a target directory of its own: two
checkouts of this workspace which share one take each other's crates for fresh. The same holds for `git archive COMMIT
| tar -x` with a copy of `target/` to save building the dependencies: the files have the commit's time, older than the
copy, so `find SRC -type f -exec touch {} +` first, or the "build from before" is the one of now. A release build which
is running when you start editing compiles your edits too: note a text which only the change has, and `grep -c` the binary.

What a log line costs: `icount.py BINARY log ir 2000 OUT` less `keep` (C 8.3k, ours 12.3k before item log-cost, 8.6k after);
`VARIANT=` for other formats and targets, `LOG=1 saturate.py` in time. `sum OUT N calls '__rust_alloc$'` finds what a line allocates.
A figure for `tcplog` in `mode tcp` is not had this way: it logs a connection, not a request.

A task's turns per request are read off faster than off callgrind: an `eprintln!` of the event behind the `select!`
of the loop, one request at a time with a pause between them, then taken out again. It showed an HTTP/2 client's
connection woken twice by one stream (`notify_one` twice before the task ran stores a permit: `Notified::enable` takes
it). To cost several savings with one release build (6 minutes), put each behind a bit of one variable read once into a
`LazyLock`: `std::env::var_os` at each use costs more instructions than what is being measured.

What an HTTP/2 server costs: `icount.py BINARY h2up` less `keep`, `saturate.py` with `H2=1`, `h2latency.py --server-h2`.
With several
streams each must not write for itself (1.1 writes a request where the task made 0.2): count with `strace -yy` and
`h2load -m10`, which one request at a time does not show. A stream which alone uses the connection and its client writes
itself where the task has nothing in hand
(`h2/backend/task.rs`, `write_at_once`), and a stream of the thread takes an idle connection back without a word to its task
(`Listing::spare`): `icount.py sum OUT N calls 'h2::backend::task::run'` counts the task's polls per request.
Under `h2bload.py` a debug build looks to lose a fifth of the requests of a release one: compare like with like, its CPU
seconds over its answers.

`scripts/icount.py` counts the same with callgrind for one proxy before an origin of its own, without pipelining, and
says which functions and which callers the instructions are (`sum`). What it has found:

- Figures of before 28 December 2026 count each copy above 4 kB byte by byte (`rep movsb`): a future which grew past that seemed
  to cost 15k instructions more, and copies of futures at a spawn 17k of an HTTP/2 request. `icount.py` now has glibc copy
  with vector moves (`GLIBC_TUNABLES`); compare only figures taken the same way, and time before believing a copy.
- Whose instructions they are: `scripts/attribute.py DUMP N` reads the dump of an `icount.py ... ir N OUT` of a release
  build with symbols and splits it into tokio and mio by part, our crates, memcpy and the allocator, counting inlined
  code for the file it was written in; with calls per request of epoll_wait, task polls, wakes, spawns, timers, malloc,
  memcpy and `clock_gettime`, and who makes them.
- To compare two builds function by function: keep both unstripped, `sum DUMP N self 2000` (the default list is cut at
  40), and add up by name. A function of tokio's which one build inlines and the other does not costs some 30
  instructions a call: after 8 changed lines of ours, `Take::poll_read` once came out of line, +340 per kept request
  with the same calls (`sum DUMP N calls PATTERN`). Set such a part aside before looking for the rest.
- performance.py's CPU per request moves with how many requests the proxy finds at each wake-up: where h2load and not
  the proxy is the limit, the cheaper proxy sleeps more often and can show more CPU per request. `scripts/cpusplit.py
  ROUNDS NAME=BINARY...` saturates each and splits user from system time. Its latency at a fixed rate comes in bursts
  (h2load `--rps`), so the median there is mostly CPU per request times the burst, not the time of one request.
- The same system calls with more system time is mostly `send`: one which finds the receiver asleep took 8 to 16 us on
  this virtual machine, one which finds it running 3 to 4, and recv cost the same in both proxies. How often the origin
  sleeps per request (`origin woken` of `cpusplit.py`) shows it: 0.02 with C, 0.2 with ours at 400 connections
  (item request-cost-rest; slowing C down by 5 us a request did not raise its share, so it is not speed alone). An
  `LD_PRELOAD` shim around send, recv and epoll_wait with `rdtsc` and a histogram in a mapped file finds such a thing
  in minutes (haproxy takes the signals, so read the counters from the file). What raises the share is the order of the work: the
  reference receives from every ready connection before its tasks send, so its sends to a server come in a run, while a
  task which receives, processes and sends in one go spaces them by a whole request's work. A `yield_now()` right before
  a send shows the effect (origin sleeps 0.4 to 0.02 per request); one farther back, with other awaits between, does not.
- That is what `stream/turns.rs` does since: a task goes to the back of the run queue (`wake_by_ref`, not
  `yield_now`, which polls the driver first) ahead of a head, where another connection's task was polled since its own
  last poll. `scripts/saturate.py ROUNDS NAME=BINARY...` shows it for 1, 8, 40 and 400 connections with CPU, rate, p50,
  p99 and `origin woken` (`THREADS=4`, `H2=1`, `CONNS=`). A branch of a `select!` which is polled between a task's
  turn and its return sees what has arrived meanwhile: hold it back where that would change which side wins.
- A response's head goes one hop farther (`turns::after_the_requests`): the stream parks in a list of its thread, and one
  task per thread, queued at the first of them, wakes them all, so that they come behind the requests of the turn without
  the stream being polled once more. The same order by a second `back_of_queue` gave the origin's wake-ups but a third of
  the CPU (item response-order: 40 and 100 connections, a request 26 us before, 24 with the second hop, 22.5 with the
  list, C 17). To give one kind of work its turn after another, queue one task which wakes them rather than each twice.
- `sleep` commands put into one message as separate tool calls run side by side, not one after another: to wait for a
  timing run of 20 minutes, wait for the notification of its background command.
- What a turn of the loop holds, without a build: preload a throwaway C library (scratchpad, never the tree) which wraps
  `epoll_wait`, `recv`, `recvfrom`, `recvmsg`, `send`, `sendto`, `sendmsg` and `writev` (the reference writes with
  `sendmsg`), and records in a mapped file the call, the side (the peer's port says server or client) and the events
  returned. Between two `epoll_wait` it then reads as a line like `RRRrrsssccc` (recv from server, client; send to
  server, client). Count the sends to one side in a row: `origin woken` follows that, not the length of the turn. The
  reference sends all to servers first and then all to clients (a request's stream is a hop nearer the run queue than a
  response's). A longer turn alone (61 to 280 and more tasks between two polls) changed neither `origin woken` nor the
  CPU. Runtime settings (`event_interval`, events per poll) are tried with an environment variable in one quick
  build and a wrapper script named `haproxy` per value.
- Where user time goes beyond what instructions say: `SIM=yes VALGRIND=--LL=2097152,16,64 icount.py .. keep ir` with
  `CONNS=1`, `40` and `400`, then `EVENT=D1mr icount.py sum DUMP 4000 self` (also `D1mw`, `I1mr`, and `callers
  memcpy`). `saturate.py` prints user, system and the proxy's own sleeps: with 4 threads the gap is user time alone.
- Where code and data lie: `scripts/footprint.py code|data BINARY` (both proxies; load does not disturb it). This
  machine is a virtual one without a performance counter for the processor (`perf_event_open` gives ENOENT for cycles),
  so whether an idea pays is only seen in time. Try a placement idea on a built binary before building for it: a wrapper
  script named `haproxy` which sets `GLIBC_TUNABLES` or `LD_PRELOAD` (a throwaway C library in the scratchpad whose
  constructor moves the program's code onto huge pages, or keeps freed blocks in a list) and `exec`s the one binary.
  Give `saturate.py` the unchanged one twice (`A=.. new=.. A2=..`): the spread of the two is the least gain to believe.
  Huge pages of code and of the heap, glibc's tunables and `-Cllvm-args=-split-machine-functions` gave nothing
  (item code-data-placement, docs/analysis/runtime-cost.md).
- PGO: `scripts/release/build.sh` builds, trains (`scripts/release/train/main.rs`, which runs against either proxy:
  `train HAPROXY EMPTYDIR --scale 10` takes 6 s and shows a broken case or configuration) and builds again;
  `--skip h2,tls` says what a kind of load gains without being trained. To judge a way of building, `quiet.sh python3
  -B scripts/release/measure.py 3 plain=A other=B C=...`: CPU per request under 11 loads. Callgrind's instructions say
  nothing about layout; `SIM=yes icount.py` adds `I1mr`. A release build takes 7 to 12 minutes with others at work:
  one `CARGO_TARGET_DIR` per kind, cleared after the binary is copied.
  What the training never calls is cold to LLVM, which then optimises it for size: build.sh turns that off
  (`-pgso=false`). Any change of `Cargo.lock` renames the symbols of every crate downstream, and a profile from before
  matches nothing of them, without a word.
- By hand: the toolchain's own llvm-profdata (`rustup component add llvm-tools`), `--target` so that build scripts
  are not instrumented, `chroot /` in `global`, or the profile is not written, and end with `SIGUSR1`. Symbol names of
  a `--target` build differ from those of a plain one in their `Cs…_` crate hashes. Cargo does not look into the file
  `-Cprofile-use` names: a new profile needs a new name. A relative path to it fails in registry crates (their rustc
  runs in their own directory), so no `.cargo/config.toml` can name a profile kept in the tree.
- Which code reads the clock: `gdb -p` with `break clock_gettime` and `commands / silent / bt 8 / continue` around one
  request (`Instant::now` is `clock_gettime` here); `crate::clock::now()` reads once for a turn.
- Instructions are not time. Zeroing and copying count a byte each, and the CPU time of one binary still varies by a
  fifth with the load: keep a change for its instruction count, then time the whole with the builds in turn.
- A future is copied whole when it is made and moved, also the part of it nothing has written yet: 30 kB twice for each
  connection. `watched_in_place` (`Box::write` of an `async` block, which only stores what it took along) does not copy;
  the future of an `async fn` is materialised first wherever it is boxed. Box what is rare where it is called.
  `RUSTC_BOOTSTRAP=1 cargo rustc -p hap-proxy --lib -- -Zprint-type-sizes` lists what every future holds.
  With `--profile quick` and a `CARGO_TARGET_DIR` of its own it runs beside a build (3 minutes); the sizes of the
  variants of one future come in the lines after its name, and a box is as large as the largest.
  `scripts/typesize.py SIZES 'phases::run<h1::front::Front>'` prints the tree of the largest waits below one future.
- The session's recycled box of a request is as large as its largest chain of waits. Siblings of a `max` (the arm which
  connects and the arm which forwards) must both shrink before it does, so look at both after each step. A generic future
  is listed once per client type: compare the same one (`front::Front` is HTTP/1). `footprint.py data` of one binary
  takes more than the two minutes `side.py` waits: run it alone in the background.
- An `async fn` holds a future it takes by value twice, also where it returns it at once (`if !on { return work.await }`):
  `counting` did, and every tunnel was 8 kB the larger. Take `Pin<&mut F>` and let the caller pin.
- A change of what a future holds can make the compiler build a neighbouring one on the stack and copy it in, kilobytes a
  request, with no line of that code changed (the arguments of `forward` lie 1.3 kB apart, and all between is copied).
  Run `bigmoves.py` after each step on state; a `pin!` of the call where it is awaited cured it. Without debug
  information it names no function: take the filter on `/crates/` out of its GDB script.
- A wait which few streams make goes through `stream/rarely.rs`: its state leaves the caller's future and its code the
  caller's function. Do not expect time from it: it took a third off the code of `connected` and `forward`, 2 % off the
  I1mr, 0.5 % off the instructions and nothing off the CPU at saturation (`nm -C --print-size` for code sizes). The
  misses are of the lines every request runs. An `answer` which a `return` rule runs stays in its caller: a box there is
  one more allocation for each request.
- Heap by owner for one kind of waiting connection: `valgrind --tool=massif` on a release build with line tables
  (`CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`), the proxy ended with `SIGTERM` (a soft stop with `SIGUSR1` waits
  for the connections), then the entries of the peak which start with `->`, each with its first frames of `hap_`.
- `haterm_memory.py` with `PROXY=1 .. h1 3000` moves by 10 MB and more between two runs of one binary: three runs
  before a difference under that is believed.
- `ReadBuf::initialize_unfilled` zeroes all the room of each read.
- An origin which writes a response's head and body apart makes every response wait for a delayed ACK and take two
  reads, so that the figures are those of the origin.
- `scripts/onereq.py BINARY keep|log|ret|close` shows the system calls of single requests in order, for the polls and
  writes between a request's arrival and its departure.
- Who allocates, per request: `icount.py sum OUT N calls '^(__libc_)?(malloc|calloc|realloc)(@.*)?$'` (the second
  column is calls). `icount.py` runs `main` when imported; for another configuration (many rules) write a copy of it
  with `configure` changed, and `HERE` pointing at the scripts.
- Binaries whose log lines are compared must both be called `haproxy` (the name is the syslog tag): copy each into a
  directory of its own.
- A future which is waited for in every turn of a loop (`notified()`, `watch::changed()`) is made once outside and
  pinned: making it anew registers and unregisters a waiter behind a lock each time.
- `scripts/idle_memory.py BINARY [h1-new,h1,h2,tls1,tls2,active,connect] [N]` says in kB what one waiting connection costs, of
  the reference and of ours alike: the first thing to run for a memory item. `side.py` runs it for several binaries at once.
- Where the memory of a connection is: `MASSIF=out quiet.sh python3 -B scripts/idle_memory.py BINARY active 500` (a
  release build with symbols or a debug build), then `scripts/massif_peak.py out`. By hand: haproxy needs `chroot /` in
  `global` or massif cannot write its file at the end ("can not open xtree output file"), and `SIGTERM`, not `SIGKILL`.
- A large value bound and then pinned (`let f = make(); tokio::pin!(f)`) is copied whole, so is what a closure changes
  before it returns it. `std::pin::pin!(make())` writes it in place. A large future which only some requests run
  (a body, a new server connection, a queue) goes into a box made then: the enclosing state is as large as its largest
  branch, also one which a kept request never takes. `scripts/bigmoves.py BINARY` shows the copies, `CALLS=clock_gettime
  bigmoves.py BINARY` who reads the clock in a request, the runtime's frames included.
- A task's size is the largest state of its future. A parameter of an `async fn` which is used after an `await` takes its
  room twice (the upvar and the local); `fn x(..) -> impl Future { async move { .. } }` holds it once. What only the
  start of a connection needs goes into a future of its own which is boxed and returns what serves the connection on.
  An object made before an `await` and then moved into another future is held twice too: hand that future a closure which
  makes it (`Stream::run_made`). A large future needed for each request and not between them keeps its box per thread
  (`session/recycled.rs`): freeing and allocating 14 kB per request cost 3.5% more instructions.
- A value moved from one local into another has two places in a future: a result and then what was taken out of it
  (`match written { Ok(w) => w, .. }` across an `await` in the other arm) kept both. Borrow it where it is
  (`match &mut written`). What is handed to the future which runs a request, such as its head, lies there for as long
  as the request lasts: leave it where it was and let the closure which makes the stream take it from there.
- Case files which differ now and then, or on `main` without any change (30 December): h2 `two`; h2b `upload-big`,
  `upload-stall`, `upload-stall-head`, `two-*`, `cont`; rules `set-query-empty-abs`; options `cache-status-404`,
  `name-retry`, and always `name-redispatch`; log `tcp-vars`; nine `*least-large*` and `res-gz-*-70000` of waitbody.
  Run a build of `main` in the same `cases.sh` call before reading one as yours.
- The build of main to count against: `git archive main | tar -x -C DIR`, then `cargo build --release` there with
  `CARGO_TARGET_DIR` set to yours. Path packages get the same file names as yours, so `touch` all `.rs` files before
  each of the two builds, or cargo calls the second one fresh and you copy the first binary twice (`cmp` them). Both in
  one background command took 16 minutes.
- `--profile quick` is no base for instruction counts: its 16 codegen units inline differently from one build to the
  next, which moved a kept request by 5k (6%) both ways. Count with `release` builds of both (`strip -g` at most), and
  before that believe only the calls (`malloc`, `memcpy`).
- Fewer allocations are not fewer instructions. Holding the values of a parsed head in one shared copy was tried:
  with a browser's headers 9 instead of 20 `malloc` a request, 75.6k instead of 73.9k instructions, the same CPU in
  `saturate.py HEADERS=browser` and the same memory in `idle_memory.py active`. A `malloc` with its `free` is about
  100 instructions, so count what else a new representation costs where texts are read (`Writer::write`,
  `Store::remove`, the log's sizes) before building it.
- Where our time over C's goes, before an instruction is saved: `icount.py` of the build we ship (`scripts/release/build.sh`)
  and not only of a plain one, which has some 10k instructions of a kept request more that the profile removes; `SIM=yes
  CONNS=100 MAXC=2000 VALGRIND=--LL=2097152,16,64` for the first-level misses of data and code, which one connection does
  not show (`EVENT=D1mw icount.py sum OUT N self`); `scripts/bigmoves.py BINARY` for the large values moved for each
  request, with the `await` which holds each. A read of the clock is some 30 ns in this machine and a `Timespec`
  subtraction 3: count the reads (`sum OUT N calls clock_gettime`), not the sums.
- `scripts/cases_heads_random.py` (`SEED=`, `CASES_N=300` in under two minutes) draws request and response heads
  with long and short parts, lists in `Connection` and rules which edit them; `scripts/bodies_load.py BINARY SECONDS`
  checks every byte of bodies which go through the message and its writer.
- Who reads how much before it writes: `scripts/sequence.py BINARY SIZE [--upload|--chunked|--close|--clear]` prints the
  receives and sends of one exchange in order. C moves a body between two HTTP/1 connections from one socket straight into
  what the other sends, a `tune.bufsize` at a time, once the first buffer of a message and the 40 bytes it left have gone
  (`h1_fastfwd`; ours: `Source::lend` into `Response::forward`, `Request::poll_lend`). `bodies_load.py` checks that path
  only with `FORWARD=1`. A rule which makes up a `content-length` has to stay on the path through the message
  (`h1_clen_short_payload.vtc`).
- After a change to how bodies are read or framed, `scripts/bodies_random.py BINARY... [--seed N]` compares random bodies
  in both directions byte for byte with the reference (a few seconds for 150 cases; `SHOW=1` prints the chunk sizes where
  they differ). Chunk framing and how a half-closed upload ends follow arrival times, so some seeds differ in any build:
  give the build from before as a second binary and repeat a single seed (`--cases 1`) before reading one as yours.
- `scripts/stall_memory.py BINARY 300` gives the memory of a transfer which stands still, in each direction: a buffer
  kept past its send shows here (16 kB a stream) and in no other figure. Measure the shipped build, with 900 transfers:
  a debug build with 300 showed 38 kB where that shows 30, and C 21.
  kept past its send shows here (16 kB a stream) and in no other figure. Its `h2-` kinds are clients of four streams
  (no window, nothing read, reset); with `MASSIF=FILE` and 100 of them `massif_peak.py` says who holds the heap (a
  stripped binary hides it). RSS of one run moves by a third with the machine's load: run C and the builds side by
  side, twice.
- `scripts/upload_cpu.py BINARY` gives the CPU per GB of bodies uploaded over HTTP/2: what a copy of a body costs
  (handing a piece on instead of copying it into the HTTP/1 output was 0.06 of 0.41 s/GB of user CPU).
- `scripts/server_kept.py BINARY` says for each rule which ends a stream whether the server connection serves the
  next request; `timeline.py` alone shows only when a side is closed.
- `icount.py h2` and `h2ret` take about two minutes for their default count, more than `side.py` waits: use 2000 and 1000.
- A build of an older commit beside the work: `git archive REV | tar -x -C DIR`, then `find DIR -type f -exec touch {} +`
  before `cargo build` with a `CARGO_TARGET_DIR` which has built another copy: the files carry the commit's time and
  cargo takes the workspace's crates for fresh, so that "Finished in 0.2s" leaves the other binary there. Keep such a
  binary unstripped (`strip -g` at most): `icount.py sum` names no function of a stripped one, and two builds are then
  compared function by function.
- A read buffer is held only while bytes are in it (`h1/reader.rs` `read_lent`): taken for each look at a socket, given
  back when that is `Pending` or the last byte is consumed. A new reader of a socket uses the same function. A read of
  nothing on a `Transport` answers from the runtime's readiness whether taking a buffer is worth it.
- A recycled buffer has been written all over, so its pages are resident, a fresh one's mostly not: handed to a
  connection which then waits, it costs its whole size (11 kB per idle connection once). Read the `idle connection`
  line of `performance.py` after any change to who allocates a buffer, not only the instructions.

Where the user time goes (item request-lines, December 2026):

- `perf record -e cpu-clock` works although the machine has no counters. `scripts/split.py` splits the CPU of such a
  profile by part (kernel; user by source file, also of a build with a profile, whose stream code is a few functions of
  many kilobytes); its head says how to build one with line tables. Compare `sys` of C and ours first: on a kept request ours is not
  above C's, so system calls are not what to look for.
- `scripts/sites.py` lists the call sites of what matches a pattern with their inline chains: `'Timespec>::now'` for
  who reads the clock (the vDSO is a call, no system call: neither `strace` nor `perf`'s totals show it), `'wake_by|Waker>::wake'`
  for why a connection's task is polled again. A task which wakes itself costs a poll: a kept request had one of five
  for a signal between the two halves of one task (item request-thin).
- The clock of `clock.rs` is kept over 32 polls and renewed when the thread has slept: what measures less than a
  millisecond reads it anew (`clock::fresh`, `clock::renew`), and so does what follows a long poll (a script, a hash).
- `scripts/locked.py` counts the locked instructions a request executes, exactly and under any load. A kept request: 361
  before request-lines, about 285 after, C 210. Each costs some 5 ns more than a plain one, and more behind stores which
  miss. Where they came from, and may again: `tokio::io::split` (a mutex around every read and write; use
  `h1/split.rs` on the thread), `watch::Sender::borrow` (a read lock), a count of an `Arc` taken to end a borrow, a
  mutex taken in each poll only to see that nothing changed. Tokio's own (readiness, wakers, task state) are some 100.
- What an extra N lines or locked instructions cost in the running proxy, both of them: preload a throwaway shim
  (scratchpad) which does so behind each read of a socket, and time with `saturate.py`. C reads with `recvmsg`, ours
  with `recv`: wrap all of `recv`, `recvfrom`, `recvmsg`, or one side is not touched and seems to cost nothing.

## The proxy's own HTTP client

Drive it through `expert-mode on; httpclient GET URL` on an admin stats socket, or through a Lua task, action and
service which call `core.httpclient()` with a table of cases and log what each returns; diff those lines, the bytes
the server receives and the `<HTTPCLIENT>` log lines (strip date and timers, then `sort | uniq -c`). With `nbthread 1` the order of the lines is stable.

## Connections which never end

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/closewait.py --seconds 40 --clients 24     # reference, then ours
python3 -B .claude/skills/compare-http-exchanges/scripts/closewait.py --only deadh2 target/debug/haproxy
```

Clients of HTTP/1, HTTP/2 and `mode tcp` close, half-close, reset, cancel and stall at every phase of an exchange with
servers of every protocol, ports which refuse and ports which never answer; afterwards no socket but the listeners may
be left (`--reuse` for the other `http-reuse` modes). Run it after a change to who waits for what. Two things decide
whether such a fault shows: four threads (a connection asked for by another thread needs an answer of its task) and
several pipelined requests to a server which fails (the client leaves in the middle of the next one). A request which
hangs has no log line: log every request with a path of its own and look for the number that is missing.

## TCP, the PROXY protocol, content rules

`tcp.py CASES.py` scripts both ends of one connection (send, pause, half-close, reset, slow reads) and compares bytes, how
each end saw the connection end, and when. `cases_tcp.py` (half-closes, timeouts, big transfers), `cases_tcp_connect.py`,
`cases_tcprules.py`, `cases_tcprules_http.py`, `cases_tcp_http.py` (HTTP fetches on raw bytes), `cases_proxy.py` (headers
split at every byte, TLVs, `send-proxy`). `SHOW=1` prints what the reference does, which is the fastest way to learn a
behaviour before writing it. Run the files with `cases.sh` (below).

- A case that only differs when data races the first look at a connection (content rules without `inspect-delay`) is
  no case: add the delay or send later.
- Known differences: how many bytes a stuck server got before the reset depends on kernel buffers.
- Whether a rule without `inspect-delay` sees data sent right after connecting is chance in both (about 9 in 10 with one
  thread, a few in 100 with two, when the machine is quiet).
- A server end that reads until eof closes then: to see a half-close timeout, make the silent end sleep instead.

`log/log_backend.vtc` failing about half its runs, on every build and C too: somebody's proxy still listens on its
port 1514 and gets a share of the connections (`SO_REUSEPORT`). There is no `ss`: take the inode from the line with
`:05EA` and state `0A` of `/proc/net/tcp`, then `ls -l /proc/*/fd | grep 'socket:\[INODE\]'`.

A reference test that fails only on a part that is not yours (a `log` line, a fetch) still proves the rest: copy it, delete
that part (`sed '/^syslog/,/^} -start/d; /^\s*log\b/d'`) and run `HAPROXY_PROGRAM=target/debug/haproxy
../upstream/bin/vtest -t 8 COPY.vtc` (exit 0 passed, 77 skipped), then the same with the reference.

## Threads

```sh
S=.claude/skills/compare-http-exchanges/scripts
python3 -B $S/spread.py BINARY [--busy] [--bind 'thread 2-4'] [--unix] [-g 'line of global']  # connections per thread
python3 -B $S/spread_stop.py BINARY        # connections on their way while the listener closes, and the counters
python3 -B $S/spreadload.py BINARY [--busy] # rate, latency and CPU per request, new and kept connections
```

Run each once per proxy. A converter in Lua blocks its thread, which an action or a service does not (they yield): that
is how `--busy` keeps one thread busy, and ours takes about twice as long for the same loop, so latencies of what
waits for that thread are not to be compared one to one. A connection sent to a busy thread waits for it in both.
`multi-queue off` leaves connections where they were accepted, which is uneven and random in both.

A proxy started under `strace` outlives a `kill` of the `strace`, and with `SO_REUSEPORT` the next proxy of the same
port shares its connections with it: the results look like a bug of the new one. Kill the traced process by its id.

Run `stuck.py` after any change to the forwarding loops or timeouts, `limits.py` after any to accepting.

## The cache

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/cache.py 60 1 [plain check vary evict hints comp two]
python3 -B .claude/skills/compare-http-exchanges/scripts/cacheload.py target/debug/haproxy 20 1 [hints|vary]   # once per proxy
```

`cache_hits.py SEED [ROUNDS]` compares hits of every size byte for byte, chunk borders included, over HTTP/1, 2 and 3,
sizes 0 to 10 MB, with clients which leave in the middle and readers which are slow or whose entry is replaced or expires (`GLOBAL="tune.…"` for the settings which change the chunks); 60
rounds take half a minute and the reference agrees with itself on all of them. `bodycost.py ir|cpu
hit,file,errorfile,stats,comp SIZES <binary>...` gives instructions or CPU a request by size. What C does with a hit:
the first buffer goes through the stream, then what it had kept free for rules (`tune.maxrewrite`) as a chunk of its
own, then the applet fast-forwards and the H1 mux opens one chunk for all the rest (16384 bytes a send).
`hitsizes.py h1|h2 SIZE REF OURS [-- GLOBALLINE]` prints the sends or DATA frames of a hit: a length body's pieces show
nowhere else. Behind a data filter (`filter trace` prints each piece) the later parts hold 16336 bytes, without one and
past the stream's fast-forwarding 16328: C appends by blocks of the cache and keeps room for one more block. Over
HTTP/2 the cache's and the statistics applets write past the stream once the head is gone, in frames of 16375 and with
an empty one for END_STREAM (`H2Response::body_room`).
`cache_hits.py` with a `GLOBAL=` which turns fast-forwarding off shows one or two rounds which C has against itself too.
`hitsizes.py h1s|h2s` does the same over TLS. With the default window of 65535 the frames of 1 MB differ from run to run
in C too (how many window updates were read in the middle of a burst); what must not show is a frame cut short where the
window ended and the rest of the piece behind it. `halfown.py BINARY` is a client which ends its side behind a request
for a hit, the statistics page, a Lua service or the exporter, over TCP and TLS (`fin`, `notify`, `both`): with
`DELAY=50` C and ours agree on all of it, with the end in the request's packet which is read first is chance in both.
`hitmem.py N BINARY...` gives VmRSS of stored objects and of stalled hits. `saturate.py` with `SCENARIO=cache` holds
objects up to 8 MB and prints how many of the timed requests were hits.
From the third piece on C hands an applet's output to the HTTP/1 multiplexer without the stream, and without a known
length (statistics pages) the chunk size is then eight digits with zeros in front (`h1_nego_ff`): compare chunk size
lines with `curl --raw`, not lengths of bodies.

What an applet hands past the stream (the third piece of it on) counts a second time in `h1_bytes_out` (`show stat`):
`h1_bytes_out` less the bytes on the wire is the forwarded payload. A first request of a process has `bit rate = 0.000`
on the statistics page only if nothing was sent before it: a script which waits for a port by connecting to it makes the
proxy answer 400, so sleep instead for that figure.

`hitbytes.py BINARY [-- GLOBALLINE]` (diff of both) shows `%B` and `bout` of hits and statistics pages: C's applet hands
its third and later writes past the stream (its second finds the buffer still full, or the end), and a response ended so
counts one byte more (`htx_set_eom` on an empty message). `halfhit.py` shows clients which half-close behind a hit
(`KEPT=1`, `PIPE=n`), `hitmany.py` compares bodies of many hits at once over h2c, TLS and filters. To see which of its
writes C's applet forwarded, send `trace applet sink stderr`, `level developer`, `verbosity minimal`, `start now` to its
stats socket: `pctx_fastfwd()` lines are the forwarded ones.

`cachecost.py hits|misses|many|full|store|vary|footprint <binary>...` measures the cache at size (release builds);
`NOCACHE=1` tells what the proxying under it costs, `THREADS=1` steadies the figures. `CALLGRIND=PREFIX` counts each
load's instructions, ours and C's (`icount.py sum`; callgrind writes nothing and `callgrind_control` hangs without
`chroot /`, which the script adds). What it taught:

- h2load has every client start at the top of its `-i` list, so eight connections ask for the same name at once and a
  "miss" or "full cache" load is mostly hits. Give each its own part of the names (one h2load a connection).
- C writes the headers of all its blocks at the start: its whole `total-max-size` is resident from the first moment.
  Ours must stay below that when full, small objects and large (`footprint`).
- Most of what our hit or miss costs above C's is the proxy's own factor, which `NOCACHE=1` shows: subtract before
  looking in the cache.

- `max-object-size` is checked against `content-length` and again against what the blocks take, some 0.03 % more: a
  "hit" of 5 MB with a margin of 1000 bytes is a miss on every request, silently and in both proxies. Ask the server.
- `scripts/filtered_tails.py BINARY` after any change to how a response passes data filters: a filter which stops
  looking at the last bytes, or a turn which parses nothing, leaves them in the read buffer with no read to come. The
  server must hand head and body over together, or it does not show.
- `strace -c -p` from a script which runs in the background ignores SIGINT: stop it with SIGTERM.
- `show cache` of the reference leaves one entry out each time its answer fills a buffer (500 small entries: 4), so do
  not count what a cache holds by its lines.

`cache.py` sends random requests, each naming the response the server is to give, so hits show by the server's number;
it compares what the client and the server see and then `show cache` and the counters. `SECONDS_LIMIT=90` bounds a run;
several seeds run side by side. Run both after any change to what may be stored or served. What it taught:

- C counts a connection closed without a byte in the frontend's `req_tot`: wait for a proxy to start on its stats
  socket, not on its port, before comparing counters.
- The reference stores a response whatever `Set-Cookie` says, and `public` makes the answer to a request with
  `Authorization` storable. Ask it before assuming a cache rule from the RFCs.
- What a body takes in blocks depends on how the pieces arrive (4 bytes a block of C's buffer): send a response in one
  write where sizes are compared.
- A rule after a hit still runs, but C cannot attach a second applet: `use-service` there answers 500. When a rule
  meets an answer of the proxy's own, ask the reference; do not infer it from the code of the rule alone.
- C keeps times and lengths in `int` and `unsigned` where they meet, and the results show (an `Expires` in 2100 counts
  as none). Give every number and date of a random test values past 2^31 and 2^32, not only malformed ones.

## Rules which change a message's length

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/resize.py target/debug/haproxy 45 1   # ours; several seeds side by side
```

Rules set and delete `content-length` and `transfer-encoding` over pooled connections with HTTP/1 and HTTP/2 clients;
every body is made of requests nobody sends, so one byte read as a next request shows. Ours must give 0 wrong answers
and 0 such requests. Run it on ours only; with the reference, compare
single exchanges. What C does, where guessing goes wrong:

- The head goes out even when the data with it cannot (`IH` 500). Data which follows the head is copied straight from
  HTTP/1 to HTTP/1 (fast-forward): a body which is short there goes out and the side written to is blamed (`SH` 502,
  `CD`), a long one fails as before. Once the announced length has gone out in a later read, the rest is dropped in
  silence. Filters, `tune.disable-fast-forward` and HTTP/2 switch the fast path off. So try every case with the body in
  the same write as the head and after a pause.
- Behind a `CONNECT` or upgrade, data is the tunnel's: it counts in `req.len` and `%U`, holds off `abortonclose`, and
  makes a refusal close an HTTP/1 client connection; HTTP/2 keeps serving, and the server connection is kept.

## Requests with a body which a service answers

```sh
S=.claude/skills/compare-http-exchanges/scripts
python3 .claude/skills/catch-up/side.py -j 6 DIR r1="python3 -B $S/service_bodies.py REF DIR/r1.json" r2=... o="python3 -B $S/service_bodies.py OURS DIR/o.json"
python3 -B $S/service_bodies_cmp.py DIR/r1.json,DIR/r2.json DIR/o.json -v [word-of-name]
```

`_h2.py` does the same over HTTP/2. With both, and `FLAVOR=set` / `FLAVOR=buffer`, the reference agreed with itself in
every case of two runs. What it showed which guessing would not:

- C takes what a multiplexer holds of a body into the request's buffer before a service runs. A service which has
  answered then waits for what comes behind that, and an end which leaves `content-length` unmet ends no message.
- Byte counters (`%U`, `bin`) of a body larger than a buffer follow how much of it C's buffers hold, which differs from
  service to service; ours counts differently there (all of it for `return` over HTTP/2).

## Answers before the request has ended

```sh
S=.claude/skills/compare-http-exchanges/scripts
STAT=1 python3 -B $S/timeline.py $S/cases_timeline.py [name-part]    # OURS= a build without the fix, SHOW=1
```

`SEED=1 N=250 WORKERS=12 STAT=1 python3 -B $S/timeline.py $S/cases_timeline_random.py` does random ones in five minutes; run it on the build
before the change too, which tells what is new. A length off by one in the statistics page is the process number or
the number of tasks ("Running tasks"), which differ by nature.

`timeline.py` prints, on a time line, what the client gets, when each log line comes and what it says, what the server
reads and `show stat`; use it wherever the moment matters. What C does (`h1_detach`, `http_end_request`):

- The stream ends (log, counters, server slot) as soon as a response of its own is out; the connection then reads the
  rest of an HTTP/1 request for the frontend's `timeout client` of silence. A client seen to have closed by then keeps
  nothing, whatever it sent behind the request.
- After a server's response the upload goes on. A server which closed is found at a later write (`SL`), which one
  depends on whether the close was read: with a close right behind the response the reference itself varies.
- A server whose script closes with unread data resets; time the script's `close` accordingly.
- After a response which is through the server is not read: its end shows at a write. After a reset the first write fails:
  `SD` if that write also ends the request, else `SL`. After a close one write still succeeds. A server which closes while
  a large upload is in flight gives either, about evenly.
- `BRIEF=1` prints only the lines which differ. `SERVER ... eof` at 5 s or later is the scripts' own end.
- A client which ends its side with its request: the stream is given up (`CR`, no server) only if the poller has
  reported data and end together. A new connection is read once before the poller is asked, so `[request, "SHUT"]`
  there is a race which mostly forwards. To get the other side for sure, send and shut under `TCP_CORK` on a connection
  which has been idle for some ms. Compare `show stat` too: `ereq`, the backend's `cli_abrt` and `req_tot` differ
  between a complete and an incomplete request.
- `timeline.py`'s summary prints whole blocks: to see only the lines which differ, compare the two as multisets; the
  `server ... eof` at the very end and `body 40` beside `body 68` are noise.

- A `timeouts.py` difference that stays when the reference is compared with itself (`OURS=` the reference) is ours:
  compare the main checkout's binary too before looking for it in your change.
Ready case files of the same form, each with `STAT=1`: `cases_timeline_tcp_connect.py` (the client leaves while the
server connection is made; a listener with a full backlog makes the connect hang), `_server_close` (FIN or reset to the
server), `_left_in_rules` (during `pause` and `do-resolve`), `_after_rules` (failing `http-after-response`, rules over
the stats page), `_services` (`tcp-response content` over a Lua service and a slow server), `_statuses` (statuses set by
rules; its `101` and filter cases still differ).

For HTTP/2 clients, `SEED=1 N=100 WORKERS=4 STAT=1 BRIEF=1 python3 -B $S/timeline.py
$S/cases_timeline_h2_random.py` (a case with `h2=True` shows one event for each frame). The reference differs from
itself in about one case in ten: keep only what `ours` has and neither `cc` nor the old build has, then repeat those
cases alone, `'48 hang'` style. Each seed found something; a run of 100 takes five minutes with three side by side.

- After a `CLOSE` or `RESET` step the client reads nothing more, so a frame missing behind it is chance. Take the
  case's `send`, put 0.3 s between its parts and leave the end out: what still differs is a rule.
- What goes by whether an end of the input comes with the bytes before it: run the case with the parts in one
  write, in two with no pause and with 0.2 s, against C alone (`SHOW=1`). Three answers name the rule.
- An HTTP/2 connection which is closed too early or too late: print `attached`, `pending()`, `idle_start.elapsed()`
  and the deadline in `Timers::update` (h2/mod.rs). C takes `idle_start` anew when the last stream's output is sent,
  not when the stream ends.

What C counts and when, found with it (`bin`, `bout`):

- An empty DATA frame which ends an HTTP/2 or HTTP/3 request by itself is one byte of `bin` (`htx_set_eom` adds a
  block to an empty message).
- A rule which ends the stream counts what had come with the head: `reject` too, and the bytes behind the head of a
  `101` or of a `CONNECT`'s 2xx in `bout`.
- A read which brings a broken chunk behind good ones counts none of them while `wait-for-body` waits.

- Read the whole block before calling two outputs different: the reference may give the head and the tunnel's first
  bytes in one read where ours gives two.
- A reset which follows data (a script closing with unread input) gives `SD` or `cD` in the reference from run to run.

## A FIN which comes with data

What happens often depends on whether the read which brings bytes also finds the close. `sendall(data, socket.MSG_MORE)` and
then `close()` puts the FIN into the data's segment; without it the two race, and the reference answers differently from run to
run, more so on a busy machine (also under `side.py`). `scripts/fin_with_data.py BINARY [-dF]` prints what of a response the
close ends reaches the client by size, with head, data and FIN together or apart. In a timeline, `-dt h1:data:minimal
-dt stream:developer:minimal` shows which pass of the stream saw what; send its output to a file, a pipe which is read at the
end fills and drops the rest.

## Connection ends

`ends.py CASES.py` compares what `exchange.py` does not: when each side saw the other close (to 0.1s) and whether the
server's connection ended with a FIN or a reset. Cases have the form of `exchange.py`'s. Run it for anything that closes
or keeps a connection; `log` lines with `%ts` tell the rest. What the reference does, where guessing goes wrong:

- A server connection not kept although the response said where it ends is reset, not closed (`httpclose`,
  `http-server-close`, the server's `Connection: close`), as is one whose exchange failed.
- A response whose announced body is not all there is written with `MSG_MORE`: the client sees the first part 200ms late.
  `http-no-delay` and event streams switch that off; requests to the server are not held back.
- A client which half-closes during an upload is logged `400 CD--` and gets nothing; during `wait-for-body` the rules go
  on and only the connection attempt is given up.
- In a tunnel `client-fin` and `server-fin` do nothing until a side has closed: after the client's close, data from the
  server starts `server-fin` (else `server`) as the longest silence allowed. `timeout tunnel` rules otherwise.
- The `req.bytes_in` family gives 0 while the stream runs, rules included: C adds the counters up at its end.
- An empty error file (`errorfile 408 /dev/null`) closes the client connection at once, keep-alive or not.

Commands which end running streams (`shutdown sessions server`, `on-marked-down shutdown-sessions`): try every phase
(queued, connecting, head awaited, body, upload, tunnel, response through with the request not). Compare the byte
counts of the log line (they are lost if only added at the normal end), what a next request on the same connection
gets, what the server sees (FIN or reset, a frame first) and the server's slot (`show stat`).

To have a connect which hangs, give the server a listener with `listen(0)` which never accepts and fill it with one
connection of your own; accept late to let the connect through, which shows whether something waits on time or on an
event.

## Log lines

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/logs.py \
    .claude/skills/compare-http-exchanges/scripts/cases_log.py      # differences only
python3 -B .claude/skills/compare-http-exchanges/scripts/logs.py -v CASES.py name-part   # every line
```

`-a` also compares what the client got and what the servers saw, for cases where both the bytes and the log
matter (a switch to HTTP, monitor requests); `JOBS=n` sets the size of the pool.

It collects UDP syslog, stdout and stderr, and masks dates, ports, pids and durations (-1 and 0 stay). Use
`-v` once to read the reference's times. A custom `log-format` shows any field; `%ST` or a byte or timer field
also moves the moment of the log (see `hap-proxy/src/log/needs.rs`). The expected differences: the reference
reuses the server connection, so a slow scripted server delays only its first request there.

Under load (lost, doubled or mixed lines, two threads), run `scripts/logload.py BINARY NAME PORT` for each
proxy and compare the histograms; only the two kinds of `/abort` line vary from run to run.

What C records depends on how the stream ends: the cookie capture is taken of requests that go on, are
denied or tarpitted, not of returned or redirected ones, and a unique id made at log time after the proxy
has replied sees only the method. Add a `kept-*` case for any new way a stream can end.

Traps: `no option httplog` is an error, leave it out of `defaults` instead; a UNIX log socket is unreachable
(`ENOENT`) for both proxies, which chroot at start; an abstract name from Python is `abnsz@`, not `abns@`.

Write new cases next to `cases_h1.py`'s form (the header of `exchange.py` describes it): rules go in `config`, which is
appended to a `listen` section, and may open further sections. About 50 cases take a minute.

`exchange.py` sends small messages in few pieces. Anything that fills a message over several reads (waits,
size fetches, limits) needs long bodies cut into random packets: `random_rules.py`, two seeds. Near a full
buffer the reference does not always answer alike (one request in eight for `req.body_size` of a chunked
upload), so a difference counts only if the two never give a common answer on repeats.

Keep a case's `wait` below `timeout client` (2s): at it, whether the client is seen closed is chance.

One VTC by itself, without the gates (`-t` is the timeout; the log says which expectation failed):

```sh
cd <C reference dir, see port.py where> &&
HAPROXY_PROGRAM=<worktree>/target/debug/haproxy <vtest, same> -t 10 reg-tests/http-rules/NAME.vtc
```

A test that sends two requests to one `rxreq; txresp; rxreq` server needs the server connection to be kept.

- `logs.py` gives up on its client 0.3 s (`wait`) after the last step, and a `"RESET"` step ends the run at once: a
  server which answers near that time races the client's close. Set `wait`, or count 30 runs a side.
- Without `timeout tunnel` a tunnel has two clocks: `timeout client` ends it (`cD`); a shorter `timeout server` only ends
  what the client is sent, and the stream is logged `sD` when the client's time is over.

## A driver of your own

- Both proxies bind with `SO_REUSEPORT`, so a server left behind by a run which crashed keeps the port and answers part
  of the next run with the old configuration: differences which make no sense, also between two answers of the
  reference. Stop the servers in a `finally`, and look with `ps` before believing them.
- Latency under load: give each thread the same number of busy connections (ask `%[thread]` in a response header, or
  `bind ... thread N` lines on one port), else the spread of connections over threads is all that is measured. Ours
  does not balance accepted connections over threads as C does, and does not serve `bind ... shards`.
- A connection whose next request is there when the last one ends never yields in a tokio task. Anything which holds
  the thread for milliseconds per request needs a `yield_now` after it (`Session::held_thread`).
- `yield_now()` has the poller asked only if nothing else wakes the task meanwhile; one woken during the same poll
  runs again at once. Where a read behind a full one must find what has come, await `spawn_local(yield_now())`
  (`poller_asked` in `stream/filtering.rs`), never a `sleep`, which costs a millisecond or more.
- Killing the `strace` around a haproxy leaves haproxy running: look with `pgrep -af` after such a run.

## Differences that are not yours

- A rule which sets status 101 on a response that is no upgrade: C sends the client nothing, ours the head.
- The reference reuses a server connection for the next request of a session, so it sees both requests on one
  connection, and a server that answers only once leaves the second request unanswered: `serve: [REQ, OK, REQ, OK]`.
- Pids, temporary file names and the binary's path in start-up messages.
- `10.255.255.1` is answered by this sandbox's egress proxy; do not use it for connect timeouts.

## How the reference behaves where guessing goes wrong

- In TCP mode a client half-close is forwarded; it aborts a connection attempt only while a retry is awaited and nothing
  is pending. A connection attempt goes on after `timeout client`.
- `tcp-response content` rules run when the server is connected, before any response: without `inspect-delay` that is
  their only run. `close` there loses what the server sent in TCP mode.
- `tcp-request content` in HTTP mode runs on the parsed request, and the client timeout does not run while it waits for
  `inspect-delay` once the request is complete.
- HTTP request fetches work on the raw bytes of a TCP stream (`smp_prefetch_htx`); response ones do not.

- A client that half-closes after a whole request gets nothing (`abortonclose`); one that half-closes inside a request
  gets 400, and so does an upload that stalls until `timeout client` (not 408).
- A chunk is written with the size the sender announced, even when its data arrives in pieces.
- A refused server is retried after `min(1s, timeout connect)`; a timed out one at once.
- `-c` fails when the default error messages do not fit (`tune.bufsize`, `tune.http.maxhdr`).
- A server that takes nothing for `timeout server` gets the client 502 (not 504), during the upload; once the response
  is complete the rest of the request is read and dropped, and mid-response the connection is closed at once.
- What the client takes of a response renews `timeout client` for the rest of its request.
- `stats socket` connections are not in `global.maxconn`; a soft stop still waits for them.
- Start and stop by signal: a shell's background job ignores `SIGINT`; a script must end the processes it started, by their pid.

## Switching to HTTP, abstract sockets

- `switch-mode http` and `default_backend` to a `mode http` backend go different ways in C. `proto h1` on the action
  forbids the upgrade to HTTP/2 (405), `proto h2` forces HTTP/2, `proto none` on the bind line ends the stream
  without an answer. A head which is not whole at the switch is timed by the earlier of the H1 mux's timer and the
  TCP stream's own client timeout, and only the mux answers. Sweep the pieces: request and preface cut at any byte,
  each followed by a pause, a shut and a reset.
- Abstract socket names are global to the machine: put the pid and the case's name into them, or the two binaries
  and parallel runs meet on one socket.
- `connect()` to a UNIX socket fails at once, unlike TCP's: the next attempt has no one-second pause.

## Rule actions on connections, timeouts, waits and log moments

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/sockopts.py       # TOS on the wire, marks via strace
python3 -B .claude/skills/compare-http-exchanges/scripts/silentdrop.py     # packets of silent-drop
python3 -B .claude/skills/compare-http-exchanges/scripts/exchange.py \
    .claude/skills/compare-http-exchanges/scripts/cases_waitbody.py        # wait-for-body, large buffers, filters
python3 -B .claude/skills/compare-http-exchanges/scripts/logs.py \
    .claude/skills/compare-http-exchanges/scripts/cases_timeouts.py        # set-timeout; also with exchange.py
python3 -B .claude/skills/compare-http-exchanges/scripts/logs.py \
    .claude/skills/compare-http-exchanges/scripts/cases_log_actions.py     # set-log-level, do-log
```

- Capturing on `lo` sees each packet twice: skip those whose `sll_pkttype` is 4 (outgoing).
- A proxy run under `strace -f` outlives a `terminate()` of the tracer: give it its own session and kill the group.
- `capture.req.*` give nothing in C unless something in the frontend's formats wants the request line. A case which
  checks them with a header rule alone, without a `log-format`, still has it (the format of the rule asks).
- Left to expect in `cases_waitbody.py`: how much of a large buffer a single read filled (`x-len` of the `-large`
  cases), and where the compressed output is cut. 
- `silentdrop.py`, the cases dropped by `tcp-request connection` and `session`: the client's first bytes race the drop,
  and whether it then sees a reset or silence varies from run to run in both.

## Reverse HTTP (`bind rhttp@`, `attach-srv`)

```sh
python3 -B .claude/skills/compare-http-exchanges/scripts/rhttp.py ../upstream/ref target/debug/haproxy   # 3 min
python3 -B .claude/skills/compare-http-exchanges/scripts/rhttp_hostile.py target/debug/haproxy 15       # once per proxy
```

`rhttp_preconnect.py <haproxy>` scripts the server of a `bind rhttp@`: a protocol error, GOAWAY or request in the write of its
SETTINGS, with the frontend's counters. C has counted the connection as the frontend's by then.

`rhttp_reload.py edge|dev <edge> <dev>` reloads one side under load: a handful of 503 is the reference's figure, hundreds are a lost preconnect.

`rhttp_rules.py <ours>` runs Lua and `tcp-request` rules on reversed connections.

`rhttp_threads.py <ours>` compares where the connections of a `bind rhttp@` line are over thread groups and `thread` sets.

`rhttp.py` runs two proxies in each pairing (CC, CO, OC, OO), plain and over TLS, with a relay which cuts and breaks off the
first bytes of the connections `dev` makes. Every line is to equal CC's.

- The retry delay is per `bind` line: to try many failing preconnects quickly, use several lines.
- A server which closes or sends GOAWAY in the same packet as its SETTINGS is one which failed (a second's wait); later, it is
  replaced at once. Which of the two a script gets depends on its timing: repeat before calling it a difference.
- Over one reversed connection most of 100 requests at once get 503, on both sides.
- Scripts with many threads: limit `RLIMIT_DATA`, not `RLIMIT_AS`, which the threads' arenas use up.


## Socket options and listeners of a `bind` line

`scripts/bind_sockets.py <haproxy> <cfg>` shows what the listening and accepted sockets really have (`cc`, `tcp-ss`, ...).
`shards` and thread groups show as the number of sockets per port in `/proc/net/tcp` (state `0A`), as one line each in
`show stat` of a frontend with `option socket-stats` (their `sid`), and listener GUIDs only in `dump stats-file`.
Which threads serve a `bind` line: `http-request return ... hdr t %[thread]` and many connections.
`scripts/bind_layout.py SEED COUNT <reference> <ours>` does it for random `bind` lines over 1 to 3 thread groups and
counts apart what differs only through `id` words.

## HTTP/2 timers against scripted peers (`idle-ping`)

`idle_ping.py cases_h2_shutdown.py` is also the way to see when the GOAWAYs of `shutdown frontend` and of a stop go out: a step
`("cli", "shutdown frontend li")` or `"USR1"` on the time line.

`idle_ping.py CASES` runs a scripted client, server or reversal gateway on a time line against both proxies and diffs
frames with their times, the log, `term_events` and the counters (`cases_idle_ping.py`); `random_idle_ping.py` generates
cases for it, `idle_ping_load.py BINARY` is the load run and `rhttp_elasticity.py BINARY` shows what reversed
connections take from `tune.streams-elasticity`.

- A scripted peer needs `TCP_NODELAY`: otherwise its ACK waits behind TCP's delayed one and a short interval ends the
  connection in both proxies, at random.
- Where two timers end together (`idle-ping` equal to `http-request` or `http-keep-alive`) the reference itself varies.
  Keep them apart, and keep the peer's steps away from the moments a timer ends, before comparing anything.
- A peer must not acknowledge SETTINGS it was not sent; `bind rhttp@` needs `expose-experimental-directives`.

After any change of how much is read or when a buffer counts as full, `scripts/full_buffer.py <ours>`: heads, targets, trailers and chunk lines around 16 kB from both sides. A read with no room waits for ever unless the parser refuses at the same size.

What goes wrong at either end shows in `term_events`, the glitch counts and `h2_*` counters:
`scripts/random_h2_ends.py` combines server answers with their ends (backend) and client
openings with faults (frontend). A case's `reply` gives the server's frames with delays and
`SHUT`, `RESET`, `CLOSE`; `keep_te` keeps `term_events` in the log. Join what is due at once
into one write (whether headers and data arrive in one read shows in the events), and do not
let `until` fall where two timeouts add up.

Recipes for one server behaviour (a case file of your own, `side="back"`):

- `CLOSE` sends no FIN while the peer's own thread still reads that socket: use `SHUT` for a server which closes.
- `SHOW=1` prints the reference alone, whatever `OURS` says.
- A second request on a reused connection needs two clients, one after the other, and a `reply` which answers stream 1
  well; its `srv_abrt`, `eresp` and `req_tot` differ long before anything else does.
- `CurrConns` and `scur` alone differing is chance: `SAME=1` shows it too.
- Whether a `RST_STREAM` reaches the server depends on whether the connection outlives the stream: run a case with
  `http-reuse always` and `never`, with and without `retry-on`, for a status, a failure and a timeout.
- Frames written together, a moment apart and 100 ms apart are three different cases: C parses what one read brought
  before the stream looks, and `%B`, the order of `term_events` and whether a retry is made follow from it.

## `mode haterm` (no server: the frontend answers)

- `scripts/haterm_random.py SEED CASES` runs random URIs, versions and bodies against one reference and one of ours;
  `BOTH=ref` first. What differs between two runs of the reference: the pauses of `?p=`, how two responses share a
  `recv`, and whether a half-close is seen while `?t=` waits (repeat such a case before believing it).
- `scripts/h2frames.py scripts/cases_haterm_h2.py` for HTTP/2; the times are masked there. DATA frame boundaries of
  large bodies differ and are not a finding.

## What a client which still sends sees at the end

`python3 -B scripts/close_unread.py HAPROXY [CASE]` (HTTP, TLS, TCP, `nolinger`) says for each case the answer, its
length and how the connection ends; about 5 minutes. The amounts of large answers which end with a reset vary
between two runs of one binary: compare two runs of C first.
- Latency (median, p99, p99.9 at a fixed rate), CPU, throughput and memory of an idle connection against the reference: `scripts/performance.py REF OURS --out port/performance.jsonl`
  under quiet.sh, with a release build. Required before and after for each change of the hot path; icount.py then says where the instructions are.
  A release of the code from before, beside yours: `git archive $(git merge-base HEAD main) | tar -x -C DIR`, built
  there with `CARGO_TARGET_DIR` set to one of your own to share the libraries. Cargo knows the workspace's crates by
  their place in the workspace, so the second build in that directory says `Finished` in a second and hands out the
  first binary: `touch crates/*/src/lib.rs` before it, and compare the two with `md5sum`.
- Tail latency of HTTP/2, TLS or clear, at a chosen rate and number of streams: `scripts/h2latency.py C=REF base=A new=B`
  under quiet.sh (`--max` first, to choose the rates). Read `all` and `later` apart: a p999 over every request of a
  short run is that of the first second, where the handshakes of all connections are made while requests wait.
- Latency when many connections send at the same instant: `scripts/burst.py C=REF old=A old2=A new=B --proto h1,h1tls,clear,tls
  --conns 1,10,40,200 --threads 1,4` (p50, p99, first and last answer of a burst, CPU a request; `--return` for answers
  without a server). It stops the proxy, writes every connection's requests and lets it go on, so neither handshakes nor a
  load generator's timers decide what arrives together (a proxy which works each step off for all requests has `first`
  close to `last`). `--client-cost` says what the Python client adds itself: 1 ms for 200 HTTP/1 answers, 2 ms over TLS,
  beside the proxy on another CPU, a fifth or less of what a proxy takes. `old` twice gives the spread.
  Believe a `last` or a p99 only at a low load (`uptime`): at load 10 on 4 CPUs one build showed 3 ms for a burst which
  takes 1.2 at load 3, at the same CPU a request. Before reading a gap as order or waiting, set `last` beside connections
  times `cpu`, and count the calls of one burst in a `--strace` (and once with the `trace=` filter taken out, for
  `epoll_ctl`, `futex` and `connect`): in December 2026 both proxies made the same reads, writes and `epoll_wait` calls
  but one look at the kept server connection (HTTP/2 client), and the gap was CPU.
  A late `first` with a normal CPU time is a hop between tasks: C's stream writes to its client itself (`h2_snd_buf`
  calls `h2_send`), and so does ours where the connection has one stream (`Conn::write_now`). Compare a change with what
  it replaces in one `--profile quick` build behind an environment switch (a quick build takes 1.2 to 1.4 times the
  CPU of the shipped one), and see that `icount.py ... h2 ir` does not go up.
  `--strace DIR`, then `scripts/burstorder.py DIR/LABEL.PROTO.strace` shows the reads and
  writes of one burst round by round. Read `cpu` first: a burst's `p50` follows it, and `user`/`sys` say whether it is
  writes or our own work. The turns of `stream/turns.rs` are not what an HTTP/2 burst waits for (switched off, same p50,
  `first` and `last`), and an HTTP/1 burst is worse without them (CPU a request 27 to 36 us, quick build).
  `woken: client` of its line is the first thing to read for CPU time which instructions do not explain (December
  2026, item burst-cost: an answer written by its stream went out between two reads of a server, the client slept 0.1
  to 0.5 times an answer instead of 0.03, and each time cost the proxy 10 to 20 us; `icount.py` with `SIM=yes` showed no
  more cache misses, and `perf` has no hardware counters on this machine). Writes in a run wake their receiver once:
  `stream/turns.rs` puts the heads of responses behind the requests of the turn for that.
  What `stream/turns.rs` does happens only where other connections' tasks run too, so comparison cases with one
  connection never take that path: build once with the `among_others` test of the function taken out, run the case
  files with that binary, and throw it away.
  Temporary environment switches in one `--profile quick` build, each behind a wrapper script named `haproxy`
  (`exec env X=1 binary "$@"`), compare several ideas with one build.
- What one client connection does not show: `H2CONNS=40 BATCH=100 MAXC=9000 icount.py BINARY h2 ir 40000 OUT`. With many
  connections there are many idle server connections and streams under way, and what grows with their number appears:
  compare the dump with one of `h2 CONNS=20 BATCH=100`, function by function. callgrind cannot run our TLS (graviola
  refuses valgrind's CPU), so this is clear HTTP/2.

**HTTP/2 clients which send nothing**: `scripts/h2_silent.py <ref> <ours>` tells when each side closes, by the kind of handshake (TLS, PROXY header, none)
and with `idle-ping`: 20 cases, 15 s.
## Where the memory of a connection goes

1. `DHAT=FILE idle_memory.py target/debug/haproxy h1 500`, then `dhat_live.py FILE 520 500` (`active` and `connect`
   hold 400 and 100: `dhat_live.py FILE 520 400 3`; `idle_memory.py` waits 20 s under valgrind, or half are not yet taken): every block a connection holds,
   with its size and allocating line. The debug build has the lines; its futures are a little larger than a release's.
2. `typesize.py` for what a future holds. An `async fn` keeps its arguments beside the locals it moves them to: where
   every connection holds the future, write `fn -> impl Future { async move }`. Each `at()`, `Sleep` or `Notified` in a
   `select!` takes 96 to 120 bytes, also where its guard is false: one timer for the earliest of several deadlines.

   What makes a future large besides its largest wait, seen with `typesize.py --layout`:
   - A local which lives across two or more waits gets a place of its own that every wait pays for. A wait which few
     requests make goes into a box (`rarely`) with the values it needs moved in and handed back.
   - A local which has been borrowed keeps its place until its scope ends, moved or not: give it a scope, or move it
     into a new one before anything borrows it (`forward`'s request message, `receive_response`'s filtered one).
   - The result of a wait which is matched arm by arm (`let request = read().await; match request { .. }`) stays to
     the end of the block, and waits of the arms pay for it: take the usual case in the match of the call itself and
     give the rest, with the connection, to one boxed `async fn` which ends it (`session::finish`).
   - What a closure has borrowed counts as borrowed: deadlines made of one another before a wait go into a block which
     returns the two values the wait needs.
   - A future which takes another future by value holds it twice as well: `std::pin::pin!` it where it is made and pass the
     pin (`server::open`'s abort and attempt).
   - `if let Err(end) = phase().await { return answer(end).await }` after each of many phases gives each `end` a place of
     its own: let the phases return `Result` with `?` and answer in one function around them (`phases::run`).
   - A call of an `async fn` in a `match` arm or after another is rarely what is left: look at the layout again after
     each step, the largest wait changes.
   - The build for `-Zprint-type-sizes` prints nothing for what incremental compilation reuses: `CARGO_INCREMENTAL=0
     RUSTC_BOOTSTRAP=1`, and keep `RUSTC_BOOTSTRAP=1` on the other dev builds, or every change of it rebuilds the libraries.
   - A local which lives across the waits of more than one `.await` lies in a part of the future which no wait
     overlaps, also when two such locals are never alive at once: a scope alone frees nothing for another loop's
     locals. Two phases of one `async fn` share their room only as two futures awaited in turn, one for the
     head and one for the body, and a local of the later one which is moved out of its argument is there twice: use the
     argument's fields where they are (`handed.lane`).
   - What a rewrite of one future could gain at most, before it is written: replace its body with
     `async move { let _ = (args); Ok(()) }`, in a throwaway build, and compare `typesize.py` and `idle_memory.py active`
     of the kinds which do not reach that body. Three minutes; it showed that a response body polled by hand could
     save 0.2 kB, as the head's future is as large.
3. Under load `arena_chunks.py PID` tells what is held. Slow readers looked like 4.7 kB of parsed data a connection in
   massif and was in truth one buffer a connection, as in C; the difference to C was the future of the request.

- Kinds of `idle_memory.py` for a connection which waits: `h1-new`, `h1-part` (half a head, which holds what a request needs and a read
  buffer), `h1` and `h1-100`. A change for the fresh one must not be measured on it alone.
- `dhat_live.py`'s threshold keeps the system's certificates too (2.3 blocks a connection with 500): take the sites with about one block.
- `typesize.py`: an `async move` block is named `{async block@path:line:column: line:column}`, pass `mod.rs:874`. The output needs the
  crate compiled anew (`touch` its lib.rs), more than two minutes: run it in the background. A local which lives across an `.await`
  and can be asked for again (a proxy's timeouts, references into the connection) costs as much as one which cannot.
- `icount.py sum A N diff B` needs symbols: keep an unstripped copy of the build from before as well. A change in `h1` alone moves `h2`
  by some hundred instructions, by what the compiler inlines.
- Behaviour of idle connections: `softstop_clients.py REF OURS` (compare-master-worker; only its `spread` cases may differ)
  and `softstop_waiting.py` beside it.

## The memory of a request which waits for its response

- The figure: `scripts/retry_memory.py BINARY 1000 none-get` (also `none-filter-get`, `none-tls-get`, `none-buffer-get`);
  reference and builds side by side, 2 to 13 s. Given up requests: `scripts/waiting_leave.py BINARY 22000` (8
  minutes: in the background, not under `side.py`, which stops it after two).
- The blocks of one: `DHAT=FILE idle_memory.py BINARY active 1000` on a `quick` build with
  `CARGO_PROFILE_QUICK_DEBUG=line-tables-only`, then `dhat_live.py FILE 1020 900 12`. The largest is the box of
  `serve_request`: `Stream`, then `forward`, which is the two phases (`send_request`, `receive_response`).
- Its size: `typesize.py SIZES 'session/mod.rs:<line>'`, `'forward.rs:<line>=<size>'` and down. A wait which is not
  the one the request stands in costs as much: look at every `Suspend` near the largest (`--layout`).
- What made it large and was not in the code being read: a wait whose rare arm is larger than the usual one (an
  HTTP/2 server's inside `Source::fill_before`), an `async` block around a wait which keeps its limits beside it,
  and a value of a rare branch made outside the branch's box. So did two awaits of one pinned future (`left`
  polled once, then awaited): what spans two waits has a place beside all of them, so give it one `poll_fn`.

## How a server's connection ends

`python3 -B .claude/skills/compare-http-exchanges/scripts/server_ends.py [name-part...]` runs each kind of end
(timeouts, aborts, responses, tunnels, mode tcp, kept connections, CLI, failed handshakes) against HTTP/1, TLS and
HTTP/2 servers, without and with `option nolinger`, and prints what each server connection saw: `fin`, `fin+rst`,
`reset`, `close_notify`, frames, bytes, and the log with `term_events`. `OPTS=1 SERVERS=tls SHOW=1` narrows. A server
learns of a reset behind a FIN only by `SO_ERROR` (`poll` for `POLLERR`), which `recv` does not tell. The reference
differs from itself in about one case of a hundred (run it with `OURS=` the reference): compare a case alone before
believing it. `NOLINGER=1` puts the option on `reuseload.py` and `cases_timeline_random.py`.

`scripts/large_config.py servers 5000 REF OURS` (or `map 300000`): time of `-c`, time to be ready, memory and idle CPU with a large configuration.

`performance.py`: its p99 at 16,000 requests is the 160 slowest, as many as the first requests of 40 connections with four streams, and three rounds of it spread by a factor of
four, for the reference against itself too. A factor in the tail is a finding only after ten rounds with the reference twice (30 December, HTTP/2 over TLS: 1.3 to 3.4 in three runs, 4.7 against 4.9 and 4.9 ms in ten rounds).
`scripts/large_other.py certs|table|cache|frontends|reload|stats REF OURS` measures the other large sizes, one at a time.
`scripts/stall.py servers|table|sessions|maps|expiry|certs|commit|backends|resolvers|env|errors|cache|peers|events REF OURS` gives the longest wait of a client of a one thread
proxy while each long command runs (large_other.py's probe opens a connection a request and reads in the same
process, so its figure holds the reader's own pauses too). `CERTS=DIR` keeps the certificates of `certs` and `commit`
for the next run; `idle` is 2 to 5 ms on a shared machine, so read no difference below that. Callgrind with
`--instr-atstart=no` and `callgrind_control -i on|off` around one command counts that command alone; take the binary from
`target/quick` unstripped, which has the names. Callgrind of a command: ours changes its root as root, so put
`chroot /` in `global`, and dump with `callgrind_control -d <pid>` while it runs; the file written at exit is empty.
To account for memory: dhat of a quick build with `CARGO_PROFILE_QUICK_DEBUG=line-tables-only` (global `chroot /`, end it
with SIGTERM), 2000 servers or backends and not 5000 (20 s), summed by the hap frames of each allocation; take apart
backends without servers, one backend of many, with and without `check`. A vector's growth counts its spare room, so
`typesize.py` gives a struct's size. A type which looks small can be large (`Slots` was 1300 bytes, in every name).
Callgrind of a whole start is ended by the watchdog after the parse, which it shows all the same.

## An answer the proxy makes itself: cache hit, `http-request return`, stats page

`SCENARIO=cache|return|stats saturate.py` and `icount.py BINARY cache|ret|stats ir`. Only a build of `scripts/release/build.sh`
(with the profile) tells a gap in time: a plain release build took 16 us for a hit where that took 10 and C 9. The cache of `icount.py cache` needs an
origin which says how long its answer is fresh, which it starts from the reference: with the usual origin nothing was stored
and the figure was that of a forward, which only `connect_server` in C's functions gave away. Read CPU time with the
instructions: 44,000 against 37,000 a hit was 22 against 10 us. In `perf record` the samples of `_raw_spin_unlock_irqrestore`
(a third of ours, a fifth of C's) are the wake-up of the load generator under `sendto` (`RECORD_ARGS=-g`, then `perf report -S
_raw_spin_unlock_irqrestore -G`): a proxy which is slower finds its client asleep more often and pays for each wake-up, so a
saving of instructions counts more than once, and a gap in CPU time is larger than the gap in work. A `quick` build with
`CARGO_INCREMENTAL=1` rebuilds in 4 minutes instead of 13 on a loaded machine and executes some 4% more instructions than one
without: count both sides with the same kind.

What was looked at and is no cause of system time (item hit-time): C's `sendmsg` of one piece with `MSG_DONTWAIT` and our
`sendto` on a nonblocking socket take the same bytes, make the same segments (`TCP_INFO` of the client, 1 of each per
request) and set the same options. A hit's own work which only a filter costs: `icount.py sum OUT N calls
'filters::'`, about 4.5k instructions for the cache's chain of one filter (C 1k): some six allocations and their frees, and a
dozen callbacks of some 200 each. `h1mixed.py` takes `SMALL=return` for small requests which the proxy answers itself.

Leave `TMPDIR` alone for VTC runs (`vtc.py`): below a long path, as the scratchpad's, every test fails with `'stats socket' :
socket path ... too long`.

## A large body: count a frame, not a request

`SIZE=1m TLS=1 counts.py ...` counts for a download; C does one read and one write a frame of 16 kB in one wake-up of the
server's connection, so a second task polled for each frame shows as polls a request of twice the frames. `scripts/h2mixed.py`
times light requests beside heavy downloads: a change which spares turns of the queue must be measured by it, since each turn
less is a light request which waits longer. What a stream writes itself (`Conn::write_now`) spares the connection's task.

## How often things run: `scripts/counts.py`

`counts.py BINARY h1|h2|h3 CONNS [N]`: per request, system calls and those which failed (strace), C's tasks and tasklets
(`show activity`, `show profiling tasks`), ours from callgrind (polls by task, wakes by waker, timers made, reset and
dropped, clock reads). The figures of 30 December 2026 (item task-runs), per request, one and forty connections,
HTTP/1 origin:

| | h1 C | h1 ours | h2 C | h2 ours | h3 C | h3 ours |
|---|---|---|---|---|---|---|
| tasks run, 1 conn | 6.0 | 3.0 | 8.0 | 5.0 | 8.0 | 6.1 |
| tasks run, 40 | 6.0 | 4.7 | 8.0 | 4.7 | 8.0 | 5.6 |
| wakes, 1 / 40 | | 4.7 / 8.4 | | 7.0 / 7.0 | | 9.3 / 10.4 |
| timers made or reset, 1 / 40 | moved in the task | 1.35 / 1.34 | | 1.0 / 0.65 | | 1.4 / 2.7 |
| epoll_wait, 1 / 40 | 2.0 / 0.06 | 2.0 / 0.08 | 3.0 / 0.11 | 2.0 / 0.08 | 3.0 / 0.23 | 2.8 / 0.13 |
| reads with EAGAIN, 1 / 40 | 0 / 0 | 0 / 0 | 0 / 0 | 1.0 / 1.0 | 2.0 / 3.0 | 2.0 / 2.0 |
| clock reads, 1 / 40 | | 16 / 8 | | 24 / 12 | | 20 / 7 |

Ours runs less often than C for all three protocols; a gap in CPU time is in what a run costs, not in their number.
The one failed read of HTTP/2 is the look at a kept server connection ahead of its use (`Demand::unlooked`, on purpose).
Timers are not worth an item: with the deadlines of the idle wait and of each read taken out altogether (quick builds,
`saturate.py 8`, HTTP/1, 40 connections) a request took 26.6 us, the same build with them 26.7 and 27.1, C 17.8. Before
saving anything of this kind, bound it that way: the thing left out behind a variable, one build, two runs of it beside
the unchanged one.


## The first piece of an upload

`scripts/first_sends.py HAPROXY never|always` prints what the proxy reads and sends for the first piece of an upload;
`scripts/first_retry.py HAPROXY` says which uploads go again under `retry-on`, which must not change with it (what is read
on while connecting comes behind the choice to keep a copy). `scripts/down_sends.py HAPROXY` gives the sends of chunked
responses: what is left of a chunk which came with the head goes by itself.

## An integration test of `crates/haproxy` which fails now and then

`scripts/repeat_bin.py 400 12 <test binary>` runs it many times side by side. Such a test takes its addresses and limits
from `tests/common`. A client which is reset although its proxy logged nothing reached a listening socket of the test
itself, which a child of another test's `spawn` held until its `exec()`: `common` holds one lock over both.

## A client which leaves while something waits

- `client.shutdown(SHUT_WR)` right behind the request is a race in C too: whether the response goes depends on how long
  the proxy takes to have it. Measure it over gaps from 0 to 16 ms against both (connect, send, busy-wait the gap, shut,
  read) before calling a difference in the rate a behaviour: ours is often the faster one and answers before the end is
  there. Only what differs at a gap of 0 with one connection at a time is about what looks at the client's end.
- A Lua action which waits (`core.msleep`) while the client closes, resets or half-closes is cut off, and C goes on with
  the rules behind it (`hlua_action`, `err_yield`): vary the rule behind (return, deny, redirect, tarpit, reject, none)
  and read the counters of `timeline.py` with `STAT=1`, not only the log line.
- `strace -f` on a haproxy started through a wrapper script leaves the proxy running when the harness kills `strace`, and
  with it the pipe of the command: find it by the config path (`pgrep -f`) and kill that pid.
- Ours makes the first read of a connection without asking the poller: a second read in the same turn reports nothing
  waiting although more is there. Cases whose head fills the read buffer show it in what a data filter is handed.

## CPU which the instruction count does not show

Before taking an instruction gap from an earlier report, count it again on a shipped build beside the reference: `icount.py`
works on shipped binaries (they have symbols), and the gap of "half as many again" in the stream engine was one of builds
without the profile (2 January 2027: a kept request 34.7k and 40.2k, HTTP/2 43.2k and 44.9k, ours first). Where CPU still
differs, look at the samples of the load which shows it (`STREAMS=64 CONNS=1 N=200000 RECORD=DIR saturate.py`, then
`perf report -i DIR/NAME-1.data --no-children --sort dso,sym`). A walk over a list costs far more than its instructions
say: looking through 64 idle server connections was 1.1k instructions and a tenth of the samples. `icount.py` sends a batch
and waits for it; for continuous streams run `h2load` by hand against the proxy under callgrind, with
`VALGRIND_OPTS=--cache-sim=yes` for the instruction cache (`I1mr`: 1.9k a request against C's 0.6k).

What is inlined has no symbol of its own: a tree's look-ups show under the functions which call them.
`sample_chains.py DIR/NAME-1.data BINARY 'collections/btree'` on a `quick` build with line tables gives the share of
every chain which passes a pattern (HTTP/2, 64 streams on both sides: the trees of the streams were 3% of all samples).
`h2churn.py mem BINARY...` gives the memory of a connection with 0, 1, 8 and 100 waiting streams, and
`h2churn.py reset 15 SEED BINARY...` opens and resets streams in any order and prints memory and descriptors.

When an HTTP/2 client's end counts: C takes it in once the demultiplexer has stopped for want of input
(`H2_CF_END_REACHED`), so cases with frames left over belong to anything which touches the end of a connection: several
requests and `SHUT_WR` in one piece with `tune.h2.fe.max-frames-at-once 1`, and `tune.h2.fe.max-concurrent-streams 1` with
`HEADERS RST HEADERS RST HEADERS` (`crates/haproxy/tests/h2_end_reached.rs`). The reference reads an end which comes with
the last bytes together with them (the poller says both), ours on the next read: compare with the end in the same write
and behind a pause. Which streams of the first turns got to connect before they were told varies with scheduling.
Descriptors after `h2churn.py reset` need waiting for: poll `/proc/PID/fd` after the clients have gone, for both. With
`STREAMS=1000` the origin in Python is the limit (listen queue, a thread a connection), so one run says little: both take
from 3 to 40 s.

How often a stream's task runs for a request needs no tracing: `%[cpu_calls]` in both `log-format` strings (2, 2, 3 and 2
for GET, POST in one write, POST in two and HTTP/2, ours as C's).

## The idle pools with many keys

- `scripts/manykeys.py BINARY KEYS THREADS REQUESTS [h2]` is what a look-up by key costs: `pool-conn-name path`, all
  connections made at once and kept, then random keys on four client connections. January 2027, 9,000 keys, before the
  index: a walk over the thread's list took 70 us a request at one thread and 140 at four.
- Keeping thousands of connections takes: all in use at once (an origin which holds the marked requests, clients as
  streams of one HTTP/2 connection with `tune.h2.fe.max-concurrent-streams` raised), so that the server's estimate of
  those needed is that high, and `tune.pool-high-fd-ratio 100`, else none is kept above a quarter of the descriptors.
- Instructions of a request with many keys: callgrind on a shipped build, totals of two runs of different length, the
  difference divided by the difference in requests. The config needs `chroot /` and a low `maxconn`
  (`GLOBAL='chroot /' MAXC=500`), else neither proxy can write the output file; `callgrind_control` hangs on a proxy
  which is asleep. Wrap the binary in a script which execs `valgrind --tool=callgrind`.
- `ATTACH="strace -c -f -o FILE"` on `manykeys.py` counts the system calls of the load alone, `PIN=1` pins the
  processes. A shipped build from before a merged item measures the code before it: 14 key comparisons a request
  showed that an item's "unexplained" 10 us belonged to a build which was no longer `main` (2 January 2027).
- `scripts/reuse_random.py SEED N [OURS]`: random requests of several keys over `pool-max-conn`, `pool-low-conn` and the
  purge; `OURS` = the reference shows what is timing. `scripts/keys_churn.py BINARY SECONDS [h2]`: descriptors and memory
  while clients and servers leave at random moments.
- `cases_timeline_idle.py` is for `timeline.py`. A purge delay must not end when a request does, or which comes first is
  chance in both proxies: the purge timer starts when the first connection is put away.
- Memory (`rss` of `manykeys.py`, `keys_churn.py`) compares only builds of one kind: with the same code a stripped
  debug build began 8 MB above a shipped one, which looks like growth of the change. Give both sides a shipped build,
  or read growth within a run.
