---
name: compare-cli
description: Send the same commands to the stats sockets of the reference haproxy and ours, after the same traffic, and diff the answers, the statistics and what each says on standard error. Use for every item that adds or changes a CLI command, a counter behind show stat or show info, or anything a command changes at run time.
---

# Comparing the command line interface

```sh
cargo build && python3 -B .claude/skills/compare-cli/scripts/cli_compare.py <reference dir> target/debug/haproxy [-k group] [-v]
```

Run it from the worktree. It takes about two minutes; `-k servers` runs one group in seconds.

## Asking first

`scripts/ask.py <config> <haproxy> [<haproxy>...] -- <command>...` starts each binary with a configuration of yours
and prints what each command gets (`{dir}` is a scratch copy of the config's directory; admin socket `{dir}/s.sock`).
Use it to learn what C does before writing code. Build from inside the worktree: `cargo --manifest-path` from
elsewhere takes the default toolchain, not the project's, and builds everything again.

## Types of typed and JSON output

`scripts/field_types.py <haproxy>` prints name, tags and type of every field, values left out; diff two binaries.
A type or tag of C's can depend on `float` (`mkf_u32(0, ..)` against `mkf_flt(FN_RATE, ..)`).

## Commands nobody knows

`scripts/help_random.py <reference haproxy> target/debug/haproxy <seed> 800` compares what both propose for unknown and
incomplete lines. Ties go to the command C registers first (`cli/order.rs`); a new command of C's goes into that list
where C has it. To read C's list, attach gdb to the reference and walk `cli_keywords.list` (`struct cli_kw_list`,
`kw[].str_kw`).

Commands which C's `atoi()` or `#id` lets reach `GLOBAL` (`disable frontend #x`) pause the stats socket you ask on:
keep one connection open with `prompt`, or the next command waits forever.

## Bytes in names and arguments

`scripts/bytes_random.py <reference haproxy> target/debug/haproxy <seed> 1000` for whatever puts a name or an argument into a
message. Which names can hold such bytes: C refuses them in the names of proxies, servers, peers, resolvers, rings and ACLs,
so only cache names, `bind .. name`, FQDNs, file paths, Lua names, header values and command arguments reach a message with
them. Show them with `od -c`; a terminal prints U+FFFD for both sides. A Lua fetch registered by `lua-load` is in no
`txn.f`, and configuration cannot name one which is not of identifier characters.

## Counters after traffic

`scripts/counters.py <reference haproxy> target/debug/haproxy [kind...] [-a]` runs one sort of traffic (HTTP/1,
HTTP/2, TLS, compression, cache, queue, idle connections, TCP, errors, FastCGI, contstats, checks) through both and
prints each value of `show stat typed` and `show info typed` which differs, with connections still open (`held`) and
after they are gone. A column nobody feeds shows at once; add a kind for a new one.

What differs for a reason:

- `TotalBytesOut`: the versions in `show info` have other lengths, and the two TLS libraries send other handshakes.
- `h1_bytes_in` and `h1_bytes_out` with bodies beyond a buffer: C counts what its zero-copy forwarding passes twice.
  With `tune.disable-fast-forward` in the reference's configuration they match.
- `smax` on a loaded machine: C may accept the next connection before it has let go of the last one.
- `option contstats` is read with connections held open; without it bytes are counted when a stream ends. A running
  stream is counted only when C's stream is woken, which data alone does not do: `scripts/contstats.py` shows when.
  Expect steps of five seconds, and earlier ones at timeouts set before (`timeout connect`), not one per piece.

`scripts/h1bytes.py <reference> <ours> [global line]` compares `h1_bytes_in/out` per body size and framing: C
counts twice what it forwards without the stream (`stream/count.rs`, `Forwarding`), so the columns depend on
`tune.disable-fast-forward`, the zero-copy settings, filters and how the reads fall.

Which of C's several increments made a number: run the reference under `gdb -batch -x bp.gdb --args` with a
breakpoint per line which increments it (`break stream.c:2460`, `commands`, `echo at-2460\n`, `continue`, `end`)
and give the wrapper to the comparison as `REF`. Print only a marker: a local is often optimised out, and the
error ends the script of commands.

## The statistics page

`scripts/stats_page.py <reference haproxy> target/debug/haproxy <config> [-r traffic.sh] "/stats" "-u a:b /stats;csv"`
starts both, runs the traffic script once for each and diffs the pages. What to know:

- The reference's `-D` closes standard error, ours may not: run both in the foreground to compare their logs.
- `stats auth` and the page's own `http-request` rules answer with `server` `<STATS>` in the logs, also when they refuse.
- A form larger than a buffer less the request's head is answered `;st=EXCD`; find such limits by bisecting the size
  against the reference, a second or two each.
- What differs for a reason: rates, counters of requests under way (listeners count at the end of a stream here), the
  order `leastconn` picks servers in, and the columns of `show-modules`, most of which nothing counts yet.

`scripts/small_buffers.py <reference haproxy> <ours>` compares the page, CSV, typed, JSON and `show stat`/`info` on
the socket under small `tune.bufsize` (`random SEED COUNT` for sizes and configurations by chance). What C leaves out
depends on the length of every number, pids and `idle = N %` included: a case which differs once is run again.

## show errors

`scripts/show_errors.py <reference haproxy> target/debug/haproxy [name...]` sends broken requests and answers
through both and diffs `show errors`. What C does:

- A header name a FastCGI application or a lenient option lets pass is not recorded from FastCGI: its mux has no
  lenient capture. Flags of connection and stream are C's internal bits and depend on how far each side had come.
- Chunk data which C forwards without looking at it is not in the capture of a later error; set
  `tune.disable-fast-forward` to compare those.
- Health checks capture too, into the backend: over HTTP/1 as frontend `CHECKS-FE`, over FastCGI as `<NONE>`.

## Adding cases

`CASES` maps a group to steps; each group runs in a fresh process of each binary.

- `cli("cmd\n", "op", columns="pxname,status")`: one connection to the admin, operator (`op`) or user (`usr`)
  socket, half-closed after sending. A list of strings is sent in pieces. `columns=` cuts `show stat` CSV to
  what the step is about, `keep=` keeps the lines a regular expression matches (`show info`).
- `("http", "fe", [requests])`: traffic, for counters and server states.
- `keep("a")`: a request on a connection held over the steps: status, `connection:`, server, and whether it
  stays open. For what a change does to connections already there.
- `("said",)`: the warnings and alerts since the last one (state changes print there).

A new command needs nothing for `help`: the reference's lists are cut to the commands ours has. Suggestions for
an unknown command are chosen among all commands, so only their frame is compared while ours lacks some.

Mask only what depends on the moment (`VOLATILE_INFO`, `VOLATILE_COLUMNS`). A column that nobody feeds yet is in
the mask with a comment; take it out when you feed it.

The group `tcp` has its own configuration (`TCP_CONFIG`): one `listen` per way a `mode tcp` connection can end, driven
with `raw(port, bytes, pause, "shut"|"reset")`. It is where to add a counter a stream of either mode feeds on refusal or
failure. Rows of `show stat` which differ are printed column by column (`-v` for all). Put a pause before a `"reset"`,
and send nothing after `silent-drop`: both ends race otherwise, in the reference too.

## Maps and ACLs

The groups `maps*` have their own configuration (`MAPS_CONFIG`, files written from `MAPS_FILES`): `-k maps`.
`byref(listing, n, command)` names the n-th entry of a listing by its `#0x...`, `get(path)` shows what the rules
look up. `scripts/maps_random.py <reference dir> <ours> [seed [seconds]]` does random commands and requests until
an answer differs (`HISTORY=300` prints the whole sequence); run several seeds side by side. `DUPLICATES=1` draws
from a few keys only, so that entries of one key pile up.

`scripts/pattern_cache.py <reference haproxy> <ours> [seed [seconds]]` asks the same few values again and again around
  random changes of one map and one ACL file, through every method whose results C keeps. `maps_random.py`
  asks too many different values to reach the cache.
- `scripts/maps_measure.py <reference haproxy> <our release haproxy> [mem start lookup replace hold]` gives bytes per
entry, start time, lookups per second and what replacing and clearing large maps costs. Give it two builds of ours to
compare before and after. What to know:

- C keeps the last 10,000 answers of a list match (`end`, `sub`, `dir`, `dom`, `reg`, long `str`; per value, per
  thread, `tune.pattern.cache-size`): a benchmark which repeats a value, or has two lookup rules in a request,
  measures the cache.
- A payload beyond `tune.cli.max-payload-size` ends the connection while it is still being sent.
- A map which only `set-map` or `del-map` rules name is not in the list of `show map`.
- Memory: many vectors of one size that shrink in place leave holes which the next one does not fit; RSS then grows
  with every entry ever added. Count it with entries added and removed for 30 s, some staying, not with a load alone.

## Counters from a `stats-file`

To compare what every counter column is fed from, run the same traffic on both and diff `dump stats-file` column by
column. To compare the loader, give both a file with a different number in every column (a counter which goes to
another place shows), then diff `show stat typed` and `dump stats-file`. What moves with time: rates (a loaded rate
decays over the second after the start, so compare within a tenth), `lastsess` and `lastchg` (by one, and a huge
loaded value wraps round at the next second). Bind `unix@{dir}/...` lines, then many pairs can run side by side.

## Stick tables

An entry noted by `stick store-request` is counted (`used`, `table_cnt`) from the request on, before it is listed, and a
full table evicts for it then. Which entries a full table drops is a random bucket's choice: compare two runs of the
reference before looking for a fault. The sandbox has no IPv6 sockets.

`scripts/tables_random.py <reference haproxy> target/debug/haproxy <seed> 60` does random `show`, `set` and `clear
table` with keys, filters and `ptr` over tables of every key type, about 4,000 commands a second.

- What `show table <t> key` answers depends on how long the line is: above `tune.bufsize` less the head, the whole
  table follows. Long keys need `tune.bufsize 1024` to reach that.
- A full table drops entries from a random bucket, so `used` differs after eviction: give random tests room.
- `use=` counts every holder: trackers, shared bandwidth limits and a dump which has come to the entry.

## Certificates

The groups `ssl *` (`-k ssl`) are in `scripts/ssl_cases.py`, with a configuration and keys made for each run; a payload
takes a file with `{f:name}`. `scripts/ssl_fuzz.py <reference dir> <ours> [seed [seconds]]` damages the payloads of
`set ssl cert`, `ca-file` and `crl-file`; expected are keys rustls refuses at the commit and the finer reasons of the
PEM, key and DER readers, which compare-certificates covers at `-c`. `scripts/ssl_load.py` replaces certificates under
handshakes. `scripts/ssl_refusals.py <reference> <ours>` has two refusals that need their own set up: the certificate
lock held by a long commit, and a name longer than a buffer. What handshakes, resumption and connections to servers see after a commit needs `openssl s_client
-sess_out/-sess_in` and a server of your own next to `ask.py`; no script of the skill does that.

- The answer of a commit has the warnings of its contexts, without `[WARNING] (pid)`. Whether standard error has
  `CLI : ` in front of those of `add ssl crt-list` depends on the thread.
- A certificate under no name (`!*.x` only) gets no context, and a CA file's commit does not count it.
- Keep `server ... sni str(name)` in a test of TLS to servers: `sni-auto` otherwise verifies against the Host header.

## Under traffic

`python3 -B .claude/skills/compare-cli/scripts/load.py target/debug/haproxy` changes states under 24 clients,
then leaves clients that do not read. Its header says what to expect. `maps_load.py <haproxy>` replaces a map of
100000 lines under lookups (the reference runs under it too, for the factor). Its default
method, `str`, never reaches a cache of results: `maps_load.py <haproxy> 4 sub` (or `end`, `reg`, `beg`) does.

Two haproxy processes on the same TCP port both start (`SO_REUSEPORT`) and share its connections: give the
reference and ours a port each when both run at once, or their side effects end up in one another.

## What the reference does that is easy to get wrong

- A command line that ends in `\r\n` has one more, empty command: the `\r` becomes a second end.
- Rows of CSV and typed `show stat` are built in a buffer of `tune.bufsize`; with `desc typed` they are cut,
  and where depends on every value before. Compare those with `tune.bufsize 65536`, as the script does.
- `set server ... addr` takes effect later in C: a second change on the same line still sees the old address.
  Use a connection per change.
- State changes are two flags, applied one at a time, and each says its own line: read `said` after each.
- Predefined ACLs add to `PatternsAdded`.
- A proxy stopped by `shutdown frontend` leaves idle connections open and closes each with its next answer;
  a paused one keeps them.

## Adding a command

One `Command::new(&["show", "thing"], "<usage as in C, padded as in C>", handler)` in the `COMMANDS` table of a
module of `crates/hap-proxy/src/cli/`; a new module is one line in `command::TABLES`. Copy the usage string from
C's `cli_kw_list`: `help` sorts and prints it as it is. A handler returns `Reply`; `client.require(level)?`
is `cli_has_level`, `?` on `Err(error(...))` is `return cli_err(...)`.

## Commands which add and remove things

- What the reference answers and logs for one command can depend on what ran before it on the same thread. One
  command on a freshly started process shows what the command itself says. To compare sequences, and what each
  writes to standard error, run both with `nbthread 1`: which thread said what is then no longer chance.
- Random sequences of commands (add, delete, rename, purge, set, wait) against both processes, stopping each pair at
  its first different answer and then dropping commands from the history while it still differs, find what tables of
  cases do not: the order of keywords on a server line, and what one command leaves to the next.
  `scripts/cmd_random.py <reference> target/debug/haproxy <seed> 60` does it, about 8,000 commands a minute.
- `help` in `cli_compare.py` is cut to the commands our `expert-mode on;help` lists: a line which differs only there
  usually means that we list a command twice.
- Load it: keep-alive clients on several threads while other connections add, rename, disable, delete and purge
  servers and add, publish and delete backends, one server staying, so that no request may fail. Print every first
  line the CLI answered with its count: a warning the reference does not give, or a command which never succeeded,
  shows there and nowhere else.
- `scripts/churn.py <haproxy> 30000 [srv|be] ["check"|"ssl verify none"]` adds and removes one after the other and
  prints memory and time per cycle: what grows with everything ever removed shows there, not in a load test.
  Look for `0..len()`, `.iter()` and `skip` over `Slots` when the time grows; `live()` and `live_from()` pass what
  was removed. `valgrind --tool=callgrind --instr-atstart=no` with `callgrind_control -i on` after the churn names
  the walk.
- When one of our admin sockets stops answering, `gdb -p <pid> -batch -ex 'thread apply all bt'` names the line;
  the debug build keeps them.

## Streams and their listing

- A C stream exists once a request head is complete (HTTP) or with the connection (TCP): an idle or half-sent
  HTTP connection is not in `show sess`. The command's own connection is.
- The ids are addresses, so compare the fields: `ask.py` with error forms, or a script which extracts them.
- `python3 scripts/shutdown_phases.py <binary> <dir>` runs `shutdown session` in each phase of a stream; diff the two
  outputs. The sandbox answers connects to 10.255.255.1 itself, so its `connecting` case shows nothing.
- Without `log` settings which need it, C does not keep the request line, and `show-uri` prints no `uri=`.
- A reference started through a wrapper such as `strace` survives killing the wrapper: end it by its process id.

A standing tunnel of every kind, C beside ours in one call (about 20 seconds a state), and with `--what log` what its
bytes become in the log and in `show stat`:

    python3 -B .claude/skills/compare-cli/scripts/sess_tunnels.py target/debug/haproxy [--kinds ...] [--states ...]

What C itself does not show the same twice: `RCV_ONCE` and `POLL_IN` of an idle tunnel with TLS or splicing,
`o=`/`p=`, `.obuf` and the events of a blocked one. Run a kind again on the build from before first. There is no
kind for a WebSocket over HTTP/3: C's `h3.c` has no extended `CONNECT`.

A channel flag, an ended side or a filter is derived from the sockets and the configuration when asked
(`cli/sessions/live.rs`), so a new row needs no note on the path of the bytes.

Mask no short hex numbers: flags are the point. What C shows of the channels and of `sd.kop` goes by how its last reads
went. Bytes which no socket counts (TLS, HTTP/2, a `101`'s tunnel) come from `Kill::passed`, which the stream's task
stores into: a new path which moves a tunnel's bytes has to store there too.

## `show fd` of connections

`scripts/show_fd.py <reference haproxy> target/debug/haproxy [case...]` holds one sort of connection per case (client
connections before, between and after requests, handshakes, PROXY headers, idle connections to HTTP/1, TLS, HTTP/2 and
FastCGI servers) and diffs the lines of the connections. Run it also with `BINDOPT="accept-proxy ssl crt <pem>"`
and the `pp*` cases, for what a PROXY header leaves while the TLS handshake waits.

## The dumps of the engine

`show fd`, `show activity`, `show threads`, `show tasks`, `show pools` and `show dev` differ in their contents by
design (no descriptor table, tasks or pools here); only their refusals and line layout are compared (`-k engine`).
Look at both with `ask.py`, masking pointers: `sed 's/0x[0-9a-f]\{6,\}/P/g'`. C's idle server connections and
poller pipes are in its `show fd` and not in ours. `show sess` lists no idle HTTP connection in either, `show fd`
lists it in both.

One VTC by hand, much faster than `port.py check`:
`HAPROXY_PROGRAM=$PWD/target/debug/haproxy <vtest> -Dhaproxy_version=<x.y> <file.vtc>`.

## The Prometheus exporter

It reads the same counters as `show stat` and `show info`, so a value which differs is first looked for there.
`scripts/promex_compare.py <ref port> <our port> <seed> 1500` compares random query strings on two running
processes. Run `vtest` by hand on its VTC with `-b 8M`: the answer overflows the default log buffer and vtest aborts.

## Counters and answers of Lua verdicts

`scripts/lua_verdicts.py <reference haproxy> <ours>` returns every `act.*` value, an error and a failing service
from every rule set, and diffs status, connection end and counters. It is also the cheapest way to see what a rule
verdict counts at all. `show stat` of a stream which is still there lacks what is counted at its end, so look at
`show sess` before reading a counter as wrong.

## debug dev

`scripts/debug_deaths.py <reference haproxy> <ours>` runs each command which ends or blocks the process in a process of
its own. What to know:

- `ABORT_NOW()` and a fatal `BUG_ON()` end in `SIGILL`, a panic in `SIGABRT`.
- The watchdog counts the CPU time of the thread: under load warnings are fewer than the wall time says.
- A process started as root has changed its root directory (`no-auto-chroot` keeps it): nothing in `/proc` or `/dev`
  can be opened at run time. Test what a command reads with the default, as the reference does.
- `debug counters all` lists every `BUG_ON` of C; only the sites of the `debug dev` commands exist here.

## The watchdog

To block a thread on purpose (`crates/hap-proxy/src/watchdog`):

- `echo "expert-mode on; debug dev loop 3000" | socat -t 8 - <socket>`: without `-t` socat leaves after half a second
  and the script kills the process before its end. `loop N warn` only warns, `delay N` sleeps and is not warned of.
- From Lua use a sample fetch, which cannot yield: an action, service or task yields every `tune.lua.forced-yield`
  instructions and is never warned of. `tune.lua.burst-timeout 0` lets a fetch run to the panic (the default ends it
  at one second). `os.clock()` is the time of the whole process, so use `nbthread 1` when its length matters.
- A task longer than `warn-blocked-traffic-after` but under twice that is warned of only if it spans two ticks, so
  compare how many of many requests are, not whether one is.
- `grep -a`: the reference's dump holds bytes which are no text.

## Call traces

`show threads`, the warnings of a blocked thread and a panic print the calls of each thread which is not waiting
(C: `ha_dump_backtrace`, ours `crates/hap-net/src/stack` and `watchdog/report.rs`). Names and addresses differ by
design; compare the lines around them. To see them: `debug dev loop 500`, `debug dev panic`, a fetch which never
returns with `tune.lua.burst-timeout 0` (C adds the Lua traceback, at a panic only), a task which never returns
with `tune.lua.forced-yield 2000000000` (ours has no Lua traceback then: the script is asked at its next count). A
stripped copy of the reference still has names (MINIDEBUG); ours then says `main+0x...`.
`scripts/dumps_load.py <haproxy> [dumps] [panics] [seed]` dumps thousands of times under load and ends processes;
run it after any change to the walk, the signal handler or what the handler's thread may be doing. A script which
starts haproxy and is piped into `head` kills it with the pipe, and whatever the process was to say later is lost.

## Answers of one line leave together

The reference holds what the commands of a line have answered until the line is done, a command has to wait, or its
buffer is three quarters full. A command which ends the process therefore takes what was not sent along: compare
`echo a;debug dev exit` with `help;debug dev exit`.

## Profiling a check of a large file

`CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release`, then `valgrind --tool=callgrind <haproxy> -c -f ...` and
`callgrind_annotate [--inclusive=yes]`. The release build takes six to eight minutes on a shared machine: start it in the
background. Instruction counts hide cache misses, so also time the run (`os.wait4` gives CPU time and peak RSS).

## Counters in a `shm-stats-file`

- `scripts/shm_interop.py TAG A B` runs two processes on one file, each the reference (`r`) or ours (`o`).
  `scripts/shm_dump.py FILE` prints the file, so `-c` of the same configuration on both sides can be compared byte for byte.
- Any configuration with the keyword writes the file, also at `-c`: every side and run gets a fresh path of its own.
- A file of the wrong version is still added to, and `-c` without a `bind` line leaves its slot taken.
- A second reference process starts its servers' round robin at random: make all but one `backup` before comparing per server.


## `Tasks` of `show info`

`scripts/tasks.py HAPROXY [NAME...]` prints `Tasks` and `Run_queue` for some fifty configurations and twenty sorts of
held connections; run it for both with `side.py` and compare (ours counts them in `cli/stats/tasks.rs`). Which line
of C made a task: `gdb -batch` with `break include/haproxy/task.h:728` (the count in `task_new_on`), `bt 3` and
`continue` as its commands, and `run`; an empty configuration with one thread already has 80, 64 of them one per
bucket of the stick tables. The master answers `show info` only behind `mcli-debug-mode on;`.

## Streams held in one state: `show sess`

`scripts/sessions.py REF OURS [resp upload body slowread tcp inspect connect queue tarpit lf peers ring]` holds one
stream per state in both, side by side, and diffs `show sess` and `show sess all` with pointers, ports and dates
masked. A connect which hangs comes from a listener with a full backlog. `http-request lua` with
`tune.lua.forced-yield` huge and `warn-blocked-traffic-after 100ms` gets a warning which dumps the stream of a
thread; `dumps_load.py` needs a binary with symbols (not a stripped copy) or its panics count as bad.

Ours works out byte counts, `sub=`, the write timeouts and `iobuf.flags` when a dump asks, from the sockets (poll,
`TCP_INFO`, queue lengths: `hap_net::carried`, `cli/sessions/live.rs`), so a value which the kernel knows costs a stream
nothing. A protocol header or TLS makes the socket count more than the stream does: check such a case apart. Two
reference runs differ by themselves in `out=` of a slow reader, the event bits of `req f=` and `rex`/`wex` by a second.
A ring server's connection after `shutdown session` shows its end only to the server: note reset or FIN there.

## Recipes for dumps which only a moment shows

- A thread dump with a stream in it: an `http-request lua.spin` whose function loops on `os.clock()` for 1.5 s, `nbthread 2`,
  and `show threads` on the CLI half a second into it (the watchdog's own report on standard error has the same lines). A
  burst timeout ends a longer loop.
- `show sess all` and `show fd` of the master list its own clients behind `mcli-debug-mode on;`: hold one idle UNIX client
  and one TCP client which has sent `prompt`, and ask with a third which shuts its side after the line (without that the
  reference never closes).
- A connection to a peer which the peer's own replaces: a script which accepts it, answers `200`, then connects with the
  hello of that peer. The reference resets the one it made.

## Sizes of the chunks

The statistics page and the Prometheus answer are chunked, and where C cuts is what its applet held after each turn:
print the chunk sizes of both (with 3, 60 and 300 backends; a smaller first chunk is the room the head's buffer keeps for
rules). JSON of the page still cuts some boundaries elsewhere.

## Multiplexed connections

`scripts/mux_sessions.py REF OURS [h2 h2part h2upload h2two h2srv h2srvpart h2h2 alpn fcgi fcgipart h2fcgi quic quicpart
quicsrv]` holds one request over HTTP/2, QUIC or FastCGI on either side and diffs `show sess all` (`CMD="show fd"`
for the other). The peer of HTTP/2 and QUIC is a reference of its own. Two runs side by side need ports of their
own (`BASE=25300`). Traces of the reference: `ERR=1 GLOBAL=$'\ntraces\n trace h2 sink stderr level developer verbosity
complete start now\nglobal'`; `trace` in `global` is refused. They showed that a connection to a server counts a
glitch for the server's first SETTINGS.
`r<seed>` scenarios are traffic by chance, and `scripts/mux_random.py REF OURS FIRST COUNT` runs many (two at a
time, about a second a case): C against itself differs in none. What differs shows as counted lines; a stage of
a stream which ours does not know (a wait nobody publishes) shows as a stream of zeros. `show fd` is by descriptor,
so its lines are sorted there.

C's waits which nobody would guess: the filter of an `fcgi-app` waits for the whole request body before the rules
(`MSG_BODY`, `filters={.. [0]}`); its `calls` are 1 once the request's head has passed and 2 once the response's
has. `filters={}` is printed for that filter alone.

## Long answers

A command whose answer grows with the configuration or with traffic returns `Reply::Dump`, whose part adds lines
until it holds `tune.bufsize` and keeps a number to go on from, so that the thread's connections are served between
(`cli/stats/proxy.rs`, `Rows`; `show_servers`). Read the C handler first: where C goes through everything in one
call (`clear table`, a `show table` filter which lets nothing through), ours does too.
`stall.py` of compare-http-exchanges measures the wait of the others, C beside ours.
`scripts/dump_changes.py <reference haproxy> target/debug/haproxy 1 2` compares such answers read late while servers
and entries change far from where the dump stands (near it the sockets' buffers decide), cut off, and not read at all.

A long answer is a `Reply::Dump` whose parts are filled to `PART` bytes and hold no lock between them; `decimal()` and
`signed()` write its numbers without a format. Look in C whether the command holds a lock until the last part
(`show ssl sni` does, so a change is refused meanwhile; `show ssl crt-list` does not).

A handler which moves on before `applet_putchk` loses the line that did not fit, one for each full buffer of
`tune.bufsize` (`show cache`, `cli/cache.rs`): run it with several sizes and count lines, as hashes and addresses
differ between runs. `applet_putchk` empties the chunk it has written, so a chunk printed again is empty. A slow
reader makes C's room smaller than a buffer at times and lose a few more: compare what is read at once.

A client which pipelines lines gets their answers in one write (C holds them while more lines are there): a new way
to leave the connection's loop in `cli/mod.rs` must send `pending` first.

A stall of some 30 ms which no step of ours shows, after very many small objects were freed, is glibc: it sorts its
fastbins all at the next large request. `GLIBC_TUNABLES=glibc.malloc.mxfast=0` in the environment tells whether
that is it; the table expiry asks for a large block now and then instead (`stick/mod.rs`, `sort_freed`).
