---
name: compare-logs
description: Compare what rings, `log-forward` sections, ring servers and `show events` of the reference haproxy and ours do with the same messages and the same slow, silent or closing peers. Use for any work on crates/hap-proxy/src/log, crates/hap-proxy/src/ring, log targets or syslog parsing.
---
# Compare logs, rings and log-forward

```sh
cargo build
R=<reference directory>/haproxy      # python3 .claude/skills/catch-up/scripts/port.py where
python3 -B .claude/skills/compare-logs/scripts/log_forward.py $R target/debug/haproxy 1 60   # random messages
python3 -B .claude/skills/compare-logs/scripts/ring_load.py $R target/debug/haproxy          # writers against slow readers
python3 -B .claude/skills/compare-logs/scripts/log_backend.py $R target/debug/haproxy 1 60  # server per message, state changes
python3 -B .claude/skills/compare-logs/scripts/log_hash.py $R target/debug/haproxy 1 60     # what log-hash leaves of a message
python3 -B .claude/skills/compare-logs/scripts/log_gap.py 1200 C=$R ours=target/debug/haproxy     # time from response to log line
python3 -B .claude/skills/compare-logs/scripts/close_order.py $R $PWD/target/debug/haproxy      # strace: log line against closes
python3 -B .claude/skills/compare-logs/scripts/log_profile.py $R target/debug/haproxy 1 60  # profiles, log-steps, do-log
python3 -B .claude/skills/compare-logs/scripts/log_steps_accept.py $R target/debug/haproxy 1 100   # lines before a transaction or stream
python3 -B .claude/skills/compare-logs/scripts/every_fetch.py $R target/debug/haproxy session      # every fetch; also steps, uid
python3 -B .claude/skills/compare-logs/scripts/log_headers.py $R target/debug/haproxy 1 80   # own lines: header formats, len, rings, zones
```

## What the reference does, and how to see it

- Give a ring server a small `SO_RCVBUF` (set on the listener) and read slowly to make the ring fill. How many lines are
  lost depends on the kernel's buffers and on timing: compare the pattern and the invariants (whole lines, in order), never
  the counts.
- "N events dropped" is not an exact count under concurrent writers: lines plus announced drops can exceed what was sent,
  in the reference too (`sink_announce_dropped()` starts over from the count it said last).
- With `nbthread 1` the order of lines is that of the requests, which makes `show events` comparable byte for byte.
- A soft stop ends the reference's side of each ring server's connection and then waits for the server to close its own:
  a scripted server has to close, or `hard-stop-after` be set, for the process to end.
- `log-forward` over TCP: end each connection with `shutdown(SHUT_WR)` and wait for the end, then collect what arrived.
- A backing file is compared as bytes: read the file while the proxy runs (it is the ring) and after. `-c` already
  renames what the path names and makes a new file, as root too: only fresh paths in a directory of the run, never a
  device or a directory, and no `port/configs/` case which gets as far as opening one.

## An HTTP/2 server gets two sends or three

- To an h2 server the preface and request go first, then the SETTINGS ACK and the connection's WINDOW_UPDATE. These two are
  one send only where the server's SETTINGS and the response arrive in one read, in the reference as in ours: an origin
  which sends SETTINGS alone first gets `ACK` and `WINDOW_UPDATE` apart from both. So `close_order.py h2srvnever` /
  `h2srvclose` showing three sends in some runs is the origin's timing, not a finding.

## The line comes before the connections go

- C logs in `process_stream()` and closes or keeps the server's connection in `stream_free()` (stream.c), also for a
  stream ended over the CLI and in `mode tcp`, where the pass-through mux only shuts before. Ours: the exchange leaves
  the connection to the stream (`Stream::parting`), `release_server_connection()` puts it away. A new path which gives
  up a server's connection does `Server::keep`, `close` or `leave`, never lets it drop.
- A `close` before the line wakes the server, which takes the core on a busy machine: the line comes late
  (`log_gap.py`, p90) and a CLI command sent upon the response overtakes it (`log/log_backend.vtc`).
- Cutting a `strace` table by column with `grep -v` drops the other column's lines too.

## Log backends, profiles, steps

- A `log-forward` message lies in one of the two trash chunks: the converters of `log-hash` write into it, header
  fields included, and which chunk the next one takes runs on from one message of a read to the next. So C's result
  depends on whether two datagrams were read together: a case which differs once is run again alone.
- The tag without `log-tag` is the name of the program: a copy of our binary has to be named `haproxy`.
- A UDP line whose header reaches `len` loses that part of the header as a whole (`sendmsg` targets, not `fd@`).
- `do-log ... to`: the reference never resolves those copies of the `loggers` lines. A `profile` on them is read from
  memory which holds something else, and lines to a backend do not arrive: no profile and no backend there in comparisons.
- A rule or step sees no request or response bytes (`%U`, `%B`) before the stream ends; only the `response` step has the
  response head.
- A `do-log` rule's profile makes the proxy keep what its formats read, the profile of a `log` line does not (`%HM` shows
  `<BADREQ>`, `%B` a `+`). Change one and compare the other fields of the line too.
- A server of a log backend is connected to whatever its state is, and the connection counts as a session of the server.
- `set server addr` answers before the change is made: a task applies it. A datagram sent right after the answer can
  still reach the old address in the reference (almost half of them with client and proxy on one CPU, `taskset -c 0`;
  none of 2,000 for `set weight` or `disable server`). Make a second CLI round trip before the message. A comparison
  which differs from run to run only under load: run the reference against itself, both pinned to one CPU each.
- Over TCP the moment a ring server's connection delivers is chance. `log_backend.py` compares what each server has had
  at the end, not after each message; what a small ring (`log-bufsize 250`) drops still goes by timing, in the reference
  against itself too.
- UDP receivers in one Python thread lose datagrams under load: compare line counts only at a few hundred requests.

## What a line says depends on what exists when it is built

- A session's line (`error-log-format`, a refused request) has no stream: C's fetches of one give nothing
  (`!smp->strm`), those of the connection and the frontend answer. `every_fetch.py` is the way to see which; reading
  the fetches one by one misses some.
- The line of `log-steps accept` is built before `http_create_txn`: a fetch which looks for a message makes the
  transaction. A format fetch there only has the response direction; a `unique-id-format` has the request one.
- A frontend in `mode tcp` whose formats or rules need HTTP has a transaction from the start: `%ST` is -1.

## Traps of the scripts

- A fixed port which another run holds is shared (`SO_REUSEPORT`) without a word: connections reach the other process
  and the counters of yours stay 0. Pick random ports and check by binding without the option.

- A client which closes a TCP connection before sending anything gets 1 s SYN retransmits against either binary: a
  connection rate measured that way says nothing. Wait for the server's close.
- More than a handful of unix connections to the stats socket block in `connect()`: give the socket `stats maxconn` and
  the client a timeout. A ring takes 254 watchers.
- Unix datagrams and UDP datagrams are two queues: sleep around a change from one to the other, or compare sorted batches.

## A gate that fails beside another run

`reg-tests/log/log_backend.vtc` listens on the fixed port 127.0.0.1:1514. While another checkout runs it (the gates of
another item), its syslog expectations fail, with the reference too. Run it alone before looking for a cause in your change.

## Traces

- **A source's lines** live in `crates/hap-proxy/src/trace/<source>.rs`; the callers only name what happened. What all
  share is in `trace/mod.rs`, so a new source adds no plumbing: `Place` (source, level, event bits, `src/file.c:N`,
  function name or `None`), `Context` (the ids which `lock` and `follow` compare), `say()` for a `TRACE()` whose
  verbosity only decorates, `write()` where `clean` differs too. Both get `Shown` (verbosity, level).
- **To add one**: its index in `source` (checked by `the_sources_are_where_they_say`), its name in `Traces::WRITTEN`
  (`crates/hap-config/src/sections/traces.rs`; until then a `trace` statement starting it refuses the start) and in
  `WRITTEN` of `scripts/traces.py`.
- **A source which is off costs one load**: ask `shared.logs.trace.on(SOURCE)` before anything is formatted, cloned or
  locked.
- **Where to see them**: C's `TRACE_ENTER`, `TRACE_LEAVE` and `TRACE_POINT` are level `developer` and get the call's
  arguments only if it has them. `-dt <source>:developer` on the reference shows the order; a source without
  verbosities (`session`) refuses `verbosity clean`.
- **One exchange at a time** (how `trace h1` was written): start each binary with `-db -dt h1:state:simple`, run one
  scripted client and server, give it 0.3 s, kill it, and diff standard error with addresses replaced, lines beginning
  with a tab (C's `htx=` dumps) and the ` - h1c=..` tail removed. Do one kept-alive request first, then a case for each
  way of failing, the server closing at once and only after a pause (C forwards a late body by other lines). Levels
  `error simple`, `user` and `proto clean` follow from `state` and are worth a run of their own.
- **`trace h1`, `trace pt`**: `scripts/h1_traces.py <ref> <ours> [-s pt -l developer] [-d] [CASE...]`, 38 and 6 scripted
  exchanges (`h1_trace_cases.py`).
- **`trace haterm`**: `scripts/haterm_traces.py <ref> <ours> <first> <end>` (`--ref-twice` first).
- **Comparisons with traffic**: compare-checks, compare-peers and compare-tls-handshakes have a `traces.py`;
  `ACME_TRACE=clean` in front of compare-acme's `run.py`. For a multiplexer, no script of its own is needed: every
  comparison which takes two binaries takes two wrappers, `exec BINARY "$@" -dt h2:state:clean`, one of each side
  (`REF=` and `OURS=` for `h2frames.py`, `h2backend.py` and compare-http-exchanges' scripts; arguments for compare-spoe).
  Lines carry `[..|h2|N|x_h2.c:LINE]`: with many differing cases count the `-`/`+` lines of the diffs by `LINE`
  (`sort | uniq -c`) and read one short case in full. Run the reference against itself first: which of two lines comes
  first, and how often a pass of a loop says something, moves there too.
- **Reading a random comparison**: `differ N` counts cases, and a batch run beside itself moves lines which a single
  run does not. Before reading a difference, `show` the seed alone, twice.
- **Under load**: a `ring` with a `server` which reads slowly or never, `global nbthread 4`, one source per ring, TLS and
  haterm clients side by side for 20 s; compare `VmRSS` and that both live. `haterm` has no verbosity `complete`.
- **The sites of a source** can be generated from the C file (name, level, events, line of each `TRACE_*`); unused
  constants are then deleted.

`scripts/traces.py` compares random `trace` commands, `traces` sections and `-dt` arguments, with their lines in
rings and on standard error. About 150 cases in eight minutes a worker; give two workers two ports.

- Every command line connection is a session too: its lines are part of what the reference writes.
- A session ends after its client has seen the end of the connection: wait 100 ms before the next step, and before
  the process is stopped, or the lines change places.
- Source `session` has no verbosity names: the reference does not survive `-dt session::<unknown>`, keep it out.
- `show trace <source>`, `trace <source> event|lock|verbosity` answer the whole table of a source without traffic.
- Ours refuses the start where a `traces` section or `-dt` starts a source not in `Traces::WRITTEN`; `-c` and the
  command line take it. Add a source there, and to WRITTEN in the script, once its lines are written.
