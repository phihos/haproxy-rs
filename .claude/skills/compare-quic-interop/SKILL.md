---
name: compare-quic-interop
description: Run hap-quic's connections against the reference haproxy over real UDP, both ways (our client against its QUIC bind line, its QUIC server line against our server), with loss, Retry and tokens. Use for any work on crates/hap-quic or on the runtime's QUIC sockets.
---

# QUIC against the reference

The reference is built with QUIC (static OpenSSL 3.5), so it is a peer for everything a connection does. Unit tests with
two ends of ours only prove that both make the same mistake; this showed handshake, Retry, NEW_TOKEN and loss recovery in
minutes. `curl` here has no HTTP/3.

## Driver

`interop.rs` next to this file has two ignored tests which use the helpers of `connection/tests/pair.rs`:

```bash
cp .claude/skills/compare-quic-interop/interop.rs crates/hap-quic/src/connection/tests/
# add `mod interop;` to connection/tests/mod.rs; remove both again before committing
cargo test -p hap-quic --no-run          # prints the binary's path
$BIN --ignored --nocapture interop_client   # PORT=18443 LOSS=20 SEED=3 MS=4000 AGAIN=1 (second connection with the token)
$BIN --ignored --nocapture interop_server   # PORT=18444 RETRY=1
```

Each prints the finished streams with their lengths and FNV-1a hashes, the frames our streams refused, the final state,
events, counters and the peer's transport parameters.

The application is `hq-interop` (HTTP/0.9 on a stream) on the real streams: `REQUESTS=3` and `UP=<bytes of body>` for the
client, `DOWN=<bytes of each response>` for the server. The bytes are `i*31%251`, so the other side can check the hash.

## The reference's side

Write the configurations into a fresh directory, never into the worktree (`cd` there first, then heredoc). The
certificate is `crates/hap-tls/src/client/testdata/server.crt` and `server.key` concatenated (name `a.example`).

```
global
    limited-quic
    expose-experimental-directives    # for a quic4@ server line
    tune.quic.interop fe              # allows alpn hq-interop on a bind line
defaults
    mode http
    timeout client 5s
    timeout connect 3s
    timeout server 3s
frontend f                              # our client's peer
    bind quic4@127.0.0.1:18443 ssl crt /tmp/x/s.pem alpn hq-interop   # add quic-force-retry for Retry
    default_backend app               # a small HTTP/1 server: `http-request return` takes no more than a buffer
frontend g                              # curl this to make the reference connect to our server
    bind 127.0.0.1:18080
    default_backend b
backend app
    server a 127.0.0.1:18081
backend b
    server s quic4@127.0.0.1:18444 ssl verify none alpn hq-interop
```

`timeout 60 haproxy -f x.cfg -db` in the background; `-dt qmux:developer` traces its streams. The reference's `hq-interop`
frontend drops what follows the request line, so an upload there only tests flow control. Towards our server, upload and
download with `curl -X GET --data-binary @file http://127.0.0.1:18080/x`. A reference backend keeps its old connection, so
a restarted server of ours first sees datagrams of it and answers with stateless resets: restart the reference too.

The client driver reads all datagrams which are there before it sends: reading one a turn, the kernel drops some.

## The runtime: `runtime/`

The scripts start both servers themselves (run from the repository root; `OURS` and `W` override the binary and the
scratch directory). The client of the HTTP scripts is the reference with a `quic4@` server line.

- How many datagrams a turn reads (`tune.maxpollevents`): stop the proxy under strace (`SIGSTOP` to its group), send ten
  short datagrams to the `quic4@` line, continue it, and compare where `epoll_wait` falls among the `recvmsg` of 50 bytes.
- `exchanges.py`: requests of all shapes one after another; answers and server log lines.
- `streams.py`: many streams at once (`N=`, `P=`, `BIND=`, `EXTRA=`; argument `ref` or `ours` for one side).
- `cancel.py`, `stop.py`: clients which leave or stall; soft stop with requests under way.
- `haterm.py SEED N`: random requests to a `mode haterm` listener, answers, log lines and counters. To see frames,
  resets and close codes, drive `probe.py`'s `connect()` and record in `QClient.on_frames`.
- `never.py [SECONDS [CONNS]]`: connections which ask for large bodies and then are silent (`mute`) or acknowledge and give
  no credit (`credit`), with others coming and going; VmRSS of both. `KINDS=`, `NAMES=`, `STREAMS=`, `AFTER=command`.
- `streams.py` with `EXTRA='  nbthread 4'` varies from run to run: give it thirty runs a side before reading a difference.
- `probe.py`: a raw QUIC client (`reg-tests/quic/qclient`) which prints frames and their times: timeouts, GOAWAY and
  CONNECTION_CLOSE with their codes, rules, limits, Retry, ALPN. Needs `python3-cryptography`.
- `reg_clients.py both`: the Python clients of `reg-tests/quic`.
- `leak.py KIND SECONDS`: streams which never become requests, by the ten thousand: memory and rate of both. Run it
  for every change of what is kept per stream.

To servers (`server quic4@`, the proxy as the client; both against the reference's listener):

- `servers.py [SCENARIO...]`: reuse, `max-reuse`, `maxconn` and the queue, retries, idle and purge timers: statuses,
  which requests shared a connection, counters and termination flags.
- `servers_leak.py KIND ROUNDS PER_ROUND`: requests which are reset, dropped, cut, stalled, timed out, abandoned or
  answered before a GOAWAY, by the hundred: RSS, descriptors and sockets of the proxy.

Of the reference as a client: a health check over QUIC sends an HTTP request only with `hdr host` (compare-checks,
`quic_checks.py`; without it `Socket error`), and a `tcp-check expect` or `send-proxy` kills it. Both log `502` with `SH--` or `----` for a server which closes before its head, from run to run.

Two answers differ from run to run in the reference itself: a backend which closes short of its `content-length` or
breaks a chunk at once gives a 502 or a cut response, as the pieces arrive. A difference of this kind which only shows
under load is usually order within one turn: C flushes between what a stream's task says and what follows from its end,
and sends `CONNECTION_CLOSE` only once the stream data is acknowledged.

To see what the client thinks of a connection, give its `global` a `stats socket` and send it
`trace qmux sink stderr; trace qmux level developer; trace qmux start now` (`trace quic ...` for the transport).

## Early data: `runtime/early.py`

The reference is the only 0-RTT client at hand. Its server line needs `allow-0rtt`, `http-reuse
never` and `retry-on 0rtt-rejected`, and it sends early data from its second request on; what the
server saw is `%[ssl_fc_early_rcvd]/%[ssl_fc_has_early]`. A handshake which never ends is made with
`early_relay.py`, which drops everything a client sends after its first datagram. `early.py` has
the fixed cases and `SEED=n` random ones, `early_cmp.py` compares. The default QUIC curves matter:
a server which answers with a HelloRetryRequest gets no early data at all.

`runtime/early_back.py` turns it round: the reference serves, the binary under test sends early data
(`SEED=n` for random cases). With `nbthread` above 1 compare the reference with itself first. To see the
frames of 0-RTT packets, print `payload.bytes` in `hap-quic`'s `connection/tx.rs` for a moment:
the packets on the wire are protected. `runtime/quic_resume.py` tells which connections a bind line
resumes: with stateful tickets that hangs on whether the connection which gave the ticket is
still there, so vary `GAP` and `RU` before calling two answers different.

Reading `early_back.py` differences:

- A difference in one case of a seed: run that case alone several times in a loop, reference and
  yours side by side (`SEED=n ... early_back.py BIN r11`). Rates move with load, so one run each
  proves nothing; 40 runs each found what 8 did not.
- What the reference's own stream does is best seen with `traces` in the client's configuration
  (`trace stream sink stderr level developer verbosity simple`, needs
  `expose-experimental-directives`); it needs a request of a size which shows the difference.
- The reference sends `STOP_SENDING` before the frames of its response (`qcc_io_send()`), so what
  a client does on it must not give the response up. A front proxy which answers with `return`
  sends it for every request with a body.
- `early_ends.py`: how `hang` splits between 502 and 504, and the totals, follow the load of the
  machine (the hanging server closes the oldest beyond 40). The same binary has given 30 and 393.
- Datagrams in another order: put `runtime/reorder.py` between client and server. The reference
  differs from itself then (about a third of 30 random `early_back.py` cases), so run it twice and
  read only what differs from both runs.
- An answer which hangs on the order of two packets of the server shows with `runtime/spread.py`
  between client and server: it keeps them apart, so the client acts on one before the next. The
  reference answers 502 when `STOP_SENDING` comes before the response, 200 when both are read at
  once. The closing period shows with it too: count the datagrams of each side.
- To see the frames our client sends, trace the serving reference (`trace quic sink stderr level
  developer verbosity clean start now` under `traces`, with `expose-experimental-directives`): the
  `RX frm` lines give STREAM offsets and RESET_STREAM.
- `runtime/early_load.py` loads `http-reuse always` with uploads which the server stops, and counts
  what client and log saw.
- With `nbthread` above 1 the reference keeps a session per thread and server: after a restart of
  the server `bc_resumed` differs by which thread took the request.

## Listeners, uploads and frames

- `runtime/shards.py REF|OURS [CASE...]`: `shards`, thread groups and `quic-socket` listeners: sockets in
  `/proc/net/udp`, `Maxsock`, `show fd`, a load, and a reload under load. The reference loses a few requests over a
  reload too: compare the counts of several runs.
- `runtime/upload.py BIN [MB REQUESTS CONNS]`: CPU of request bodies sent to `server quic4@`; `PROF=1`, `STRACE=1`.
  The reference as the proxy fails one of three uploads now and then.
- To see which frames a server sends, give the reference as client `traces` / `trace quic sink stderr level developer
  verbosity clean start now`: the `RX frm` lines end with the frame (`RESET_STREAM id=0 app_error_code=268
  final_size=30`). Cut at the last `) `.
- A haproxy server disables active migration, always: a client which changes its port is not answered, and
  `quic_conn_migration_done` stays 0.
- `common.py` makes a directory in `/tmp` for each run unless `W` is set (make it first): set `W` to clear up without
  guessing whose a directory is.

- `runtime/onereq.py BIN ret|proxy`: the system calls of one request on a warm connection, the reference's too. One
  request is a datagram in, one out and the client's acknowledgement 20 ms later, for both.
- `runtime/steps.py REF OURS N` (two `KEEP=` prefixes): instructions by step of a request (datagram in, frames, QPACK,
  response encoded, packet built, ACK, wakes), the reference beside ours; `FUNCS="step"` lists a step's functions on both
  sides. Also good for before against after. `UP=` with `qcg.py` does not finish under callgrind within 300 s for a
  megabyte and leaves empty dumps, which every tool then reads as negative counts.
- `runtime/inclusive.py PREFIX [PREFIX2]`: inclusive instructions of the dumps `KEEP=PREFIX qcg.py` left, so that a
  change is seen in the tree it moved. `callgrind_annotate --tree=both PREFIX.high` names callers, memcpy's and
  realloc's above all. A quick build for it takes 3 minutes after an edit of hap-quic or `quic/`.
- `runtime/loss.py BIN SEED [retry]`: the runtime's listener under loss (the driver above tests hap-quic only).
- Heap by place: massif needs `chroot /` in `global` (else "can not open xtree output file") and symbols. A wrapper
  script as `OURS` which execs `valgrind --tool=massif --massif-out-file=F binary "$@"`, then `EXTRA='  chroot /
  warn-blocked-traffic-after 1000ms' WARM=20 NAMES=ours STREAMS=1|20 never.py 2 20` and `runtime/heap.py F`.
- `-Zprint-type-sizes` (what a task's future holds): `RUSTC_BOOTSTRAP=1 cargo rustc --profile quick -p hap-proxy
  --lib -- -Zprint-type-sizes`. It builds every dependency anew, in 6 minutes.
- `runtime/qmux_pairs.py` with our proxy as the client of the reference hangs in one run of five (not from your
  change): run it several times before reading a timeout.

## Speed: `runtime/speed.py`

`speed.py listener|server|h1|ret BIN CONNS REQUESTS RATE SIZE` with release builds; `sample.py` is the profiler (there
is no `perf` here; `perf_event_open` works as root). A response which waits a round trip shows as a p99 of the PTO's
order, losses as `RcvbufErrors` in `/proc/net/snmp`.

- Alternate the binaries, three runs or more: on a shared machine one binary varies by a third from run to run.
- A haproxy left over from a killed script keeps its QUIC port and takes its share of the datagrams without a word
  (`SO_REUSEPORT`): responses of the wrong size, and CPU figures which are too good. `speed.py` refuses a taken port;
  look for the owner in `/proc/net/udp`.
- Compare with `h1` and `ret` before you blame QUIC: the stream engine alone costs about twice the reference's CPU.
- `minflt` in the output: a hundred thousand page faults and more mean that the allocator gives memory back and takes
  it again with every request, which comes and goes with the layout of the heap. Large futures made it happen.
- The kernel part is per datagram and much the same for both; `STRACE=1` shows whether we make more calls.

## The table: `runtime/performance_h3.py`

`performance_h3.py REF OURS [TWIN]` gives the main rows of HTTP/3 (small kept requests, new connections full and resumed,
a download and an upload of 1 MB) in about two minutes, `--rows all --threads 1,4` every row (0-RTT,
100 kB and 10 MB, small beside large, 1% loss) in some fifteen; `--out` writes JSON lines as `performance.py` does.
Memory per connection is `memory.py` (`KIND=idle|stream|stalled`). Read it with these in mind:

- Run it under `quiet.sh`, and read the latency of a row only against the twin: one build has given p50 of 1.35 and 2.81 ms
  in one run, and 0.30 against 0.25 with four rounds.
- A column with `lost` above 0 has a rate which says nothing (each such request is five seconds of waiting; stderr has
  the generator's log lines): run the row again before reading it. A rate far below the others with `busy` near 0 is
  such a column.
- `gen` was 0.00 in every row measured: the generator was not the limit. Its haproxy needs `tune.rcvbuf.backend` and
  `tune.rcvbuf.server`, or its sockets overflow with large bodies (`RcvbufErrors` in `/proc/net/snmp`) and it is.
- It takes the ports `BASE` to `BASE+6`.
- Traffic beside what is measured needs a generator process of its own: through one client, small requests beside large
  downloads showed 1.5 ms against 0.56 ms of the reference, with a client each 0.7 against 0.42.
- Small requests: most of the difference is the stream engine's (compare with `ret` of `speed.py`), not QUIC's. A megabyte
  down costs within a few percent of the reference in instructions, half of them the cipher's (`MODE=proxy SIZE=1000000
  qcg.py BIN 40`).

- Small kept requests, measured 2 January 2027 (1, 8 and 64 streams of one connection): no gap beyond the twin's
  spread on cores of their own; with proxy, client and load on one core (`performance_h3.py --pin 1,1,1`) C is 1.4 to
  1.5 times cheaper at 8 and 64 streams. Under batching (`BATCH=1 CONNS=64 qcg.py`, then `steps.py`) C takes 45.8k
  instructions a request and ours 66.4k: stream engine +8.2k, the mux's streams +4k, timers and wakes +2.6k, HTTP/1 to
  the server +2.5k, frames made +2.4k. No function in the QUIC crates stands out. Without `--pin` one build has given 25
  and 47 us a request at one stream.
- What HTTP/3 pays beyond HTTP/2 for the same batch: `H2=1` of `qcg.py` beside a run without it, both read with
  `steps.py` (2 January 2027, 64 at once, C / ours): stream engine 14.3k / 22.6k against 15.5k / 24.4k, timers and
  wakes 3.1k / 5.6k against 3.3k / 6.7k, so neither is HTTP/3's doing, and handing requests to tasks and waking the
  connection is not where to look. What QUIC costs more is spread over the mux, its frames and acknowledgements
  (some 9k). `steps.py` does not sort the functions of HTTP/2's mux: they show under `other`.
- Values of the per-stream maps are boxed: a `BTreeMap` node has room for eleven, so a large value inline costs
  every connection ten it does not have (`memory.py` showed 4 kB of 35).
- The peek of a reused server connection (`asked_quiet`, for every stream of HTTP/3) is 0.17 us of some 13.
- Small requests beside downloads: `--beside-rate N` paces the downloads. At a rate which both reach (6 and 12 of 10 MB a
  second) ours has C's p50, with one and four threads; the .29 against .74 ms seen before came from C downloading less.

## Turns of the event loop

- `runtime/loops.rs` (a preload, built with rustc; usage at its top): the time between two looks for events and what each
  connection sends in it, for the reference too. `strace` distorts this: every call it traces stops the process. C sends
  at most one 16 kB buffer of a stream in a loop. Small exchanges beside bulk wait a loop for each step they take.
- `tokio::task::yield_now` is over at the task's next poll, whoever caused it: a datagram which the task reads into its
  own inbox, a `Wake` or a channel cuts it short, and no look for events comes between. A wait which holds has to give
  `yield_now` a waker of its own and wait for that one to be woken. Check with the preload where the look is the point.
- Tried, 1 January 2027, and not taken: a listener's connection which had sent half a buffer passed the event loop before
  it went on, where small exchanges were about. Ours then sent about one buffer a connection and loop, as C, instead of two
  and more, and small requests beside 10 MB downloads were answered no sooner (p50 ms, shipped builds, main / twin /
  with it: one thread .91/.84/.97 and .91/1.37/.97, four .72/.76/.82, .73/.70/.59 and .74/.85/.80). On a quiet machine
  ours is near C with one thread (.82) and 2.5 times C's with four (.29), where C's downloads beside them are slower by a
  third or more: compare `beside` before reading p50.
- `performance_h3.py` paces the rows with large bodies at half of the first binary's rate: a binary whose own rate is
  near that shows a p50 of queueing. Read `rate` with p50.

## Large bodies

- `runtime/bulk_calls.py BIN down|up`: system calls and their sizes a MB; `TT=1` the gaps. `runtime/loss_bulk.py BIN
  SEED`: throughput and datagrams sent under loss.
- Look at the throughput beside the CPU. Equal CPU and a third of the reference's rate is a task which is not woken:
  what a connection's own sending changes (a buffer released) queues an event which something must take before the
  next datagram, or the response waits the 25 ms the peer delays the acknowledgement of a single packet.
- `bulk_streams.py` (compare-http-exchanges) makes a new QUIC connection for every request of HTTP/3: a handshake is
  in each MB, about half a millisecond of CPU.

## Transfers which stand still: `runtime/stall.py`

`stall.py BIN SEED [SECONDS]` (its docstring has the settings) runs many checked transfers through a gateway of ours or,
with `CLIENT=`, of the reference, and keeps `show quic full` and the logs of both ends for one which makes no progress.
`REUSE=never` makes a connection for each request.

- Count `FAIL` lines and `failed` of `DONE`. A `STALL` which later ends is a turn in a queue: 400 bodies on a loaded
  machine, or 50 uploads through a window of 16k, wait more than 6 s with either binary.
- Run the same seed and settings with the other pairings of the two, side by side, and compare counts of many runs, not single ones.
- At the stalled end read `tx.inflight`, the stream's `rxoff` against what is expected, and the `quic_*` counters of `show stat`.
- To see every frame, build once with an `eprintln!` of each STREAM frame in `streams/rx.rs` (offset, length) and of each
  1-RTT packet's number and outcome in `connection/rx.rs`: 100 MB of `server.log` a run, which holds the whole history
  (the trace rings have long wrapped by then). Reproduces within a few runs.
- Key updates come only near the confidentiality limit: build once with a `limit` of a few hundred in
  `OneRtt::check_limit` (hap-tls, `quic/keyphase.rs`) and use that binary on both ends.

- One run of a seed says little: the same seed gives other counts each time. `runtime/stall_seeds.py BIN DIR
  61-76 CUT=5` runs many, two at a time, and gives totals; run both builds over the same seeds.
- Which end gave a connection up, and why: put `eprintln!`s for a while into `Connection::close()`, `drain()` and
  the timed-out branch of `on_timeout()` (side, code, probe count, window, bytes in flight) and count the lines of
  `server.log` and `gateway.log`. `timedout` with many probes is a peer which acknowledged nothing of them;
  `code: 1` is the sender's own limit; `code: 0` and `256` are the ordinary ends of `REUSE=never` and of a purge.
- To learn what share of the failures hangs on one rule of the transport, switch the rule off in a scratch build and
  run all seeds, before reading much code. Never commit that build.
- The sender keeps both parts of a cut at 8 bytes or more (`Frame::part`). The recorded cases of the streams
  (`tests/replay.rs`) turn that off (`cuts_anywhere`), as they do `released.off`.
- `quic_transp_err_internal_error` under this load is the sender giving up after
  `tune.quic.*.cc.max-frame-loss` losses of one frame, in both programs. A C backend does not show
  `quic_ncbuf_gap_limit`: its figure is kept with the proxy's frontend counters.
- Where a stream stands at its release: gdb on the reference with breakpoints at `qcs_destroy` and
  `qcc_recv_reset_stream` (a shell script which execs `gdb -batch -x ... --args` haproxy serves as `CLIENT=`),
  `eprintln!` in `Mux::destroy` and `receive_reset` for ours (`gateway.log` of the run's `W`).
- A released stream is credited to the connection up to its final size (`streams/released.rs`, RFC 9000, 4.5), so
  MAX_DATA may leave at other moments than C's. The replay of recorded cases turns it off (`released.off`).

## CPU and memory of a listener

- `runtime/qcg.py BIN [N]`: instructions per request over real UDP (callgrind, the difference of two runs) split by crate,
  also of the reference; `MODE=proxy SIZE=1000000 qcg.py BIN 40` for a download. Takes 20 s. One binary repeats to 0.5%;
  builds of different sources move by a thousand or two from codegen units alone, so read the functions, not only the
  total. Without `warn-blocked-traffic-after` callgrind's slowness made a stuck-thread report whose symbol table was
  counted as 13k instructions a request.
  Instruction cache misses: `VALGRIND_OPTS=--cache-sim=yes KEEP=P qcg.py BIN`, then `runtime/events.py P 2000`. A
  `proxy` run beside other loads answers 503 now and then: run it again.
- `TOP=40 qcg.py` for the reference too (its symbols are there): the functions beside ours say which difference is the
  library's (AES-GCM costs both about the same) and which ours. `COPY=heap FRAMES=12` gives allocations per request by
  who asked; the default three frames name only the allocator.
- `runtime/memory.py BIN... [N]` (`KIND=idle|stream`): resident memory of an idle connection, of one with a request which
  is never answered.
- `speed.py listener BIN 8 3000` with `CLOSE=1` is a resumed handshake a request, with `SRV=no-ssl-reuse` too a full one.
- A `Notified` of `wake` kept pinned across turns of the connection's loop looks cheaper and is not: a second
  `notify_one` then leaves a permit behind the enrolled waiter, and the loop takes an extra turn.
- `quic/conn.rs` reads `crate::clock`, the time of the task's turn, not the runtime's clock.

## QMux (`proto qmux`: the same HTTP/3 over TCP)

- `runtime/qmux.py`: a peer of one's own in a few lines, for hostile cases against either side.
- `runtime/qmux_pairs.py`: the four pairings reference and ours, in clear and over TLS with ALPN h3.
- The reference has no `show quic` entry, no packets and no `CONNECTION_CLOSE` for these; `fc_http_major` is 1.
- It does not get an HTTP check through (`option httpchk` with `proto qmux` in clear does not even survive the check).
- Python threads and `RLIMIT_AS` of the script do not go together: set the limit on the child with `resource.prlimit`.
- Thousands of short connections a second to 127.0.0.1 can stall `connect()` for seconds with either binary, the
  proxy idle: look at its descriptors and CPU before looking for a leak or a hang.

## What the proxy shows and logs of QUIC, with the reference as client

For `quic-initial` rules, `show quic`, the `quic_*` and `h3_*` columns and hq-interop no client of ours is needed: a
second reference process forwards plain HTTP to `server s quic4@127.0.0.1:PORT ssl verify none alpn h3` and
`curl` drives that one.

- Another `source 127.0.0.N` for each server line gives the rules of the server side something to tell apart.
- `http-reuse never` on the client makes every request a connection of its own; without it requests race the reuse and
  now and then one gets a 503 from the client, with either server.
- hq-interop needs `tune.quic.interop fe` (with `expose-experimental-directives`) in both processes and
  `alpn hq-interop` on both lines. The client refuses nothing this way, so requests which HTTP/0.9 cannot say are not
  tried with it.
- Ports are shared by all running items: a port in the usual ranges may be taken, and then the client does not start
  or requests reach another item's server. Choose unusual ones and read the client's log when answers look random.
- `show quic`: replace addresses, IDs and pointers before comparing; `fd=`, `cwnd`, `sentbytes` differ by nature.
  Compare `show stat` twice with the reference first: `quic_sent_pkt`, `quic_retry_*` and
  `quic_transp_err_*` vary from run to run.

- `runtime/hq.py CLIENT SERVER`: `hq-interop` between two proxies; the bind line wants `tune.quic.interop fe`
  behind `expose-experimental-directives`. `runtime/qmux_figures.py CLIENT SERVER`: clear QMux (`proto qmux` on both
  lines) through a byte-counting tap.
- A status at the client of a proxy pair can be a race of equal timeouts on the two sides: give them different ones
  before reading a difference as ours. A temporary `eprintln!` where a `SendError` is made, printing what the mux
  waits for (stream, connection, window), found in minutes what status counts did not.
- Where the CPU of a request goes: samples first, `performance_h3.py REF OURS --rows "kept, 64 streams" --pin 1,1,1
  --perf DIR` (one `perf record` file a binary; `PERF_ARGS` adds options). `compare-http-exchanges/scripts/split.py
  DIR/x.data BINARY REQUESTS ours|c -v` splits them by part (REQUESTS as the script prints; at its `-F 25000`). Ours needs
  line tables for that (`split.py` says how; 8 minutes with `--profile`). Samples of a loaded machine are good for shares
  only. `CALLS=1` on an ordinary run names the system calls a request, on what, and which failed.
- Who calls a libc function, where `--call-graph` unwinds nothing (a leaf `memmove`): `perf probe -x
  /usr/lib/x86_64-linux-gnu/libc.so.6 'x=__memmove_avx512_unaligned_erms ret=+0($stack):x64 len=%dx:u64'`, record with
  `PERF_ARGS="-e probe_libc:x"` and few requests (each call traps), `perf script -F event,trace`, then `perf probe -d`.
- `runtime/icount.py BINARY...`: instructions per request of the HTTP/3 layer and mux, over clear QMux, stable to
  about 0.5% (debug build: 133000). `callgrind_control` stalled a listener here.
- Callgrind (instructions per request of a listener): take the two dumps of `callgrind_control -z` / `-d` around the
  load in a copy of `speed.py`, give both proxies `chroot /` through `EXTRA` (without it the reference writes an empty
  file) and end them with SIGTERM. `callgrind_annotate` shows all of the reference under one function: sum the `fn=`
  blocks of the raw file instead. Ours must be built with `VALGRIND_BUG_494162=1`, or `graviola` panics at the first
  handshake under valgrind.
- A request head which stays blocked on the connection to a server: give the server
  `tune.quic.fe.stream.rxbuf 16384`, let one upload stall there, and a second request on the reused connection waits
  until `http-request set-timeout server` ends it.
- `WAIT_HS` in `show quic`: early data through `runtime/early_relay.py` with the client's last flight held back.
- What `%U` a denied POST logs is timing in the reference too: compare how often each value comes, over 60 requests.
- QMux frame sizes and how often credit is given: a tap between the two proxies which splits the records and counts
  the `STREAM` frames' lengths and the `MAX_STREAM_DATA`.
- A send which fails: run the pair under `unshare -n` (bring `lo` up with the `SIOCSIFFLAGS` ioctl, there is no `ip`)
  and, once the handshake is done, `iptables -A OUTPUT -p udp --sport PORT -j DROP`: `sendto` then says `EPERM`, and the
  rule stays in that namespace. Read `quic_*` of `show stat`.
- What a proxy does about a server which fails depends on whether its connection was reused (`SF_SRV_REUSED`): send a
  request which succeeds first (`http-reuse always`), then the one which fails.
- `DATA` frames of six bytes more from the reference are its fast-forward path, which writes the length in eight
  bytes; `tune.disable-fast-forward` there takes them away.

## Traces of quic, qcm and h3

`runtime/traces.py OURS LEVEL VERBOSITY SOURCES [SCENARIO [fe|other]]` runs one connection through the reference and
ours side by side and prints the lines only one of them writes; the whole lines are in the directory it names. Look at
`ref.txt` itself once: a source writes lines of steps ours does not have, and the multi-line ones (connection IDs,
transport parameters) are not in the files, only in `srv.log` or `cli.log`.

- `quic` knows the verbosities `quiet` and `clean` only, `qcm` also `minimal`; `h3` has `simple` and `advanced`.
- What a peer sends alone is enough for some lines: one UDP datagram of 1200 bytes with an Initial header and random
  bytes gives "drop datagram on quic-initial rules" (with such a rule) or "packet decryption failed".


To compare with `main` by `runtime/icount.py`, build it from `git archive main` with a `CARGO_TARGET_DIR` of its own.
Built into yours it overwrites the artifacts of the same crates, which cargo then takes as fresh because your sources
are older: the "after" binary is `main` again (`touch` them all). Run cargo from inside the tree, or another
toolchain builds everything. Single runs of `icount.py` differ by 0.5%, and one now and then is far off: repeat.

To provoke the error lines of a QUIC connection, put a UDP relay between the reference client and the process under test and
flip the last byte of one datagram: of the client's first for a failed Initial decryption, of a later short header one for
1-RTT. A client with another `alpn` gets the alert. The sources do not share their verbosities (`qcm` has no `simple`):
a level line the process refuses shows as 0 lines on both sides, so read `srv.log` before the comparison. `icount.py` now and
then gives a figure far off (50k or 214k for 133k): run it three times and leave those out.
`runtime/trace_coverage.py <reference dir>` lists the C trace calls without a line of ours, by function: run it before
and after work on a trace source, and take the report's counts from it.

With `--calls` it prints only the error and user calls which can happen in ours and have no line, or which
`runtime/trace_settled.txt` does not name yet: add a line there with the reason for each which cannot happen.

To see the lines of loss, probes and congestion control, put a UDP relay between the reference as client and the
server under test and drop the server's datagrams for a quarter of a second after one request (PTO fires, packets are
declared lost, newreno and cubic enter recovery); to see migration, forward the client's later datagrams from a second
socket. Run each side twice: C's `min_rtt` of 0 ms on loopback keeps it from persistent congestion, and ours may
measure 1 ms and enter it.
