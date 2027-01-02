# What the runtime costs

Measured on 28 December 2026 at 57d44a9, release build, one thread, against the reference, by the item `runtime-cost`. Tools:
`attribute.py`, `cpusplit.py` and `performance.py` of the skill compare-http-exchanges.

Overtaken on 31 December 2026: ours is now 1 to 2 us from C, and an own event loop is planned (`loop-own`).

**Result: tokio stays, used more sparingly.** An executor and reactor of our own would be worth an estimated 3 to 8 % of the gap in CPU
to C, and nothing that matters in memory.

Four prototypes of a keep-alive HTTP/1 proxy on one thread share hap-http's parser. They have no rules, counters or logs, so they compare
with each other, not with C or ours as products.

| | runtime | idle server connection | timers | buffers |
|---|---|---|---|---|
| a | tokio, LocalSet, as ours | a task holds it | one per operation | kept |
| b | tokio, LocalRuntime | a list | one per task, moved when it fires | pooled |
| c | own: epoll, slab, wheel, async functions | a list | wheel | pooled |
| d | as c, state machines by hand | a list | wheel | pooled |

| | C | ours | a | b | c | d |
|---|---|---|---|---|---|---|
| instructions, keep-alive | 36.4k | 60.2k | 21.0k | 15.8k | 12.8k | 11.4k |
| CPU at saturation, us (two runs) | 18.1 / 17.3 | 34.4 / 33.1 | 15.4 / 14.0 | 14.1 / 12.5 | 12.4 / 12.0 | 11.0 / 10.7 |
| latency with one connection, us, median | 85 | 97 | 71 | 75 | 63 | 73 |
| idle connection, kB | 1.2 | 28.2 | 10.1 | 2.0 | 1.1 | 0.4 |

- Of our 60.2k instructions tokio and mio take 11.3k (19 %), hap-proxy 25.4k, hap-http 8.6k, the allocator 6.1k, memcpy 3.6k. System calls
  are the same as C's.
- Within tokio 8 to 10k instructions can go: no task per idle server connection, wake-ups registered once, one timer per task, LocalRuntime.
- Memory: 30 kB of heap is the read buffer an idle connection keeps and 19 kB the future of its session; tokio's own part is 0.5 kB.

An own runtime would replace, in 122 files, some 60 `spawn_local`, 166 timers, 383 uses of `Instant`, 28 `AsyncFd` and 31 sockets; `select!`,
`Notify` and channels could stay. No `unsafe` would be needed. At risk are wake-ups between threads, fairness (tokio's budget), the glue of rustls and
QUIC, and the order of log lines. Look at it again if tokio still takes more than a tenth of a kept-alive request after `request-cost` and
`slow-reader-memory`, or if something is needed that tokio cannot express (io_uring, the order of polls).

Not measured: several threads, TLS, HTTP/2 and QUIC in the prototypes.

## 28 December, after the first round of the performance items

- A kept-alive request: 49.7k instructions, C 36.4k; `return` 24.1k and 18.2k; CPU at saturation 32.7 and 17.5 us. The rest above the
  instructions is system time: the server falls asleep between two of our sends and is woken for each.
- TLS: handshakes with ECDSA cost less than C's, full and resumed; full ones with RSA 8 to 17% more CPU (graviola against OpenSSL's
  AVX-512). A kept request over TLS adds 6k instructions, C 14k; before, 102k, as each look at a connection zeroed a buffer of 16 kB. Bulk data
  over HTTP/1 differs by the speed of AES-GCM.
- QUIC: `return` of 100 bytes 68.0k instructions, C 41k; through an origin 102k and 60k; a download 13M a MB and 9.3M; handshakes less
  CPU than C's (`qcg.py` and `speed.py` of compare-quic-interop).
- Memory per connection in kB, before, now, C: idle HTTP/1 27.6, 3.6, 1.3; idle HTTP/2 31.6, 7.8, 10.3; idle TLS with HTTP/1 55.5, 12.6, 29 and
  with HTTP/2 55.0, 16.7, 38.2; waiting for its server 35.5, 14.4, 5.0 (`idle_memory.py` of compare-http-exchanges).

QUIC, one request on a warm connection: the datagrams, system calls and turns are C's. What is left, about 1.5 times its instructions, is spread over packet handling, the stream engine and allocations, not wake-ups. The task of a connection must not enrol for its waits anew each turn, and its timer is moved only to an earlier time.

A stream lets the other connections which are ready read before it sends a head (stream/turns.rs), so the origin sleeps as seldom as with C (0.04 a request, before 0.41). CPU at saturation with 40 connections, C and ours: 16.1 and 23.8 us with one thread, 18.2 and 28.2 with four. System time is C's; what is left is user time, 7.2 and 14.4 us, more than the instructions say (36.4k and 49.5k): ours misses the instruction cache twice as often. A build with a profile takes a third of that user time away.

A build with a profile (`scripts/release/build.sh`) takes a kept request from 49.4k to 40.5k instructions (C 35.0k) and the CPU per request to
0.80 to 0.92 of the plain build's; TLS and mode tcp then cost what they do in C. No setting of the plain build gained as much. `panic = "abort"`
gained a few per cent, but a panic in one connection would then end the process. No profile is kept in the tree: a stale one matches nothing and
says nothing, and training takes a minute.

29 December: moving the rare waits of a stream into boxes of their own (`stream/rarely.rs`) took a third off the code of `connected` and `forward`,
0.5% off the instructions and 1 to 3% off the misses of the instruction cache, and nothing measurable off CPU or latency at saturation. The
misses are in lines every request runs; the build with a profile removes a quarter of them.

29 December, a burst of 400 requests at once (`burst.py`, `burstorder.py` of compare-http-exchanges): ours works it off in phases, as tokio has one queue: all requests read, all sent, all responses read, then all answers written. C runs its I/O
tasklets first, about 200 a round, and writes each HTTP/2 answer as it is processed. Changing the order did not pay: fewer events for each poll cost 2 us a request, writes from the stream's own task gained a tenth of the median in bursts and nothing
under h2load, and without the turns of `stream/turns.rs` throughput fell by 8 to 30%. The wait of a typical request follows the CPU for each request (`kept-request-cpu`, `active-state`).

29 December, `kept-request-cpu`: parsing, the header store and the HTTP/1 writer cost about what C's do. In the build with a profile a kept request with 100 connections runs no more instructions than C's (38.5k and 39.1k), but has 2.6 times the
first-level data misses and 1.4 times the code misses; about 6 kB of values are moved for each request (`bigmoves.py`), and 23 clock reads of 29 ns stand against 8. At saturation with 40 connections it takes 20.5 us of CPU, C 15.7; system time there is
2.4 us more, with 400 connections nearly the same. The event loop, timers and clock take 10.8k instructions, C's 5.6k.

29 December, `active-state`: a future is as large as its largest branch, so boxing a branch pays only where it is larger than the next one: a box around the wait in a queue cost queued requests 1.9 kB and saved nothing. Futures built where they are pinned took the copies from 6.8 kB to 0.7 kB a request and
first-level misses down by 18%, clock reads from 24 to 19, an active request from 14.1 to 13.3 kB, all without a measurable change of CPU at saturation: neither copies nor clock reads are what keeps it above C's.

29 December, `request-state`: a kept request makes the reference's system calls (two receives, two sends, the same use of `epoll_ctl`); ours costs more in each send, 9.1 us against 6.7 with 40 connections, and the origin falls asleep more often. That seems to follow from speed, not from their number.
`counting` held its future twice (8 kB a tunnel). A future which makes a new server connection fits beside forwarding once its TLS attempt and lease are boxed: 15.5 kB instead of 20.4 while it waits. A kept `Sleep` for each connection would save under 1% of instructions. CPU at saturation did not move: 20.7 to 20.9 us,
C 16.9 to 18.6 with 40 connections; ours writes 6.9k words a request, C 5.4k, and misses twice as often on data; no single cause was found.

29 December, `filtered-cost` (CPU us a request, C and ours before and after): Lua filter on a GET 94, 131, 92; on a POST of 60 kB 186, 296, 217; compression 54, 80, 68; `bwlim` on a POST 92, 173, 172 (not cut: boxed futures in stream/filtering.rs, body copies); SPOE 65, 79, 82; `http-request lua` 46, 53, 51.

29 December, `filtered-bodies` (instructions a request over one without filters, C, before, after): `bwlim` on a GET 6k, 38k, 18k, on a POST of 60 kB 27k, 80k, 53k. Lists of filters made anew at each question, futures boxed for filters which never wait, and calls with nothing were most of it.

29 December, `h2-server-wakes`: the task of an HTTP/2 server connection ran four times a request and now once; h2up 63.7k to 57.6k instructions, C 48.1k; CPU at 40 connections 35.9 to 31.9 us. A stream which wrote its head at once made 1.1 writes a request with ten streams a client, as C does, where the task had gathered them into 0.2:
latency got worse, and one request at a time did not show it. It writes at once only where its client has no other stream. A reused connection is asked once whether it is closed (`MSG_PEEK`) where the request did not come out of a look at epoll: new_del_ssl_crlfile over QUIC failed 3.5% of the time before and 0.1% after, C 0.4 to 1%.

29 December, `stream-memory`: idle HTTP/1 3.7 to 2.9 kB (C 1.3), active 12.7 to 11.7 (C 5.0). An `async fn` holds its arguments twice, and each `Sleep` or `Notified` in a `select!` costs about 100 bytes, also when disabled. Slow readers hold one buffer a connection as C does (`arena_chunks.py`); the rest of the gap is the request's future. The 230 instructions which came with show-sess-streams are `Front::split` (+216), no longer inlined, and `idle::Pool::pick` (+83): chance of the code units, not its lines.

29 December, `h2-frames`: writing a request to a TLS server at once, past the task of the connection, gains nothing (168.7 against 168.0 us with one stream, 24.3 against 25.4 to 26.7 with a hundred); C's read sizes cost nothing on uploads and save a tenth on large responses of HTTP/2 servers (1.36 to 1.22 ms a MB, C 0.64).

29 December, `idle-memory`: an idle HTTP/1 connection from 3.0 to 1.9 kB (C 1.3). What only a request needs (parser, writer, exchange, head) is made with its first byte in a box the thread keeps for the next (`H1s`, as C's h1s); the wait is one future made by hand with one timer, and one task a thread watches the soft stop for all who wait. Requests cost the same (HTTP/2 +0.24% instructions).

29 December, `request-memory`: an active request from 11.7 to 10.4 kB (C 5.0). Most of a future was places kept for locals live across two waits, or borrowed and moved later: a scope which ends, or a move in place of a borrow, frees them. Rare waits are in a box (`rarely`); a plain wait beside them holds none. Requests to HTTP/2 servers cost 0.3% more instructions for their box, which saves every HTTP/1 request 470 bytes.

29 December, `h2-bulk`: a MB from an HTTP/2 server costs 0.81 ms (before 0.98 to 1.05, C 0.78). A payload which fills the read buffer goes on with that buffer, a received block moves into the message, and window updates wait for more input. The gain is in system time: 124 page faults a MB are gone and 141 sends became 84.

29 December, `request-memory-rest` and `spread-embryonic`: an active request 8.8 kB (C 5.0), one which waits for its connection 10.1 (from 12.6, C 9.2), an idle connection 1.7 (C 1.3). A function which is `async` holds its arguments twice, and so does one which takes a future by value and pins it: plain functions which return `async move`, and futures pinned where they are made. Four signals of an exchange share one waker.

29 December, `log-cost`: a httplog line from 12.2k to 8.6k instructions (C 8.3k). Six of eight allocations a line are gone, the counters are read once a line, the header's date is made once a second. In CPU time little is gained (34.7 us a logged request, 35.9 to 37.3 before, C 24.6, quick builds): what is left is not the number of instructions.

29 December, `bulk-rest`: an upload of an HTTP/2 client cost 2.1 ms a MB, now 1.43 (C 1.2). The reference sends parts of an unfinished request with MSG_MORE; ours did not, so the 48 bytes left of each frame were a segment of their own. Copies left in the other paths are worth 0.01 to 0.05 ms a MB.

30 December, `code-data-placement`: where code and data lie is not what keeps the time above C's. No gain beyond the spread of a binary against itself (1 to 5%), at 40 and 400 connections, with and without a log: code or heap on 2 MB pages, glibc's tunables (tcache, top_pad, thresholds, one arena), cold blocks split from the functions. Relocations are paid once at the start. The machine has no performance counters.
What differs is how much a request touches (`footprint.py`): 521 lines of heap (33 kB), C 159 (10 kB); 525 lines written in a request's window, C 200; first-level misses 389 read and 230 written, C 272 and 86; code 151 kB, C 119. The allocator reuses the same blocks, so it is the size of the futures: `transfer::run` 96 lines, `receive_response` 78, libc's copies 71, `serve_request` 56, tokio's poll of the connection 47, `Parser::parse` 36, `Server::keep` 26.
CPU at saturation with 40 connections then 19.0 to 20.8 us, C 17.3 to 17.7; user time 9.6 to 10.4, C 7.8 to 7.9.

30 December, `filtered-bodies-rest`: instructions above a request without filters: `bwlim` on a POST 57.0k, now 43.4k (C 26.7k), on a GET 18.6k, now 16.8k (6.1k), compression 223k, now 217k (195k). CPU of the POST 165 to 170 us, now 135 to 160 (C 99 to 126).

30 December, `request-memory-last`: an active request from 8.6 to 8.4 kB, C 5.0; waiting for its connection 9.9 to 9.6, C 9.2. C's pools for one: stream and transaction 1288, connections and addresses 912, both h1s and h1c 800, tasks, connectors and descriptors 1056, session 184. Ours has about the same in each of these but the last two: the async state of the exchange, without the `Stream`, is 3.4 kB (`forward` 2984, of it the response 1168 and the request 336).
CPU did not move, nor what a request touches (491 lines of heap, 500 before). Next step: exchange-shape.

30 December, `h2-user-time` (release builds, ms of CPU a MB, C, before, after): upload of an HTTP/2 client 1.36, 1.27, 1.21 with 133 sends a MB instead of 196 (C 132); download 0.83, 0.95, 0.92; 10 streams 0.70, 0.75, 0.72; four threads, upload 1.03, 1.22, 1.17, download 0.65, 0.78, 0.74. A small request of an HTTP/2 client takes 57.3k instructions, C 45.0k, to an HTTP/2 server 57.7k, C 48.0k: spread over many functions, no single cause.
User time of downloads stays at two to three times C's: two copies a MB, where C reads from the server into the buffer it sends. HTTP/3 downloads: 4.64, C 2.91 (item quic-download-cost). Memory of an upload whose server does not read: HTTP/2 64 kB, C 85; ten streams a connection 52 each, C 22; HTTP/3 207, C 1124.

30 December, `quic-download-cost` (release builds, ms of CPU a MB of an HTTP/3 download, C, before, after): one stream a connection, four threads 2.28, 3.82, 2.88; one thread 2.73, 3.94, 3.09; ten streams 3.28, 3.65, 3.13. Two causes: a stream was not told that sending had made room for it until the next datagram arrived, which the peer holds back for up to 25 ms, so that a download stood still time and again (throughput 0.04-0.06 GB/s, after it 0.11-0.28, C 0.09-0.20); and the tree of sent packets moved 2.5 MB about for each MB sent. System calls a MB: `sendmsg` 92 (C 141), `recvmsg` 156 (C 369). With 2 % of loss 60 MB take 0.7-1.1 s, before 1.8-2.5, C 0.7-0.9.

30 December, `exchange-shape`: a body phase polled by hand is not worth its price and is not built. Bound taken with a stub in place of the body: the response's future from 1048 to 824 bytes, an active request 0.4 kB smaller (8.7 to 8.3 in a development build), for about 400 lines which repeat the generic body where most differences from C were found. Splitting the response into a future of its head and one of its body gave 0.1 kB for 75 to 180 instructions a request more: left out. An active request stays at 8.4 kB, C 5.0, a kept one touches 491 lines of heap, C 159.
What is left is the head of the response (752 bytes) and what lies around it (`forward`, phases): small steps in passing, no item of its own.

30 December, `quic-loss-upload`: no code changed. HTTP/3, C and ours: small responses 40 and 55 us of CPU with one connection, 26 and 36 with 40; 63.5k and 90.8k instructions through an origin. A MB down 9.45M and 13.0M instructions: encryption 2.7M and 2.85M, copies 0.2M and 0.9M (the body twice: into the parser's block and into the packet), allocator 0.9M. Datagrams under loss are as many as C's. Next: quic-request-cost.

30 December, `h2-request-cost` (instructions a request of an HTTP/2 client, C, before, after): one stream 45.0k, 57.1k, 55.3k; ten 37.6k, 49.9k, 49.6k; a hundred 46.8k, 48.9k, 48.6k. A second wake which was already stored gave the connection a turn with nothing to do (940), its timer is kept across turns (400), new streams of a turn are held inline (360), arguments of a stream's task once (240, and a waiting stream 12.8 to 11.9 kB, C 14.2). CPU time did not move beyond the spread. Above what HTTP/1 costs, ours still has 4.1k more than C: `session.for_stream` 490, `take_head` which removes the head block by block 490 (`Store::remove`), the rest spread out.

30 December, `send-together`: a server gets the head and the first data of a multiplexed client in one send, and parts of a request are held back (`MSG_MORE`) where C holds them. Of 150 random timings of an HTTP/1 request's parts 10 differ from C, 70 before (C from itself 5). CPU a MB with ten streams up 0.99 ms, before 1.16, C 1.18; a small request costs 120 to 150 instructions more.

30 December, 8459e2c, the optimised build under load (one thread; CPU us a request, C and ours): HTTP/1 with 40 connections 16.1 and 19.1, with 400 17.7 and 20.9; HTTP/2 to an HTTP/1 server, ten connections with 10 streams 16.6 and 16.3, with 100 streams 19.0 and 20.8 (22.7 a day before). System time is C's or less, user time 1.15 to 1.35 times. With 100 streams the origin sleeps for every sixth request, with C for every seventieth.

30 December, `large-config`: 5000 backends of two checked servers 109 MB (249 before, C 108 to 111), ready after 0.15 to 0.20 s (0.4 to 0.5, C 0.19 to 0.23); one backend of 10,000 checked servers 79 MB (198, C 86). The gain came from two things which cost nothing at rest now: the run of a health check, 11 kB a server, and room for servers added at run time, 1.3 kB in every list. Every request saves some 300 instructions.

30 December, `quic-request-cost`: a small HTTP/3 request takes 60,600 instructions where the proxy answers and 87,200 where a server does (64,600 and 92,000 before; C 44,000 and 63,500), 25 allocations instead of 34. By step (`steps.py` of compare-quic-interop, C and ours): timers, wakes and scheduler 8,300 and 17,300; stream engine, rules, log and counters 14,400 and 23,600; server side 6,000 and 9,100; all of QUIC and HTTP/3 together 3,500 more. What is left is thus outside QUIC: in how often a task is polled for one request, and in the stream engine which every protocol shares.

30 December, `large-tables-cli` (`stall.py`: the longest wait of a small request on the same thread, one thread, release builds, C and ours): `show stat` with 10,000 servers 1.8 and 0.5 ms (ours 109 before in a debug build, now 6), as JSON 1.9 and 0.8. A million `set table`, a command a line, 3.10 s and 2.78 s of CPU (before 9.5 to 10.3). The expiry of a million entries held a thread for 30 ms because glibc sorts what was freed at the next large request: it is now asked to every eight buckets.

30 December, `rules-cost` (`rules_cost.py`, instructions per request, C, before and after): 100,000 networks in a map 29.6k, 71.2k and 40.0k; dates 89.4k, 198.4k and 124.9k; encoders 88.7k, 196.0k and 125.4k; variables 144.1k, 196.7k and 169.0k; a Lua converter 70.5k, 152.5k and 105.8k; a Lua loop 727k, 1165k and 985k. A plain request is 25.9k and 34.6k, which is in each of them.

30 December, `task-runs`: ours does not run more often than C. Tasks a request, one and forty connections, C and ours: HTTP/1 6.0/6.0 and 3.0/4.7, HTTP/2 8.0/8.0 and 5.0/4.7, HTTP/3 8.0/8.0 and 6.1/5.6 (`counts.py` of compare-http-exchanges). The gap in user time is in what a run costs. Ours registers 0.65 to 2.7 timers a request; taking the idle and read deadlines of HTTP/1 out altogether changed nothing (quick builds, 40 connections: 26.6 us, with them 26.7 and 27.1, C 17.8), so one timer a task is not built. The one call which finds nothing and which C does not make is the look at a kept server connection before an HTTP/2 or HTTP/3 stream uses it (a `recv` with EAGAIN); without it one which the server has closed may be used.

30 December, `long-answers-rest` (`stall.py`, quick builds, the longest wait of a small request on the same thread, before, after, C): `show ssl sni` with 5000 lines 110, 3 and 2 to 5 ms, `show ssl ocsp-response` 64, 4 and 3, `show resolvers` with 5000 sections 9, 2 and 1. CPU of `show table` with a million entries 1.05, 0.74 and 0.79 s, of `show stat` with 10,000 servers 50 to 80, 40 and 60 ms. Without tokio's `process` feature a running external check takes no descriptor and each thread one less.

30 December, a kept HTTP/1 request in the build with a profile, 40 connections, C and ours: 39.2k and 37.0k instructions, yet 17.3 and 19.9 us of CPU, all of the difference in user time. Simulated misses a request: code 1930 and 2520, data 310 and 620, branches 350 and 460; three fifths of ours of the code are in `transfer::run`, `receive_response` and `serve_request`. tokio takes about an eighth of the instructions. Laying the code out anew with LLVM's BOLT (instrumented, the same training, `ext-tsp`, `cdsort`, cold parts split off) took a third of the taken branches away, but only 1% of the code misses and nothing of the CPU (12 rounds: 21.0 and 20.8 us with 40 connections, 24.3 and 24.5 with 400). It is not used.

30 December, `side-protocols-cost` (release builds, one turn each on a loaded machine; C, before, after): teaching a million entries to a peer 2.1 to 3.3, 7.9, 1.6 to 2.8 s, as each read and write waited for tokio's next millisecond (`timeout(Duration::ZERO, ..)` is not at once); the longest wait of a small request beside it with ten tables 13 to 20, 204, 12 ms; SPOE with a late agent and 1000 requests waiting 177, 435, 174 us a request and 48, 65, 47 MB. Above C still: hits of the cache with 100 kB 42 and 73 us, a learning peer 1.4 times.

30 December, `samples-speed` (`rules_cost.py`, instructions above a plain request, C, before, after): header fetches 49k, 68k, 51k; cookies 71k, 103k, 76k; string converters 63k, 89k, 59k; `regsub` 154k, 251k, 152k; chained variables 176k, 223k, 169k; captures 14k, 24k, 16k.

30 December, `lua-speed` (release build, us of CPU above a plain request, C and ours): an action which does nothing 38.6 and 34.9, fetches 38.0 and 38.5, a loop 55.7 and 56.8, garbage 247 and 267, services 12.5 and 17.3, patterns 24 and 35, methods 172 and 316, `sort` 67 and 137, floats 77 and 169. Before it computation took 1.5 to 2.3 times C's instructions. Calls keep a factor of two in time which neither instructions nor simulated misses show.

30 December, `external-checks-load`: `Command::spawn()` waits until the program runs (4 ms, 25 at the 99th percentile under load), so 600 checks due at once held a thread for 1.5 s; now one is started a turn and another request waits 15 to 56 ms (C 33 to 925).

30 December, `many-headers` (release builds, one thread, us a request, C, before, after): 97 header lines 13.6, 27.7, 21.6; without them 8.8, 15.8, 13.0; a browser's headers with 40 connections 18.4, 24.9, 24.4. The parser alone takes 0.56 to 0.65 of its time before, and as many instructions as C's for 97 lines. So the rest of the gap of a usual request, some 6 us, is not in the parser.
A longest prefix among 100,000 `path_beg` patterns: a hash for each length 110 ns, a search in a `BTreeMap` 200 to 240, so the hashes stay.

30 December, `cache-cost` (release builds, us a hit, C, before, after): 1 kB 12.2, 11.4, 13.1 (one run after); 100 kB 35.7, 53 to 59, 44.3; 5 MB 2260, 3000 to 3100, 2054. Each 16 kB went out as two sends and was copied; now blocks move, and 5 MB take 308 sends (before 586, C 307).

30 December, `spoe-peers-rest`, instructions, C, before, after: SPOE one message a request 67.8k, 84k, 76.7k, five 74.9k, 100k, 88k; a peer which learns 100,000 entries 302M, 720M, 616M, one which teaches them 184M, 303M, 253M. The future of an exchange is made in place, and messages of a teaching peer are written into kept buffers.

30 December, 5b1a671, the optimised build under load (one thread, medians of six rounds, us of CPU a request, C, the build of the morning, this one): a browser's headers with 40 connections 20.7, 23.5, 22.1, with 400 26.9, 26.0, 26.0; small headers 17.7, 19.9, 20.2 and 23.9, 23.8, 23.4. So with 400 connections ours is level with C or better, with 40 it takes 1.07 to 1.14 times C's.

30 December, `lua-calls`, CPU of a script against liblua, before and after: closures 1.83 and 1.30, methods 2.2 to 2.5 and 1.7 to 2.15, `sort` 2.28 and 1.93, varargs 1.62 and 1.20, `pcall` 1.40 and 1.18, `math.sqrt` 2.34 and 2.08, floats 2.83 and 2.19, strings 2.0 and 2.0. Counting the holders of a prototype and of a library function at each call (atomic operations) was the largest cause.

30 December, `log-then-release`: from the response to the line of the access log, median and 99th percentile in us (release builds, `log_gap.py`): C 22 and 67, before 33 and 175, after 21 and 79. A request which closes its connection runs 67.4k instructions, C 55.7k; a kept one 45.8k and 40.3k (builds without a profile).

30 December, `external-checks-fork` (600 servers a second for 8 s, CPU s of the proxy, C, before, after): one thread 1.6 to 1.8, 1.8 to 2.2, 0.7; four threads 2.4 to 3.0, 5.05, 1.1 to 1.3. A fork copies the page tables and every thread then faults on its next write (158k to 485k faults); `clone(CLONE_VM | CLONE_VFORK)` borrows the memory until `exec()` (3k).

30 December, `resolvers-start` (release builds): 5000 server names resolved at start take 1.2 s in every run, as in C; before, 1.2 to 6.2 s. Neither sets `SO_RCVBUF`, so some 256 answers fit in the socket, and ours changed servers between reads while answers were dropped: read until the socket is empty, then apply 100 at a time.

30 December, `lua-service-memory`: largest memory in MB of 100 clients which ask a service for 1 MiB and reset, before, after, C: 711, 42, 248 where all get the same string (ours keeps equal strings once), 236 after and 332 in C where each gets its own. A waiting `send` held a copy which the collector did not know of. A loop of `math.floor` costs what liblua's does (before 1.3 to 1.8 times), math and strings mixed 1.2 to 1.4 (2.2 to 2.5).

30 December, `zero-timeouts` (`maxconn 1`, the proxy closes first, time until the next connection is taken, median ms; before, after, C): HTTP/2 1.31, 0.087, 0.092; FastCGI 1.50, 0.094, 0.058; a refused log connection 1.16, 0.15, 0.088.

30 December, `request-misses` (the optimised build 5b1a671, us of CPU a request, C and ours): 40 connections 16.7 and 20.1, 100 connections 16.7 and 18.7 to 19.3. A request touches 701 data lines and writes 509, in C 374 and 199. The origin is woken 0.135 times a request behind ours and 0.059 behind C. Another allocator and other pool sizes give nothing.

30 December, `tables-spoe-rest` (instructions an entry of a table which a peer learns, before, after, C): 3815, 3126, 2675; storing the entry 1730, 1218, 865. Order and expiry are sorted chunks now: an append takes 15 ns, in a `BTreeMap` 100. Memory of 100,000 learnt entries 25.7 MB before, 22.4 after. SPOE with 1000 exchanges waiting: as many instructions as C, but twice the data write misses.

30 December, `request-batches`: a turn of a thread is 280 tasks and 200 events now, as in C (tokio's 61 and 1024), which changes neither CPU nor latency beyond the spread. What wakes the origin more often behind ours is the order within a turn: with 100 connections C sends 30 requests in a row, then the responses, ours 8.

30 December, `lua-calls-rest`, CPU over liblua, before and after: calls 1.65 and 1.11, methods 2.05 and 1.51, recursion 2.09 and 1.42, `upper` 2.05 and 1.13, `rep` 1.87 and 1.14, `tostring` 1.34 and 1.06, `format` 1.82 and 1.70, `sort` 2.03 and 1.94, long strings 2.66 and 2.54. After a `debug.sethook`, and with `getinfo` at each level, deep recursion took quadratic time (over 15 s); now as long as in liblua.

30 December, `request-state` (quick builds, before, after, C): an active request 8.5, 8.0 and 5.0 kB; lines of data a request touches 787, 779 and 371; instructions of a kept request 51.3k, 50.9k and 40.3k; no change of CPU beyond the spread. What is left is thin and everywhere: `forward` holds 2.7 kB (the response's future 952 bytes, `send_request` 360, the client halves 256, driving both 200), `Stream` 1320, the session 328, the registry entry 344. Boxing rare parts gives no more; less memory needs another shape of the exchange.

30 December, `teach-wait`: a small request beside a peer with a million entries waits as long as in C (p99 0.30 and 0.29 ms, asked in the same seconds); the 4 to 6 ms seen before were the machine's. Measure both programs in the same window, never one after the other. Learning a million entries takes 0.96 s of CPU, C 0.73.

30 December, `lua-strings`, CPU over liblua, before and after: many different long strings 3.13 and 0.63, `rep` of 100 bytes 1.9 and 0.35, equal long strings 0.46 and 0.76, `sort` 2.0 unchanged. Strings over 40 bytes are objects of their own as in liblua, so `tune.lua.maxmem` is reached where C reaches it. The price is memory where many hold the same text: 100 clients which wait for 1 MiB each 42 MB before, 244 after, C 239; with a text of their own 179, 255 and 350.

30 December, `cache-cost-rest`, CPU per request in us, C, before, after (two runs each; the older cache figures were mostly hits and do not compare): storing 100 kB into a full cache 129-145, 132-140, 125-130; replacing 1 kB 27-28, 38-42, 35-37; filling 100,000 objects 27-29, 43-51, 40; hits among 100,000 16-17, 24-27, 21-24; a hit with `vary` 15, 22, 20; a hit of 100 kB 37, 48, 47. Without the cache rules ours is already at 31 to 23 and 26 to 20 there, so most of the rest is the proxy's.
A full cache of 1 kB objects holds 73 MB (84 before, C 98); one of 100 kB objects 96 to 104 (C 98). What is left of a large hit is a new 16 kB `Vec` and a copy for each chunk (`Store::push_data`).

30 December, `peers-learn`: keys up to 22 bytes and five words of data lie in the entry. Resident memory with a million entries 203 MB (253 before in a quick build, 210 now, C 271). Bytes an entry of a string table, C, before, after: short key and one counter 322, 243, 191; key of 65 bytes 323, 287, 270; long key and eight kinds of data 372, 324, 332. A lesson of a million entries takes 1.3 times as long as in C with our learner, 1.45 with ours at both ends, at level CPU time.

30 December, `response-order`: the responses of a turn go out behind its requests, as in C, by one task a thread which wakes them all. Quick builds, one thread, us of CPU a request, before, after (C, of another run): 10 connections 33.5, 31.1 (22.7); 40: 25.6, 22.7 (17.4); 100: 26.0, 22.4 (17.2); 400: 27.8, 27.2 (19.9); 1: 98, 96 (48). The origin is now woken as often as behind C. What is left at 40 connections is user time, 14.7 to 7.8. A second trip through the run queue for each response gave a third to a half of this.

31 December, 3fc9f49, the optimised build under load (one thread, medians of six rounds, C, the build of the day before, this one), CPU in us: 1 connection 80.6, 78.6, 78.9; 40: 16.1, 19.0, 17.3; 400: 18.2, 21.1, 20.7. p50 at 40 connections 655, 782, 710 us, at 400 11.1, 15.8, 15.9 ms. At 40 connections the ratio went from 1.18 to 1.07, what is left is user time (8.0, 9.7, 9.8). At a fixed rate HTTP/2 over TLS has a p99.9 twice C's in three runs (21 to 39 ms, C 10 to 18); it was 1.1 to 1.5 times the day before.
An idle connection is 1.6 to 1.7 kB (C 1.3) with 500, 2000 and 8000 of them; the 2.4 to 2.7 kB which `performance.py` gave until now had the program's own code in it.

31 December, `fcgi-ends`: a FastCGI request which is kept 101.0k instructions, now 89.7k (C 69k); the application's rules were copied for every stream. CPU is 14 to 50% above C's in every kind measured, spread over `fcgi/`, the allocator and `stream/`.

31 December, `peers-lesson-time`: a lesson lasts as long as the learner's CPU time, the teacher is stopped by its receive window meanwhile: a million entries 0.89 s in ours, 0.66 in C (release builds); 5% less since. The rest is the search for a new key's place in the set.
31 December, `h2-last-reset`: an HTTP/1 client before an HTTP/2 server, C and ours, us of CPU: 1 connection 76.9 and 81.2, 40: 24.3 and 27.5, 400: 29.3 and 31.4. HTTP/2 over TLS at 4000 requests/s: p99.9 13.2 ms in C, 19.5 in ours, of which the first second with its handshakes is the cause; without it 3.4 and 3.9 to 5.2.
31 December, `lua-sort`: sorting and `gsub` with a Lua function run it without a trip over the run loop: CPU over liblua 2.0 before, 1.46 now for `table.sort` with an order function, 2.2 and 2.07 for `gsub`; every other row within 1% but `pcall`, 2.65 before and 2.80 now.

31 December, `tls-first-second`: the first second over TLS is the RSA signature (graviola has no AVX-512 IFMA; with it hidden from OpenSSL the reference is slower there than ours). us of CPU per handshake, C and ours: RSA 901 and 1020, RSA resumed 391 and 235, ECDSA 576 and 316, ECDSA resumed 409 and 229. 400 clients at once: the last is served after 313 and 417 ms with RSA, 246 and 245 with ECDSA, 185 and 173 resumed. A connection in its handshake holds 47 to 58 kB in C, 8 to 21 in ours.
31 December: every timer of ours fires one millisecond later than C's, whatever its length (`http-request pause 1ms`: 1.17 ms in C, 2.15 in ours; item `timer-rounding`). `ends-told` costs less than 0.1% of a request's instructions.
31 December, `tls-resume-name`: a client which comes back under another server name is resumed: 400 at once took 595 ms and 567 ms of CPU before, 198 and 184 now (dev builds), 173 and 101 in a release build, C 262 and 180.

31 December, `lua-calls`: methods cost 6% fewer instructions, the other scripts within 0.6% (pcall, varargs, metamethods 4 to 6% more time with the same instructions). Light requests beside 3 services which count, one thread, dev builds, median: C 0.6 ms, ours 1.3 before and after; the first version, which did not look at the sockets between two rounds, 16.

31 December, `lua-host-calls` (`host_calls.py`, release, us a call, C, before, after): `sf:path` 0.18, 0.32, 0.26; `src_port` 0.13, 0.28, 0.22; `get_var` 0.17, 0.33, 0.31. The boundary boxed a closure and copied the arguments, and fetches locked the state twice. Left: the interpreter's call path, copies in hap-sample's arguments and variables, header edits.

31 December, `timer-rounding`: every wait took a millisecond longer than in C (a 1 ms pause 2.33 ms at the median, now 1.39, C 1.28), as tokio and epoll each rounded up; deadlines are now armed at the millisecond C's `now_ms` names. Instructions of a request +0.3%. `epoll_wait` with 100 servers checked ten times a second 332 a second before, 259 now, 68 in C.

31 December, `table-insert`: keys of stick tables are found by hash and put in order when a table is walked. Bytes per entry 174 to 330 against 207 to 335 in C; a lesson of a million shuffled keys 1.31 s, 1.50 before. `clear table` and filtered walks give way after a millisecond: with one thread and 1M entries the slowest of 2,000 requests a second waited 632 ms during a clear before, 9 now, 516 in C. The first walk of a table never walked takes 0.7 to 1.0 s for a million, during which requests are served.

31 December, `lua-args-last` (instructions a call, C, before, after): `c:add` 2083, 3866, 3348; `req_hdr` 2588, 4675, 4137; `get_var` 1579, 2632, 2452; add and delete a header 5403, 6902, 6172. About 400 of each are the interpreter's own call, twice liblua's.

31 December, `smart-accept`: `bind` lines of HTTP frontends no longer acknowledge each packet at once, and a request whose body is still to come has it acknowledged at once. A client with Nagle's algorithm which writes head and body apart waited 44 ms for each request behind our proxy and waits 0.1 ms now, as with C.

31 December, `lua-long-work`: heaps of Lua above 4 MiB are collected in steps. Light requests beside a script which keeps a million tables and makes garbage, one thread: p99 80 ms before, 7.6 now, 118 in C; the longest 102, 15 and 157. The price is memory: 783 MB instead of 576 after repeated dumps of 500k entries (C 351), see `lua-memory`.

31 December, `cache-bodies`: bodies in the cache lie in 16 kB pieces which the next ones use again. Clients which give up amid bodies of 3 kB to 5 MB while entries expire (cache of 64 MB, 4 threads, 2 minutes): 98 MB and flat, as C; before 140 to 168. Instructions of a hit of 5 MB 3.01M before, 2.93M now, 2.22M in C (`cache-forward`).

31 December, `lua-memory` (quick builds; before, now, C): a million small tables 139, 116, 107 MB kept and 370, 241, 229 at the peak; six dumps of 500k entries 788, 471, 355 MB at the peak; states at rest with `nbthread 8` 9.6, 8.6, 18.8 MB for the whole process. Pauses as before. What is left: arenas do not shrink after a peak, and glibc keeps what was freed.

31 December, `burst-latency` (optimised builds, bursts, one thread, p50 in us; C, before, now): HTTP/2 to a server, 40 connections 705, 809, 756; over TLS 964, 1057, 950; answers of the proxy itself 380, 484, 396. With 200 connections to a server it got worse: 3868, 4167, 4834 to 6111. A finished answer is written by its stream as in C instead of behind all streams of the turn. The price is 5 to 20% of CPU per request in bursts, not under steady load (`burst-cost`).

31 December, `cache-forward`: hits larger than a buffer go from the cache to an HTTP/1 client's socket without the stream. Instructions (release; before, now, C): 1 MB 627k, 402k, 492k; 5 MB 2.93M, 1.76M, 2.22M. CPU at 5 MB 2.03 ms against 1.81 in C all the same (`cache-forward-h2`).

31 December, `accept-inline`: new connections with optimised builds (before the item, one thread, ours against C): plain 41.5k a second and 20.6 us of CPU against 38.6k and 17.6; TLS 3.2k and 160 us against 1.7k and 302. The "half of C's rate" of `accept-order` was the development build. System calls a connection: 10.6 against 10.0 plain, 36 against 44 with TLS.

31 December, `burst-cost`: letting HTTP/2 answers wait behind the requests of the turn, as C does, was built, measured and not taken. Quick builds had 4 to 17% less CPU in the clear; the shipped build has the same CPU (26.0, 27.1, 25.7 us at 40, 100, 200 connections before, 25.6, 26.9, 25.4 after) and a median 2 to 8% later in the clear, 1 to 5% sooner over TLS with 100 and 200. Also tried and worse: several streams of a connection which each write their answer.

31 December, evening, where the shipped build stands (one thread unless said, load about 11, us of CPU, C and ours): small requests 18.0 and 22.1 at 40 connections, 25.1 and 28.1 at 400; with 4 threads 20.9 and 22.7, 28.0 and 26.6; 1 MB in the clear 625 and 592, over TLS 758 and 1025 (`tls-bulk`); FastCGI 32 and 57 at 400 clients (`fcgi-cost`).

31 December, `tls-bulk` (quick builds, us of CPU for a response of 1 MB, C, before, now): HTTP/1 over TLS 742, 1033, 850; HTTP/2 over TLS 792, 1192, 1141 (`h2-download`). The cipher was the smaller part: ours dropped MSG_MORE on every TLS connection, so each record was a segment and a wake-up of its own, and the peer got parts at once which C holds back. AES-GCM alone, sealing 16 kB with VAES: OpenSSL 13.1 GB/s, graviola 10.8; without VAES 5.1 and 4.5; ChaCha20-Poly1305 2.9 and 1.0, for which no faster crate meets the conditions. Uploads over TLS cost less than in C (854 and 1033).

31 December, `fcgi-cost`: a kept FastCGI request makes C's system calls but took 1.5 times C's instructions (quick builds). Taking a kept connection without waking its task and lending buffers saved 7% of the instructions; CPU barely moved. The rest is spread over user time, with more L1 and indirect branch misses than C (`fcgi-cost-rest`).

31 December, `h2-download`, shipped builds, one thread, load 3, us of CPU a response, C, before, now (`before` has `tls-bulk`): 1 MB over HTTP/2 with TLS 692, 850, 725; over HTTP/1 with TLS 608, 633, 625 (1025 against 758 on the morning of that day, at a higher load); in the clear 500, 492, 542 (the path did not change, that is the spread); 16 kB over HTTP/2 with TLS 39.3, 36.3, 36.0, over HTTP/1 with TLS 32.3, 30.3, 30.3. A body from an HTTP/1 server is read straight into the frame of the client's connection, one copy in place of three (`h2-download-rest` for the rest).

31 December, `accept-last`: accepting without the lock shared by the threads, as C does, was built, measured and taken back. A new connection in the clear at 4 threads: C 23.8 us, with the lock 24.6, without 28.8 (quick builds; shipped builds 25.8, 24.5, 29.9); context switches a connection 1.69, 0.6 to 0.9, 1.3 to 1.8. A thread which was woken for nothing waits on the lock and is awake when the next connection comes. One thread: 17.9 us in C, 21.1 in ours; over TLS 295 and 184.

31 December, `filters-last` (quick builds, C and ours): a small GET through `bwlim` costs 6.1k instructions above one without a filter in C, 16.9k in ours; 1 MB through it 788 and 1024 us of CPU, without a filter 603 and 644 (`filter-cost`).

31 December, `thread-load` (optimised build, us of CPU a request, C and two copies of ours): HTTP/1 with 40 connections 16.4, 17.7 and 17.2 at one thread, 17.2, 19.3 and 18.7 at four; `leastconn` over 20 servers at four 37.7, 21.9 and 21.7; `maxconn 8` with a queue at four 285, 34 and 34. A new connection 17.3 and 18.0 at one thread, 26.4 and 23.6 at four. Nothing in ours grows with the number of threads more than in C: at four threads there is no futex, yield or wake-up write to speak of, and locked instructions take the same share of samples as at one (41.8% and 39.2%, C 26.4%).

31 December, `request-lines`: locks and counts off the way of a kept request, 361 locked instructions to 285 (C 210). Optimised builds, one thread, us of CPU, C, before, twin, after: 1 connection 44.5, 41.9, 41.3, 37.5; 40: 13.9, 15.1, 14.9, 14.4; 400: 15.7, 17.7, 17.5, 17.3; at four threads within the spread. Where the CPU goes, ours and C, us a request:

| part | 40 connections | 400 connections |
|---|---|---|
| kernel | 7.1 / 7.7 | 7.4 / 7.6 |
| our async functions / C's stream, balancing, queue | 2.0 / 1.9 | 3.1 / 2.2 |
| parsing, rules, messages | 1.5 / 1.9 | 1.7 / 2.0 |
| tokio, all of it / C's poller, scheduler, timers | 1.1 / 0.9 | 1.4 / 0.9 |
| locks | 0.6 / - | 0.6 / - |
| drops | 0.5 / - | 0.6 / - |
| allocator | 0.4 / 0.7 | 1.0 / 1.8 |
| clock reads | 0.3 / 0.0 | 0.2 / 0.0 |

So the gap is in user space and in no single part. An own event loop can save at most the whole of tokio's row; if it costs what C's does, 0.3 to 0.5 us. 150 more lines of memory touched a request cost 0.3 us in C and 0.7 in ours when the misses overlap, 3.6 and 5.1 when each depends on the last. The code depends on tokio in 149 files: 156 task starts, 149 `select!` (78 with a fixed order), 114 `yield_now` whose order in the queue is behaviour, `Instant` in 109 files, `AsyncFd` in 6 files of hap-net.

31 December, prototypes of the event loop (small keep-alive HTTP/1 proxies with rules, about 20 counters, three timeouts and a UDP log line; one core; machine load 4 to 13, a copy differs by up to 1 us). They do much less than a product, so compare them with each other. us of CPU a request at 40 connections, at a fixed 10,000 requests a second, and at 400:

| | 40 | fixed rate | 400 | system calls |
|---|---|---|---|---|
| C | 21.0 | 23.9 | 22.1 | 4.3 |
| ours | 20.6 | 23.9 | 22.5 | 4.1 |
| tokio | 17.3 | 18.8 | 12.0 | 4.1 |
| own loop, epoll | 16.4 | 16.8 | 11.7 | 4.1 |
| tokio, sends after all reads | 14.3 | 15.6 | 12.3 | 4.1 |
| own loop, epoll, sends after all reads | 14.5 | 15.2 | 11.0 | 4.1 |
| io_uring, single shot | 12.1 | 14.1 | 10.8 | 0.2 |
| io_uring, multishot and provided buffers | 12.5 | 14.0 | 10.2 | 0.1 |
| io_uring receives, sends by system calls | 13.8 | 14.7 | 12.5 | 2.1 |

- An own loop with epoll is worth about 5% of a prototype, an estimated 0.5 to 1 us of ours at most: not worth it for its own sake.
- Sending after all reads is worth more than that, because origin and client sleep less; ours does this already (`stream/turns.rs`).
- io_uring gives 1.5 to 2.7 us beyond that. Four system calls saved explain only 0.3 of it; the rest is unexplained, and waking another core is dear in this virtual machine. Receiving through the ring alone gives little.
- Containers often forbid io_uring (seccomp, `kernel.io_uring_disabled`), so epoll must stay as well.

31 December, `h1-bulk`: between two HTTP/1 connections without filters a body is read straight into the buffer it is sent from. Shipped builds, us of CPU for 1 MB, C, before, after (with `request-lines`): TLS upload 830, 903, 620; TLS download 1103, 1025, 952; clear-text download 517 to 553, 446 to 455, 462. 68 sends a MB for uploads, 128 before. p50 of small requests beside such transfers is still about twice C's (`h1-bulk-rest`).

31 December, `h2-download-rest`: a stream alone on its HTTP/2 connection writes its frames itself. For 1 MB: polls of tasks 81 to 25, wake-ups 103 to 28, instructions 604k to 459k. Shipped builds, us of CPU over TLS, before, a copy of it, after, C: 1 MB at four threads 700, 700, 679, 651; 100 kB 102, 102, 97, 94; 16 kB 45, 44, 43, 42; at one thread 1 MB varied from 750 to 1067 in every build, which decides nothing.

1 January 2027, trial of io_uring in the product (tokio beneath, optimised builds without a profile, medians of 8 rounds, us of CPU a request). `queue`: sends queued and made by `send` when the thread is about to sleep; `ring`: the same queue through io_uring.

| | C | ours | a copy | queue | ring |
|---|---|---|---|---|---|
| 40 connections | 20.7 | 23.8 | 23.9 | 22.5 | 22.7 |
| 400 connections | 24.6 | 28.8 | 28.3 | 26.5 | 26.0 |
| 40 at 10,000 a second | 27.1 | 32.0 | 32.1 | 30.2 | 30.8 |
| 1 MB, 40 connections | 558 | 541 | | 590 | 595 |
| 4 threads, 40 connections | 23.2 | 27.9 | | 27.0 | 26.6 |

**Result: neither io_uring nor an event loop of our own is built.** The ring removes 2 of 5 system calls a request and no CPU; only with client, proxy and origin on one core does it gain (2 us). The prototype's gain did not carry over. The queue gains without it, for a reason not yet known (`send-order`), but delays what can be seen from outside.

1 January 2027, `request-thin`: the clock is read once for up to 32 polls (8.4 reads a kept request to 0.7), each set of counters is locked once, the shared state is lent and not counted, one poll fewer. Locked instructions 285 to 215 (C 215), instructions 36.9k to 35.2k (C 39.3k). Shipped builds before the bulk items, us of CPU a request:

| | C | before | a copy | after |
|---|---|---|---|---|
| 1 thread, 40 connections | 15.9 | 17.1 | 17.2 | 16.0 |
| 1 thread, 400 | 18.2 | 21.6 | 19.6 | 18.5 |
| 4 threads, 40 | 17.8 | 19.7 | 19.7 | 18.5 |
| 4 threads, 400 | 17.4 | 19.3 | 18.7 | 17.0 |
| HTTP/2 client, 1 thread | 16.2 | 15.7 | 15.5 | 14.7 |
| HTTP/2 client, 4 threads | 15.4 | 16.5 | 16.1 | 15.2 |

1 January 2027, `checks-cost`, ms of CPU a second for 1000 servers, builds with one profile, C / before / after / a copy of before: tcp every 100 ms at one thread 143 / 194 / 156 / 206, http 262 / 307 / 256 / 291, at four threads tcp 222 / 214 / 191 / 201, http 462 / 375 / 368 / 411; TLS every 2 s 334 / 182 / 175 / 191. Every 2 s in the clear nothing beyond the spread. The future of a check was 11 kB and is 3.4. Left: `checks-rest`.

1 January 2027, `hit-cost`: a service's head and answer change hands as whole messages. Instructions of a cache hit 44.0k to 39.5k (C 37.1k), stats page 100.9k to 96.6k (C 101.6k). Release build at 40 connections under some load, us of CPU, C and ours: cache hit 9.0 and 16.0 at one thread, 9.8 and 10.8 at four; `http-request return` 7.1 and 7.7, 8.4 and 9.0; stats page 33.9 and 36.2, 30.5 and 36.0. **The build explains most of it**: the shipped build of the state before takes 10.1 us a hit against 8.7 in C at one thread, 9.6 and 8.9 for `return`. Gaps are only to be believed from a build with the profile.

1 January 2027, `h1-bulk-rest`: small requests beside 8 transfers of 1 MB wait for the turns of those. Between two looks for events C reads 8 times (128 kB, 54 us), ours read 32 times (512 kB, 274 us). A turn is now two reads where small exchanges passed within the last second, else four. p50 us, C / before / after (quick builds, `h1mixed.py`), one thread: beside downloads 669 / 1271 / 909, beside uploads 703 / 1170 / 840; CPU a GB of downloads 475 / 494 / 505 ms. One read a turn has C's p50 and costs 15 to 20% more CPU for the bulk: not taken.

1 January 2027, `queue-cost`, a server with `maxconn 8`, us of CPU a request, C and ours (release build without the profile): one thread 20.7 and 25.0 at 40 connections, 20.2 and 27.3 at 400; four threads 146 and 38.9, 79 and 39.2. No cost was removed; the cause at one thread is smaller batches and one more poll of each stream after the grant (see the skill).

1 January 2027, `hit-time`, shipped builds: the proxy's own answers count as small exchanges. Beside 1 MB downloads `return` has a p50 of 474 us in C, 398 before, 344 after; beside uploads 473, 431, 334. Cache hit at one thread and 40 connections 8.4, 10.3 and 8.2 us of CPU, a copy of the state before 10.3; the other loads are within the spread. The chain of filters went from 5.3k to 4.4k instructions a hit.

1 January 2027, `h1-bulk-last`: letting only 2 or 4 of 8 bulk transfers back between two looks for events shortened a turn from 150 to 40 us, cost 20 to 30% more CPU a GB and gave no better p50 for small requests: dropped. Stalled transfers, kB each of 900, C / before / after: download unread 11.6 / 16.4 / 13.6, paused 8.0 / 12.1 / 12.7, upload paused 5.7 / 11.5 / 11.5, unread 21.1 / 30.3 / 28.2. System time of clear-text downloads is level with C's. HTTP/2 has the largest waits beside bulk: `bulk-turns`.

1 January 2027, `h2-bulk-last` (shipped builds, medians of 3, ms of CPU a MB, C / before / after): downloads of 100 kB .936 / .893 / .905 with one thread and .881 / .807 / .801 with four, of 1 MB .784 / .756 / .769 and .580 / .565 / .526; uploads of 100 kB 1.553 / 1.293 / 1.283 and 1.398 / 1.198 / 1.194. Small HTTP/2 requests beside large ones: p50 1144 / 374 / 368 us, p999 14.8 / 18.3 / 18.6 ms. Stalled clients still hold 1.2 to 1.6 times C's memory: `bulk-turns`.

1 January 2027, `request-thin-rest` (shipped builds, CPU us, C / before / after): keep-alive with one thread 15.5 / 15.8 / 15.6 (40 connections) and 18.5 / 18.7 / 18.3 (400); a queue of `maxconn 8` with one thread 18.6 / 19.8 / 18.4 (40) and 17.4 / 19.8 / 19.8 (400), with four 155 / 32.8 / 31.4 and 48.1 / 33.7 / 31.2. A tracked request 14.6 / 15.0 / 15.1 with one thread and 17.5 / 18.6 / 19.1 with four: `track-cost`.

1 January 2027, `p99-threads`: at fixed rates of 20k and 100k requests a second the p99 of cache hits and `return` with 2 and 4 threads shows no repeatable gap (100k, 4 threads: C 2.8 and 1.4 ms, ours 1.8 and 1.6). At saturation with 4 threads ours is 1.3 to 2.3 times C's, where the kernel puts two threads of ours on the cores of the load generator and none of C's. With one thread a core cache hits are level (1.35 ms, C 1.6) and `return` is 1.3 to 1.4 times C's. Why C's threads settle two a core is not known.

1 January 2027, `track-cost` (release builds with a profile): instructions above an untracked request, C / before / after: `track-sc0 src` with a rate and a `deny` 1564 / 2923 / 2193, three counters 3939 / 6415 / 5600, `stick on src` 1301 / 4371 / 1645; allocations 0 / 3 / 0, 0 / 5 / 2, 1 / 10 / 0. CPU of `stick on` with 1, 2 and 4 threads 15.0, 13.8, 15.0 us in C, 15.6, 16.0, 16.9 before, 14.8, 14.6, 16.1 after. An entry of a million: 224 bytes in C, 174 in ours (`ip`), 288 and 222 (strings). Left: the grant of a queue is sent under the backend's lock (`serve_next` in server/queue.rs); to send it behind the lock needs another channel, or `Ticket::leave` loses a slot.

1 January 2027, `accept-rest`: an accepted socket is registered with the poller when it first has to wait. System calls a new connection with 1, 2 and 4 threads: C 7.01, 9.82, 10.70, before 8.34, 9.94, 9.80, after 6.29, 9.16, 8.91. CPU a new connection in the clear (shipped builds, C / before / after) 15.7 / 16.8 / 16.6 us with one thread and 26.9 / 22 / 18.9 with four; over TLS 1.3 428 / 227 / 217 us. HTTP/2 29.8 / 31 / 32 and 30.0 / 32.8 / 34.7 (`new-connections`).

1 January 2027, `fcgi-cost-rest`: a read of FastCGI records is no longer moved up after each of them. Instructions of a kept request with records of 8 kB (C / before / after): 1 kB 69.2k / 73.7k / 73.3k, 100 kB 135.8k / 190.4k / 168.3k, 1 MB 693k / 1254k / 1048k; CPU time did not measurably change and is 10 to 30% over C in many rows. An idle pair holds 4.8 kB, before 6.9, in C 3.4 (`fcgi-body-copies`).

1 January 2027, `quic-cost-now` (`performance_h3.py`, shipped build, C / ours, one thread unless said): HTTP/3 costs 500 / 335 us of CPU a new connection, 2.01 / 1.93 ms a MB down, 2.09 / 1.90 ms a MB up, 19.5 / 24.5 us a small kept request; with four threads 655 / 410, 2.53 / 2.25, 2.56 / 2.12 and 37 / 33. Idle connections hold 34.0 / 34.7 kB, stalled downloads 103 / 86. Small requests beside downloads of 10 MB wait longer than in C: p50 .42 / .77 ms (`h3-beside-bulk`).

1 January 2027, `cache-forward-h2`: a stored body lies in pieces of 256 kB, and a hit fills a piece of the client's side from as many as it takes. Shipped builds, one thread, 7 rounds, CPU us a hit, C / before / twin / after: 1 MB over one connection 422 / 364 / 361 / 368, over eight 334 / 318 / 330 / 312; 100 kB 38.6 / 35.4 / 33.6 / 35.4. `saturate.py` with SCENARIO=cache holds objects up to 16 kB only: larger ones need `total-max-size 64` and `max-object-size`.

1 January 2027, `bulk-turns`: an HTTP/2 connection which has read its share lets the thread look at its sockets before it reads on, where small exchanges are about. Small requests beside 8 uploads of 1 MB over HTTP/2, one thread, C / before / after: p50 1828 / 7228 / 2341 us, p99 10.3 / 19.0 / 9.0 ms, the uploads 840 / 676 / 788 MB/s at 675 / 748 / 694 ms of CPU a GB. Beside downloads from HTTP/2 servers p50 3575 / 8558 / 6241 (`bulk-turns-rest`).

1 January 2027, `fcgi-body-copies`: a crude build which passes FastCGI bodies on without any copy (shipped build, 40 connections, 10 rounds, CPU us a request, before / twin / C / trial): 100 kB 78 / 85 / 68 / 78, 1 MB 810 / 828 / 660 / 748. So the copies are not what 100 kB cost more than in C, and the change was not made (`fcgi-many`).

1 January 2027, `fcgi-many`: 400 requests of 100 kB at once on multiplexed FastCGI connections cost 126.8 us of CPU each, 93.8 in C. 18 of the 39 us which a profile shows between them are the stream and the session, not the FastCGI connection (`stream-records`). 1000 clients at 10000 small requests a second: p99 59.3 and 53.0 ms, so the gap of before (187 and 97) is gone. An idle FastCGI pair holds 4.6 to 4.7 kB, 4.9 before and 3.4 in C.

1 January 2027, `bulk-turns-rest`: a connection to an HTTP/2 server and a pipe of `mode tcp` end their turn behind one or two buffers where small exchanges are about. Small requests beside 8 transfers of 1 MB, one thread, p50 us, C / before / after: HTTP/2 servers down 2227 / 3357 / 1624 (five rounds), `mode tcp` down 1004 / 2840 / 1157 and up 1419 / 3106 / 1908; CPU a GB of `mode tcp` down 484 / 384 / 425 ms. A small kept request costs what it did (`stalled-memory` has the rest).

1 January 2027, `checks-batches`: while a thread serves clients its checks start one at a time and it looks at its sockets after every sixteen. Light requests beside 1000 servers checked every 100 ms, one thread, six alternating rounds, ms, C / before / twin / after: p50 0.117 / 0.122 / 0.118 / 0.102, p90 0.568 / 0.284 / 0.331 / 0.191, p99 1.652 / 1.870 / 1.678 / 0.332. CPU of checks without clients is above C's (`checks-idle`).

1 January 2027, `h2-updates-left`: since `bulk-turns-rest` window updates queued while earlier ones waited stayed behind on connections to HTTP/2 servers, and 1000 requests of 1 MB over 20 clients lost up to 939 to `timeout server`; none of 11,000 since. `crates/haproxy/tests/h2_server_bulk.rs` fails without the change. No timing run had counted lost requests: each does from now on.

1 January 2027, `stream-records`: a stream with a filter asks for its chain's wishes without a box a record. Instructions, before / after / C: a FastCGI record 9,983 / 9,495 / 6,476, 1 MB 1,348k / 1,283k / 889k; 400 multiplexed requests of 100 kB, CPU us each, before / twin / after / C 151.5 / 139.0 / 128.0 / 101.5 (`stream-records-rest`).

1 January 2027, `cache-hit-rest`: the cache stores a body from where it lies. Instructions of storing, C / before / after: 1 MB 1,090k / 1,459k / 1,087k, 20 kB 74.7k / 81.5k / 73.6k. Hits of 1 MB over one HTTP/2 connection 540 / 594 (twin 653) / 598 us of CPU, over eight 459 / 492 (445) / 427. Ten streams of 40 kB cost about 2 us more a request than before, in both runs, not explained (`cache-hit-last`).

1 January 2027, `quic-in-flight`: data of a stream which was released while it was under way is credited to the connection up to the stream's final size. Connections to HTTP/3 servers whose downloads are broken off stopped after 7 to 14 transfers before, and do not since; ordinary transfers, 0 of about 4,900 failed on both sides.

1 January 2027, 17:45, the record of `port/performance.jsonl` at a machine load of 3.4: p50 of ours over C's between 0.76 and 1.03 in ten rows, p99 between 0.74 and 1.26, CPU a request between 0.88 and 1.12.

1 January 2027, `new-connections`: closing an HTTP/2 connection zeroes no buffer and gives its read buffer back. Instructions, C / before / after: HTTP/2 with one request 37.9k / 55.1k / 49.8k, with five 135.4k / 158.8k / 149.0k; HTTP/1 with five 106.6k / 97.8k / 93.3k. No gain in CPU time beyond the difference of two equal builds. HTTP/1 with five requests at one thread costs 89 us, 76 in C, though ours runs fewer instructions (`short-kept`).

1 January 2027, `filter-cost`: no turn is given up after a write where the filters would find nothing. 1 MB through `bwlim-out`, `epoll_wait` a request, C / before / after: one connection 72 / 97 / 18, eight 14 / 22 / 3; CPU 814 / 807 (twin 852) / 761 and 621 / 672 (754) / 649 us. Compression of 1 MB over eight 826 / 1006 / 587 us.

1 January 2027, `checks-idle`: a thread runs the checks which fall due next to each other. 100 servers every 100 ms, four threads, no client, context switches a second and CPU ms a second, C / before / twin / after: 340 / 400 / 443 / 185 and 25.3 / 30.3 / 30.2 / 22.4.

1 January 2027, `h3-beside-bulk`: C sends one buffer of a stream a connection and loop, ours more. Passing the loop after a buffer brought ours to C's figure and answered small requests beside downloads no sooner, so it was not taken. The cause with four threads is open (`h3-small-rest`).

1 January 2027, `short-kept`: the 13 us a connection with five requests which `new-connections` named are the machine's: two copies of one shipped build differ by up to 16 us, and four comparisons had ours once above C and three times below or within that. One `epoll_ctl` more than C before the close stays (0.25 us): under tokio 1.55 a registration whose descriptor is closed first is never given back. Waiting for room to write is registered from the accept on and reports at once, one `epoll_wait` a connection where they come one at a time. HTTP/2 with one request: 50.1k instructions, 37.9k in C, no difference in time.

**checks-pace, 1 January 2027: built and not taken.** Checks paced by each thread's own connections instead of the process's.
With one idle client and 100 servers checked every 100 ms nothing changed beyond what two equal builds differ by, at 1, 2 and 4
threads. With 1000 servers: 352 to 288 context switches a second at 2 threads and 439 to 363 at 4 (C 1079 and 1966), for 138 to
155 and 145 to 158 ms of CPU a second (C 147 and 149). The figures of an older build, which seemed to show a gain, were from
before checks-idle.

**lua-call-cost, 1 January 2027.** A function which needs the proxy's data is answered inside the instruction loop of the Lua
machine, with a frame made and left directly. CPU us a call, C / before / after: converter `add` 0.151 / 0.252 / 0.221, `crc32`
0.109 / 0.178 / 0.127, the path 0.115 / 0.181 / 0.132, a variable 0.111 / 0.217 / 0.155, adding and deleting a header 0.331 /
0.444 / 0.321. Cutting the arenas back after a peak (89 to 35 MB after a million tables, liblua 106) was not taken: the full
collection took 36 ms instead of 16 to 20, in which the thread answers nobody.

**quic-servers-loss, 1 January 2027.** Transfers over HTTP/3 with 5 to 20% of the packets lost, reordered and abandoned
(`stall_seeds.py` of compare-quic-interop, 32 seeds, 12 s each): the sender now keeps both parts of a cut frame at 8 bytes or
more, and a part which is sent again counts its losses anew. Failed transfers, ours on both ends: 174 of 5592 before, 80 of 5912
after, 59 of them in one seed by the script's own time limit on a loaded machine. Without loss none failed before or after.

**filtered-copies, 2 January 2027.** Where most of a read is body the buffer it was read into becomes the message's, as C swaps
them. 1 MB through `bwlim-out`, C / before / after: one connection 668 / 612 / 567 us of CPU and 2137 / 2140 / 1668 us p50, eight
connections 553 / 520 / 494 and 4402 / 4036 / 3750. A client which does not read holds 55.0 / 40.8 / 20.6 kB. Small requests beside
compressed transfers: 878 / 1014 / 1006 us p50 on a quiet machine; the gap of a third measured before came from the load.

**cache-hit-last, 2 January 2027.** Ten streams of 40 kB hits on one HTTP/2 connection, user CPU us a hit: 17.7 in C, 22.0 in
ours, system 21.7 and 15.7: level in the sum. With large windows 8.7 + 6.5 and 9.2 + 2.6.

**h3-small-rest, 2 January 2027.** Kept small requests over HTTP/3, everything on one core, CPU us a request, C / ours: 1 stream 18 to
19 / 15.5 to 17, 8 streams 9 to 10.8 / 12 to 13.8, 64 streams 10 / 14 to 15 (item h3-many-streams). Without fixed cores one
binary gave 25 and 47. New full handshakes 440 / 320. Small requests beside 10 MB downloads paced to one rate: equal at one
and four threads; the 0.29 against 0.74 ms seen before came from C downloading less. An idle connection 34.1 / 34.6 kB, one with
a request which waits 56.0 / 42.7. A new connection takes 7 datagrams from C and 5 from ours, which is left so: how data is
put into packets is the sender's.

**retry-memory, 2 January 2027.** A request held for a layer 7 retry, kB each, C / before / after: POST of 15 kB 21.4 / 54.0 / 23.8, of
4 kB 21.4 / 21.5 / 12.9, GET 21.4 / 9.5 / 8.7; from an HTTP/2 client 31.0 / 57.6 / 27.6 with 15 kB.

**lua-arguments, 2 January 2027.** The list of a Lua call's arguments is kept for the next call. CPU us a call, C / before / after: `add`
0.153 / 0.207 / 0.207, `req_hdr` 0.167 / 0.249 / 0.227, `ipmask` 0.268 / 0.222 / 0.215, `crc32` 0.108 / 0.122 / 0.121. What is
left is a `ParseEnv` built for each checked call.

**h2-stalled-output, 2 January 2027.** An HTTP/2 client which takes nothing, kB a connection, C / before / after, 100 clients, shipped
builds: socket full with one stream 30 / 60 / 40 from the cache and 30 / 57 / 34 from a server; default window 19 / 20 / 23 and 19 / 21 / 18.
An emptied output buffer is given back, a blocked one holds what waits and no more, and data gets one buffer a stream, as in C.

**h3-many-streams, 2 January 2027.** What a connection keeps for its streams is behind pointers: kB an HTTP/3 connection, C / before /
after: idle 33.9 / 34.6 / 30.4, a request waiting 52.0 / 42.7 / 38.9, a stalled download 73.4 / 63.3 / 52.0. CPU of 64 streams at once did
not change: 10.4 us a request in C, 13.4 in ours. HTTP/3 pays nothing extra for handing requests to tasks; of the 21k instructions above C
11k are in the stream engine, timers and wakes, where HTTP/2 has them too (`engine-steps`), 9k spread over the QUIC multiplexer.

**waiting-memory, 2 January 2027.** A small request which waits for its response, kB, C / before / after: 5.2 / 8.4 / 8.1, over TLS 32.6 / 17.5 /
17.1. Of ours 4.5 kB are one box (`Stream` 1456 bytes, `forward` 2552), some 2.5 kB a dozen small blocks; C's structs come to 4.0. CPU and
p50 did not change.

**tcp-paths, 2 January 2027.** Small exchanges through `mode tcp`, by SNI and over WebSockets cost C's CPU or less. An idle tunnel held its two
buffers for life: kB, C / before / after: `mode tcp` 3.7 / 47.9 / 7.1, with TLS at the bind line 31.8 / 62.6 / 17.6, WebSocket over HTTP/1 5.0 /
21.6 / 15.4, over HTTP/2 27.0 / 26.1 / 19.3. An empty buffer now goes to a list of its thread.

**filters-rare, 2 January 2027.** Filters get two reads of small chunks at once, as in C: chunks a compressed response leaves in, C / before / after:
300,000 of 1 byte 57 / 114 / 58 (7016 / 9525 / 7096 bytes), 5,000 of 100 bytes 34 / 40 / 36, 2,000 of 1000 bytes 132 / 163 / 148.

**engine-steps, 2 January 2027.** Counted on shipped builds the stream engine executes no more instructions than C: kept HTTP/1 34.7k a request (C 40.2k), with a log line 40.9k (48.5k), HTTP/2 43.2k (44.9k); the gap of 14.3k and 22.6k noted before was one of builds without the profile. A stream's task runs as often as C's.
HTTP/2 with 64 streams, one thread, CPU a request C / before / twin / after: 15.9 / 18.7 / 18.7 / 16.1 us, p50 1000 / 1238 / 1249 / 1029 us: a walk over 64 idle server connections for a kind of which none waited. HTTP/3 with 64 streams on one core stays above C (13.4 and 10.4): item h3-steps. Splitting functions by profile (`-enable-split-machine-functions`) gained nothing.

**service-bodies, 2 January 2027.** A small `return` keeps its 43.9k instructions.

**tunnel-memory, 2 January 2027.** kB of a standing tunnel, 1000 of them, shipped builds, C / before / after: mode tcp 3.7 / 7.2 / 5.9, SNI passed through TLS termination 32.2 / 18.3 / 16.9, WebSocket over HTTP/1 4.9 / 16.4 / 13.6 (after a download 4.9 / 20.4 / 13.6), over HTTP/2 27.3 / 20.1 / 17.9; to an HTTP/2 server 14.4 / 32.1 / 28.7 (development build).
After a download much of what TLS and HTTP/2 tunnels keep is memory glibc has not given back (`malloc_trim(0)`: 44.3 to 24.8 kB). What a WebSocket still holds is the future of the exchange which made it: item tunnel-own-task.

**unmeasured-uses, 2 January 2027.** Shipped builds, before / after / C. With the system's 115 authorities as `ca-file`, each server and each line of a crt-list had its own parsed copy; now they share one, as in C:

| case | memory MB | ready s |
|---|---|---|
| 1,000 servers `verify required ca-file` | 503 / 31 / 63 | 0.55 / 0.07 / 0.24 |
| 5,000 servers `verify none check` | 239 / 97 / 177 | 0.47 / 0.34 / 0.53 |
| crt-list of 1,000 lines with `ca-file` | 514 / 42 / 154 | 1.13 / 0.22 / 1.16 |
| crt-list of 10,000 lines with `ca-file` | 4959 / 228 / 1230 | 11.5 / 1.69 / 8.9 |

`set ssl cert` with commit beside 10,000 certificates 2.6 / 1.1 / 0.4 ms of CPU. At or below C without a change (ours / C): 10,000 certificates from a directory 226 / 286 MB and 1.25 to 1.6 / 1.9 s, a handshake by SNI 221 / 420 us, `-c` of them 0.46 / 2.16 s, no request lost in 18 reloads, log-forward the same CPU a message, `jwt_verify` HS256 4.8 / 5.9, RS256 20 / 22, ES256 55 / 66 us,
passwords with SHA-512 1100 / 1360 us, a server-template of 1,000 23.8 / 33.2 MB, maps of a million lines ready in 0.8 to 1.1 / 2.4 to 3.0 s with as much memory. Above C: 1,000 regular expressions 61 / 36 us, md5 passwords 120 / 104 us (item regex-many). The start with the smallest configuration is no longer than C's (39 / 45 ms to the first answer).

**h3-steps, 2 January 2027.** The maps of a QUIC connection's streams were trees searched several times a frame (24 ns a look-up among 67 entries, 2 ns where the number says the place). HTTP/3 on one core, shipped builds, CPU a request C / before / after: 64 streams 10.7 / 13.7 / 11.7 us (p50 0.51 / 0.93 / 0.75 ms), 256 streams 11.5 / 13.7 / 11.85, 8 connections 12.0 / 13.5 / 13.0, one stream 18 / 15 / 15, a new connection 440 / 320 / 320 us.
Memory of a connection 33.6 / 30.4 / 29.2 kB idle, of a stalled download 81 / 81 / 46. System calls a request 2.88 and 3.43: the look at a kept server connection (item reuse-look); datagrams as in C.

**idle-index, 2 January 2027.** Idle server connections are found by kind, key, name and age without a walk. CPU a request, shipped builds, C / before / twin / after, `pool-conn-name`: one key 19.5 / 21.2 / 18.0 / 16.7 us (instructions 59.3k / 50.6k / 50.5k / 50.6k), 100 keys 18.8 / 27.2 / 29.2 / 29.7 (see reuse-look),
9,000 keys 25.2 / 118.0 / 117.2 / 27.3 and on four threads 93.8 / 215.5 / 205.5 / 60.0, 3,000 keys to an HTTP/2 server on two threads 77.3 / 90.7 / 89.7 / 53.7. An idle connection takes 16 bytes more and no more memory than before in sum (8.3 kB).

**h2-stream-ring, 2 January 2027.** The streams of an HTTP/2 connection are in a sorted ring. Instructions a request with 64 streams 45.3k to 44.2k, with one stream 43.2k to 44.1k (the ring is made and freed for each lone request: item h2-ring-rest). CPU us a request, shipped builds, three runs, 64 streams, C / before / after: 17.7 / 18.8 / 16.3, 17.0 / 17.8 / 17.7, 18.6 / 19.2 / 18.6;
HTTP/2 on both sides 13.5 / 15.9 / 14.3 and 11.7 / 14.5 / 13.8. Memory of a connection with 0, 1, 8 and 100 waiting streams: C 11.1, 14.7, 47.9 and 818 kB, ours 6.4, 13.5, 72.4 and 887.

**regex-many, 2 January 2027.** A list of 8 or more expressions leaves out, in one pass over the value, those of whose literals none is in it. us above a plain request, shipped builds, C / before / after: 1,000 anchored 35.8 / 43.3 / 0.0, 1,000 as of a WAF 24.8 / 29.7 / 0.1, 50 2.2 / 2.4 / 0.5, 100 without literals 4.9 / 3.1 / 3.2. The pass is built by who loads or changes the list, never by a search:
first look-up in 10,000 1.13 / 4.47 / 0.26 ms. Loading 10,000 takes 34 / 49 / 61 ms (item regex-captures); memory after many changes 37 to 42 / 43 to 51 / 50 to 54 MB.

**tunnel-own-task, 2 January 2027.** A tunnel of an HTTP/1 client runs once its exchange is over, without the room that took: kB a standing tunnel, shipped builds, C / before / after: WebSocket over HTTP/1 4.9 / 13.8 / 11.0, over HTTP/2 27.3 / 18.0 / 17.7, TLS 32.2 / 17.0 / 16.9, mode tcp 3.7 / 6.0 / 5.9. Instructions of a kept GET and POST +16 to +23, of an HTTP/2 GET +70 to +98.
What is left of the 11.0: the stream 1.4 kB, the two directions 1.9, the rest of the tunnel's future 1.3, `H1s`, `Session` and the list entry 1.1.

**reuse-look, 2 January 2027.** The gap with 100 keys did not come back: five quiet rounds, shipped builds, C 35.8 and ours 36.5 us (one key 32.3 and 29.0); the 18.8 of C above was one run. Instructions a request, C / before idle-index / with it / now: one key 41.1k / 37.6k / 38.1k / 37.8k, 100 keys 42.7k / 42.9k / 44.1k / 40.0k (the key was hashed three to four times), 1,000 keys in use to an HTTP/2 server 115k before, 49.6k now.
The `recv` which looks whether a kept connection has been closed: HTTP/3 3.60 system calls a request with it, 2.64 without, C 3.15; less than 2 percent of the time, so it stays.

**h2-end-reached, 2 January 2027.** Descriptors left after an HTTP/2 client which opens and resets streams on many connections has gone (`h2churn.py reset`, 100 streams each): C 8, before 1,062, after 13. Instructions of a GET unchanged.

**regex-captures, 2 January 2027.** us above a plain request with a value of 2,000 bytes, shipped builds, C / before / after: `regsub('/([a-z]+)/([^/]+)$',..)` 0.46 / 5.69 / about 0, captures of `regex_lists.py` 5.43 / 2.40 / 0.76, `regsub(([a-z]+)/,..,g)` 1.07 / 0.93 / 0.15; runs scatter by 1. `-c` with 10,000 caseless literals 34 / 66 / 55 ms, anchored 31 / 58 / 48. Behind C: a group which gives back in an anchored expression, 57 us against 37.
