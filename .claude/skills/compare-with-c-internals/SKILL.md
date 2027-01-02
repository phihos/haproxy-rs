---
name: compare-with-c-internals
description: Call C functions of the reference directly from a throwaway harness and diff their results with the Rust code over hundreds of thousands of random inputs. Use for parsers, encoders, hashes and other code whose internal results (error position, parser state, flags, exact bytes) the running reference does not show or shows too slowly.
---
# Compare with the C functions themselves

The reference proxy shows a status code. The function shows everything, at about 5000 cases a second. The HTTP/1 parser
reached byte-exact agreement this way; hand-written cases had missed most differences.

1. Write `/tmp/<item>/harness.c` (never in the repository: no C there). It includes the `haproxy/*.h` headers, reads one
   case per line from stdin and prints a text dump, then a line with `.`:

   ```c
   int main(int argc, char **argv)
   {
   	RUN_INITCALLS(STG_PREPARE); RUN_INITCALLS(STG_LOCK); RUN_INITCALLS(STG_REGISTER);
   	RUN_INITCALLS(STG_ALLOC); RUN_INITCALLS(STG_POOL);
   	init_trash_buffers(1);
   	global.tune.bufsize = 16384; global.tune.maxrewrite = 1024; global.tune.max_http_hdr = 101;
   	/* per case: set globals, build struct buffer with b_make(), call, dump, fflush */
   }
   ```

2. `sh .claude/skills/compare-with-c-internals/scripts/link-harness.sh /tmp/<item>/harness.c /tmp/<item>/harness`
   links it with every object of the reference (compiler notes about `-Wno-*` are harmless).
3. Print the same dump from Rust: put the dump function in the crate's `tests/support/mod.rs`, and in `/tmp/<item>/` a
   small cargo project (`[workspace]` in its Cargo.toml) that includes it with `#[path]`.
4. A Python driver mutates seed inputs (insert syntax characters, delete, duplicate, truncate), varies options, sizes and
   split points, sends batches of 500 to both and prints one smallest case per kind of difference.
5. Record a few hundred C dumps as test data, so `cargo test` holds the result without C. See
   `crates/hap-http/tests/data/record.py`, which also records the proxy's answers.

## The HTTP/1 parser (`scripts/h1_heads.py`)

The harness reads the case lines of `crates/hap-http/tests/support/mod.rs` and prints the same dump; the Rust side is a
small cargo project outside the tree whose binary includes that file with `#[path]` (release: 6,000 cases a second).
The C side is `h1_parse_msg_hdrs()`, `h1_parse_msg_data()`, `h1_parse_msg_tlrs()` and `h1_format_htx_msg()` in the loop
of `h1_process_demux()`, which takes about 200 lines. What it must take from `mux_h1.c`, or differences appear:
- `H1_MF_NO_PHDR|H1_MF_CLEAN_CONN_HDR` in the flags, and `H1_MF_METH_HEAD`/`CONNECT` for such a response from the start
  and again after an interim one; `h1m.err_pos` is -1 with violations accepted and -2 without.
- The checks of `h1_handle_headers()` after the parser: HTTP/1.0 payload (413), unknown coding (422), the websocket key.
- A call records at most one `cap`, the last one, and none if it fails.
- `HTX_BLK_FL_EOM` of the last block is the end of message; `global.tune.max_http_hdr` is the header limit.
Build both again after a change and run it, `h1_heads.py SEED 30 harness dumper`: a change of how the parser takes bytes
is compared here over some 150,000 heads before anything runs as a proxy. For the parser's own speed, time it alone in
a loop over real heads in the same project: under load a proxy's figures swing by more than what a change gains.

## Several static functions from several C files (`crates/hap-quic/src/testdata/record.py`)

- Two reference C files cannot be included in one translation unit (pool, initcall and trace names clash). Give each its
  own small file which includes it and exports wrappers, list them in `EXTRA_SOURCES="h_rx.c h_tx.c"` (next to the
  harness) and leave their objects out as link-harness.sh's further arguments.
- Replace what the reference calls (random bytes, the send on a socket) with `LDFLAGS="-Wl,--wrap=RAND_bytes,..."` and a
  `__wrap_` function. It works for calls between objects only. Time is the thread-local `date`.
- Traps of hand-built objects: `struct quic_dgram` addresses are `sockaddr_in46`, smaller than `sockaddr_storage` (a
  `memset` through the wrong type cleared the next static); `global.tune.options` starts with flags which make a fresh
  listener "foreign" to the thread, set it to 0; a list of arguments of fixed size cuts long operation lines silently.
- A static function too small for a file of its own (`quic_get_dgram_dcid`): extract it with `awk` into an `.inc` file,
  delete its `TRACE_` lines.

## Functions that take a connection

`conn_recv_proxy()`, `make_proxy_line()` and the like need no proxy, only this (Rust side and driver:
`crates/hap-net/tests/data/record.py`):

- `int main(int argc, char **argv)` exactly (global.h declares it); `fdtab = calloc(1024, sizeof(*fdtab))`.
- Input: write to one end of a `socketpair()`, set `fdtab[fd].state = FD_EV_READY_R`,
  `conn.flags = CO_FL_CTRL_READY`, `conn.handle.fd`, `conn.owner = &sess`, `LIST_INIT(&conn.tlv_list)`.
  `recv()` back what is left to learn how much was consumed. `memset(trash.area, 0, trash.size)` per case:
  C reads past short input.
- `struct netns_entry.node.key` is a pointer, not an array.
- Addresses: set `conn.src`/`conn.dst` and no syscall is made. `conn.target` is `&listener.obj_type` or
  `&server.obj_type` (decides front or back); a fake `struct xprt_ops` provides ALPN.

## Stateful code (edit sequences)

One case is a line of operations applied to one object, both sides printing after each. `crates/hap-http/tests/data/record_values.py`
(HTX edits, `http.c` helpers) is the example, with `compare` and `record` modes; its interpreter is `tests/support/values.rs`.

- C aborts (`BUG_ON`) on sequences no caller makes, such as the end of message on the wrong block or a stale context. The
  driver sees fewer answers than cases: run them one by one, drop operations while it still dies, then forbid it in both.
- Generate only calls a real caller makes (no request-line setter on a response).
- Use small buffer sizes (100-900) so that "no room" and compaction are common.

## Connections with timers and sent packets (`crates/hap-quic/src/recovery/testdata/record.py`)

Loss detection, congestion control and the timer of a `quic_conn` run without a listener: fill the struct, include
`quic_tx.c`, `quic_rx.c`, `quic_loss.c` and the algorithms each in their own source, and call `qc_send_ppkts()`,
`qc_parse_pkt_frms()` and `qc_process_timer()`.

- Wrap `qc_snd_buf`, `__task_wakeup` and `__tasklet_wakeup_*` (nothing may run). Create the timer task with
  `task_new_here()` and let `task_schedule()`/`task_queue()` work: what it does (a queued task only moves earlier; an
  expired one is woken and stays so whatever is set later) is behaviour. Print "woken or expired" for it.
- A `static` global such as `quic_mem_global` cannot be named from outside: the harness defines its own.
- Let the driver follow the state (timer, sent packet numbers, window) and pick its next operation from it; random
  operations alone never reach ProbeRTT or HyStart++.
- A recorded file of full state dumps grows fast: leave out the lines which did not change.

## A whole multiplexer (`crates/hap-quic/src/streams/testdata/record.py`)

The QUIC mux runs without a connection: the harness makes a `connection` with `conn_new()`, gives it a fake transport
and `xprt`, takes the mux from `get_mux_proto()` and calls its `init`, then feeds frames to the functions of the packet
layer and collects what `qc_send_mux()` is given.

- `global.tune.reserved_bufs = 0` and `init_buffer()`, or no buffer can be allocated; `trash_counters = calloc(...)`,
  or the first counted event segfaults.
- Wrap `qc_send_mux` and the tasklet wakeups; run the tasklet yourself when it was woken. The fake transport takes
  control frames whatever its budget, and counts a frame with `qc_frm_len()` of what was emitted.
- Generate mostly valid stream identifiers and limits which fit each other, or `BUG_ON` ends most cases early.

## The HTTP/3 layer of a multiplexer (`crates/hap-http/tests/data/record_h3.py`)

- `#include "h3.c"` in the harness, leave `src/h3.o` out and `--wrap` what it asks of the multiplexer (the script names
  the functions and the case lines): streams, their buffers and errors are then the harness's, `qcs_attach_sc` dumps the
  message. Zeroed `qcc`, `connection`, `proxy`, `h3c` will do; `conn.target` is a `listener` or `server` `obj_type` and
  says which side it is; make streams with `h3_attach`.
- Per stream keep the pending bytes and `h3_rcv_buf` them as `qcc_decode_qcs` does: drop what it returns, stop at `< 0`,
  `0` or `QC_SF_DEM_FULL`, and make no call while that flag is set, or you report differences no multiplexer can show.
- `b_alloc()` takes its size from `pool_head_buffer`, not from `global.tune.bufsize`: for cases with other sizes, one
  pool per size (`create_pool`), and no size of another buffer pool (1024 is the small buffers').
- A request stream is opened by the client only: give the client's side no new one after its own GOAWAY.
- A harness is C and is not committed (the gates refuse it); it stays in your temporary directory.

## Static state and the clock (`crates/hap-stick/tests/record.py`)

- `#include "stick_table.c"` in the harness and leave its object out (`link-harness.sh h.c out src/stick_table.o`):
  static variables and functions (`per_bucket`, `process_tables_expire`) are then reachable. Parse the object with the
  C parser (`parse_stick_table`, `stktable_init`) instead of filling the struct.
- Time: `uint gnow; global_now_ms = &gnow;` and set `now_ms = gnow = t` per operation. Start near 2^32 and 2^31 too.
- Tasks are never run: call their functions yourself. What earlier cases registered with them stays (a table in the
  expiration tree of another clock stops the walk): take the old object out before the next case.
- Random choices (the bucket eviction starts at) drop out when every key is in one bucket.
- A difference which has to stay: change our code to C's behaviour once and see that nothing else differs.
- A library of the system (libxcrypt for `crypt()`) needs no harness: call it with `ctypes`, one process per batch,
  since some inputs make it corrupt its own memory and abort.

## Self-contained C (slz and the like)

- Link only the objects it needs (`cc h.c src/slz.o src/slz_common.o -Iinclude`), which builds in a second, and use a
  binary protocol on stdin: 300000 cases then take minutes (`crates/hap-core/src/slz/testdata/record.py`).
- Which branches did the random cases reach? Link a second harness with `COVERAGE=<empty dir>` (link-harness.sh; the C
  files to measure included by the harness sources, their objects left out) and in that dir `gcov -o . extraN.gcda`
  (`#####` marks lines never run), then write generators for those. The system's `llvm-cov` is too
  old for rustc's profiles, the C side's coverage does instead.
- Cores are shared, so timings vary by half. `valgrind --tool=callgrind` instruction counts of both programs do not.

## Traps

- Dump every output the runtime can see, not only the returned data: side channels such as `http_hdng_chk.found` and
  `.fixed` (read by sample fetches) stay wrong unnoticed if the harness leaves them out.
- Run one driver with only the seeds and sizes of a rare path (no room, retry); mixed runs hit it a handful of times.

- A static C function (much of `mux_*.c`) cannot be called. If its output goes on the wire, capture it from the
  running reference with a fake peer instead of copying it: `crates/hap-http/tests/data/record_h2_send.py` records the
  HEADERS frames for HTTP/1 messages in both directions, and the Rust test replays them from the H1 parser's message.
  Otherwise copy it into the harness, and check that part against the proxy too.
- A fake peer must read a whole header block (up to END_HEADERS), even after the frame that carries END_STREAM.
- Symbol names of the reference may clash with the harness's (`pools`). HTX marks the end of a message on a block
  (`HTX_BLK_FL_EOM`), the Rust `Message` with a flag.
- HPACK, HTTP/2 and header list cases: `crates/hap-http/tests/data/record_h2.py` (`compare` and `record`); its case
  format (`tests/support/h2.rs`) takes table, buffer and list sizes and the hardening masks.
- A harness that sets state the real caller does not (flags of the other direction, a fresh struct each call) invents
  differences. Copy the caller's loop.
- Functions that take `struct buffer` treat a full buffer specially; vary the buffer size, not only the input.
- Small pure functions fit one harness: a line is `op<TAB>hex args`, both sides print one line; see
  `crates/hap-core/tests/support/mod.rs` and `tests/data/c_results.tsv`.
- Do not feed functions that resolve names (`PA_O_RESOLVE`, `url2sa`) random input: they ask the DNS. `getenv("_")` differs
  between the two processes. `get_gmtime(0)` returns a zeroed struct while its cache is empty.
- `http-hardening` rules are in the thread-local `http_hdng_chk.rules`; violations in `global.acc_h*_vio` plus
  `err_pos = -1`.

## State of the running reference (gdb)

When a sequence differs and reading the C does not say why, watch the reference decide: the binary has debug info.
Start it as `gdb -batch -x script.gdb --args haproxy -db -f cfg`, stop it with `SIGTERM`. A script of
`break fwrr_get_next_server` + `commands` / `silent` / `printf ...` / `continue` / `end` prints the trees' state
before each choice. Static functions need `break lb_fwrr.c:190` (file:line), a breakpoint by name stays pending.
This showed that round robin's weight change goes another way than it reads: it asks `srv->lb_tree`, a field that
algorithm never sets. Check which field a C function tests before porting its branches.

## System libraries the reference links (libcrypt)

No harness is needed: call them with `ctypes` (`ctypes.CDLL("libcrypt.so.1")`). `crates/hap-core/src/crypt/tests/record.py` does
so for `crypt()`, with a probe binary fed over a pipe. A random setting may ask for any amount of memory or time: set
`RLIMIT_AS` in the script (the probe inherits it; without it the kernel killed a process holding 12 GB of a shared
machine) and filter costs before the call, also those of damaged settings. Trace the case before each call, since a
call which takes for ever cannot be interrupted from Python. For a private Rust function, append a
temporary `#[test] #[ignore]` that reads cases from a file in `/tmp` and writes one answer per line, run it with
`cargo test -p <crate> <name> -- --ignored` from the driver, and delete it afterwards. Mutating a few valid seeds found
rules (length limits of the output buffer) that reading libxcrypt's source had missed. The source of the library's
version is at `raw.githubusercontent.com/besser82/libxcrypt/v4.4.36/lib/`.

PCRE2 (the reference links the system's `libpcre2-8.so.0`) the same way: `pcre2_compile_8(pattern, ~0, flags, &errn,
&offset, None)` with `PCRE2_CASELESS` 0x8 and `PCRE2_NO_AUTO_CAPTURE` 0x2000, against `hap_sample::regex::check()`
behind a small cargo project outside the tree that answers a line per hex pattern; millions of cases a minute. Where
the offset of a limit's error does not follow from upstream's source, measure it on the library: it is what counts.
`crates/hap-sample/src/regex/recorded.rs` holds the recorded answers.

Matching: `scripts/regex/diff.py SEED SECONDS DIR` compares random patterns and subjects (about 500,000 a minute a
process; run two seeds side by side, with `side.py -t 900`: its 120 s end them during the harness build, silently) and `scripts/regex/record.py` records `regex/matches.rs`. What it takes to read
the library's answers:
- `pcre2_match_8` in UTF mode rechecks the subject at each call; loops over every code point need
  `PCRE2_NO_UTF_CHECK` (0x40000000).
- To tell a rule of the syntax from one of the optimizer, compile the same pattern with `(*NO_AUTO_POSSESS)` or
  `(*NO_START_OPT)` and compare the library with itself. The library's answer counts.
- A panic of a matching library shows in the harness as `PANIC`: subjects come from the network, so none may be left.
- `SCREEN` means that a subject matched and held none of `Regex::required_literals()`, by which long lists leave
  patterns out (`pattern/screen.rs`): run `diff.py` after a change to `regex/literals.rs` or the tree.
- `LIMITED=.6` gives most patterns small limits (`(*LIMIT_MATCH=k)`), which shows whether frames are counted as the
  library counts them; `DEEP=1` makes long subjects over few letters, `WIDE=.7` mostly UTF and UCP patterns.
- Where a frame is made and what is possessified shows only under a small limit: `scripts/regex/limits.py MODE SEED
  SECONDS DIR` puts every item beside every other under `(*LIMIT_DEPTH=k)` and builds random sequences of them.
  Millions of pairs a minute; run it (all modes) after a change to `backtrack/`. `diff.py` had found none of the five
  differences it found in one hour.
- `Regex` tries the matcher which goes back first and asks the linear one only past `backtrack::budget()`. To compare
  the linear way too, build a second harness with `budget()` answering 0 and `WARM` 0.
- The harness searches each subject once or so, so no pattern gets warm and the paths through the linear program are
  not taken: run one seed with `WARMED=1` in the environment. To send every search through one such path (a bound of
  `regex.rs` at 0 or 1), edit a copy, `git archive HEAD crates Cargo.toml Cargo.lock
  .claude/skills/compare-with-c-internals | tar -x -C DIR/forced`, and run that copy's `diff.py`.
- Under load the harness takes more than ten minutes to build: give `side.py -t` that much more, or it ends the run
  without a word.
- The library keeps the frame memory of the last search, so under a small `(*LIMIT_HEAP)` use new match data for
  each call, or the answer depends on what ran before.
- `scripts/regex/ucd.py DIR` rewrites `regex/ucd.rs`: where the library's Unicode tables differ from those of
  regex-syntax, for every name of `\p`. Run it when either changes. `Set::negate` of regex-syntax turns two ranges
  which meet at the surrogates into a range of both ends: subtract from the whole instead.

## Crypto and protocol vectors (`quic_tls.c` and the like)

- Functions that only call OpenSSL link and run with no init calls at all. `crates/hap-tls/src/quic/testdata/record.py`
  documents the line protocol of such a harness; the Rust test reads another case file from an environment variable, so
  the same test replays the committed cases and hundreds of thousands of fresh ones.
- Keys that rustls derives stay private: take the traffic secrets from a `KeyLog` in a temporary test and give them to
  the C derivation; for random keys without a handshake, derive QUIC Initial keys from random connection IDs.
- RFC texts download from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`: extract long test vectors with a script, never by
  hand or from memory.

## Tables of names the reference prints

Where the reference lists what it knows when asked (`traces` section: `trace X event`, `lock`, `verbosity`), generate
the Rust table from that output with a script rather than copying it from the C initializers.
