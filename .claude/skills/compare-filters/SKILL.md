---
name: compare-filters
description: See which filter callbacks haproxy runs, in which order, with which bytes and offsets, and what reaches client, server and log when a filter changes, holds back or fails; diff the reference and ours. Use for any work on crates/hap-proxy/src/filters, filter.rs of hap-lua, the filter analysers of a stream, bandwidth limits or the trace filter.
---
# Compare filters with the reference

A script's filter is the cheapest window into `filters.c`: it can print what it sees at every call.

```sh
cargo build
S=.claude/skills/compare-filters; R=$(python3 .claude/skills/catch-up/scripts/port.py where | sed -n 's/C reference.*: //p')
for b in $R/haproxy target/debug/haproxy; do python3 -I $S/drive.py $b probe > /tmp/$(basename $(dirname $b)).probe; done
diff /tmp/ref.probe /tmp/debug.probe
python3 -I $S/drive.py $R/haproxy bodies "upper" post chunked        # bodies.lua: the op is the filter's argument
```

`probe.lua` prints `new`, every callback, `input()`, `output()`, `eom()` and the like. `bodies.lua` takes an operation
(`upper append prepend insert set remove send forward "limit 7" upper_hold wait mark hdr endwait`, see the file) and an
optional direction. For errors, returns and `txn:done` in each callback, add an `error()`/`return` keyed on the
filter's argument to a copy of `probe.lua`.

## Facts that are easy to get wrong

- The copy of the class which instances are made of has no metatable: inherited callbacks are registered (the
  class decides which are called) but not found in the instance.
- A response's `start_analyze` runs for all filters and then once more for those of the backend.
- The first payload call of a direction counts the head in `output()`; a bodyless request still gets one call.
- A negative return of a payload callback passes everything (compared as unsigned); elsewhere it is an error.
- `txn:done` returns -1 from a callback; in head callbacks without a reply that answers 400/502. In a payload or
  `http_end` callback a reply cannot be compared: ours differs there.
- Text put behind the data is a block, and so a chunk, of its own.
- Counts which depend on how reads split (`mark` around every piece of a large body) differ between the two.

## When C calls them

`rest.py BINARY bwlim|comp|spoe` sends clients which leave at every point through the built-in filters and prints
what is left at rest (streams, descriptors, VmRSS); run it on both.

`random_filters.py REF OURS SEED --show N` prints one case of the random comparison. To see why a number of calls
differs, run the reference on the case's configuration with `-dt stream:developer,filter:developer` (also
`h1:developer`): between two `process_stream(): entering` lines is one wake, `flt_*` lines are the analysers.

- In one wake the request's analysers run first, then the response's; each only on an event of its channel. A
  direction's `end_analyze` wakes the other once more (`CF_WAKE_ONCE`).
- A write makes the analysers run again in the same wake, so a payload call with nothing follows each one that
  forwarded. A side is written twice per wake at most (`sc_sync_send`): what a third call forwards goes out with the
  fourth.
- A lower-case header name the filter adds (`set_body_len("chunked")` on a bodyless request) comes out where the mux
  puts it, not where the filter did: `-dt h1:developer` says why.
- A pause of 20 ms between pieces is too short for the first request of a process: C has two at its first read.

To see one side in full, `random_filters.py BIN BIN SEED --one N`; give it a wrapper script to add `-dt
h1:developer,stream:developer` or to run the binary under `strace -f -e trace=sendto,sendmsg,recvmsg -s 100` (chunk
sizes then show which analyses were written together). A wrapper under strace leaves the proxy running when the
script kills it: look with `pgrep -af` afterwards.

What a trailer field, a last chunk or the end of a message becomes goes by the whole write (`h1_snd_buf`), not by
one payload call: what an earlier analysis left for this write counts too, a write which takes nothing sends
nothing, and an HTX message which the multiplexer empties loses its end. Room is C's free data space: what filters
hold takes it up, and `tune.maxrewrite` stays free only of what does not wait to be written.

## How many callbacks a peer's pieces give

A read which adds nothing to the message (a part of a chunk's size or of the trailers) wakes no stream in C, so no
`payload` call. To see it, give a scripted server a list of pieces with 30 ms between them and have `http_payload`
log `msg:input()`, `msg:output()` and `msg:eom()`: split after each byte of the framing. `msg:may_recv()` and the
windows need the head's blocks in front at the first call (bodies of 16,000 bytes and more).

A client which half-closes: C learns of it only once it has read what was sent before, however slowly the filters pass
it on. Do not look for a hang-up ahead of unread data. With the default `abortonclose` C then ends the request at the
read which finds the end (`CH--`, 400), with filters in the way long before the body has moved: a test which wants all
of it passed on says `no option abortonclose` (`crates/haproxy/tests/leaving.rs`), else it fails under load.

## What does not come to rest

`load.py BINARY "OP - DIR"` runs hundreds of clients and servers which complete, abort, half-close, stall or never
read, over HTTP/1 (also with TLS, `h1s`, where a peer's close has to be seen otherwise), HTTP/2 and mode tcp, and then asks for CPU time, `show sess` and VmRSS. Ours only. Run it with
every op of `bodies.lua` (mode tcp gets its `tcp_payload` from the script); `--client-ends`, `--server-ends`,
`--sizes` and `--protocols` narrow a held stream down.

- What holds a stream is mostly a filter which keeps a full buffer (`upper_hold` with 40000 bytes and more): no read
  is pending then, and a peer's close hides behind the unread bytes. Every wait of a filtered stream needs a time, or
  an event which can still happen; run the same on the reference before calling a held stream a fault.
- A peer of a load script is gone only after an abort: `close()` waits for bytes the proxy will never read.

## Which wake a callback belongs to

- To see what each call had in front of it and which write lay between two calls, log in a copy of `bodies.lua`
  with `io.stderr:write` (not `core.Info`: the runner drops `in=` and `out=`) and run both binaries through a
  wrapper `strace -f -o FILE -e trace=sendmsg,sendto,recvmsg,recvfrom,write`. A process under strace survives the
  script's kill: end it by its pid.
- A case which ends by a timeout: put `%Ta %Td` into the log format of a copy of `random_filters.py` and vary
  `timeout server` and `timeout client` apart: which moves `%Ta` is the one, and its start is `%Ta` minus it.
- `--show` prints 60 lines of a diff, which hides where hundreds of like lines end: use `--one` and count
  (`grep forward= | uniq -c`).
- C's request analysers run in each wake which the stream asks for itself, also while the response is what moves,
  and they run in front of the response's: a request held by a filter is called then with nothing.
- A request can lose its end (`Body::unending`): the stream then ends at `timeout server` with `sD`, after one
  last payload call.

## Calls which go on after the request, and counts which differ

Request callbacks at each turn of the response mean that the request's end was lost (`Body::unending`; the log ends
in `sD` and `msg:forward` gives -1 last). Both binaries call the same then: compare whether each loses it. With a
`forward` or `limit` script and a body above one buffer that goes by where the reads end: C's buffer gets no room back
for what has left the front of a data block until it is empty (`htx_cut_data_blk`), so C reads, drains, then reads the
rest; ours reads on. Change the body's size by 1 and 2 and run the reference on each before calling a call count a
fault of the turns. To see who reads when, write from `bodies.lua` with `io.stderr:write` the side, what `forward`
gave, `input()`, `output()` and `eom()`, and list where `input()` goes up.

## A response whose end the filters lose

C never calls `flt_http_end` then: the stream waits for `timeout client` (`cD`; `CD` on a reset; a half-close changes
nothing), or ends at once with `SD` where the server's close was read together with the response's end, so try the
server closing at once and 20 ms later. The HTTP/1 connection is kept. An HTTP/2 or HTTP/3 peer gets the whole trailer
section once the write's count reaches it, whatever the count (`h2s_make_trailers`), so what is torn over HTTP/1 is
lost over them. Sizes matter: with `limit 3` a response of 10 bytes ends `cD`, one of 40 bytes `ID` and one of 6 `--`.
Whether the write which meets the trailers waits for the next wake repeats every nine bytes there, and in longer
responses it goes by C's reads: compare many sizes (100 to 300000), whole and split into several writes, with the
reference twice. A handful of sizes passed a change which let a response wait in C's `--` cases.

## How C reads small chunks

With filters on the body, C reads twice from an HTTP/1 server before it calls them where chunk framing left most of the
buffer free. The compressed chunks' sizes show it: `strace -f -e trace=%network` both (C uses `recvmsg`, ours
`recvfrom`) and count the reads between two writes.

## Writes which end a chunked body

`h1_make_trailers` is given the whole count of the write, data included, not the rest. To see which calls went into
which write, `strace -f -e trace=sendto,sendmsg` both binaries on one case of `random_filters.py`, and log
`msg:input()` and `msg:output()` in a copy of `bodies.lua` (`random_filters.HERE` names the directory).

## Bandwidth limits

`rate.py` runs a server, the proxy and clients and prints the cumulated bytes at the receiving side over time,
so the two binaries compare line by line.

```sh
for b in $R/haproxy target/debug/haproxy; do
  python3 -I $S/rate.py $b "bwlim-out l default-limit 100k default-period 1s" down 300000; done
```

- Upload steps of the reference come in clumps of up to 200 ms: it writes with `MSG_MORE`, which corks.
- At small remainders it forwards a few bytes every millisecond; many tiny chunks are its own behaviour.
- A shared limit needs a table: put it in the frontend through the part behind ` ;; `, e.g.
  `rate.py $b $'bwlim-out l key src limit 200k ;; stick-table type ip size 9 store bytes_out_rate(1s)\n    http-request set-bandwidth-limit l' down 600000 2`
  (the last number is the streams which share it). `show table` on a stats socket shows the counter and `use=`, the
  streams the limit is divided by.
- A rule of `tcp-request content` turns a limit on for both directions; `tcp-response` rules need a filter of the backend.

`h2share.py <binary> $R down|up` puts a limited stream and an unlimited one on one HTTP/2 connection to the
client and one to the server: the second must end at once, and the server connections must count 1.

## Declarations by class

`show_filter.py <reference haproxy> <ours> 0 100000` draws `filter-*` lines, the lines which imply a filter and
`filter` lines, compares `-c` and then every `show filter` command; read its count of accepted configurations, as a
configuration both refuse also looks the same. `add backend` from a `defaults` section is not in it.

To run a class's runtime, take a reg-test of the filter and replace its `filter x` lines with
`filter-config <class> [id <name>] enabled <args>` (compression is two classes; a proxy cannot mix both kinds).
Without `enabled` or `filter-enable` an instance is off.

## The trace filter

Its lines carry C's analyser bits (`filters/analysers.rs`). Normalise time and stream address and diff:

```sh
sed -E 's/^[0-9]+\.[0-9]+/T/; s/strm 0x[0-9a-f]+/strm P/' log
```

`nbthread 1`, `-db`, stop with `USR1` (only a soft stop deinitializes). Payload calls with `len=0`,
`check_timeouts` and, when a filter passes part of a window, the interleaving with the response depend on
timing. Start with one request and a server that answers after reading the whole body.

A trace filter which holds nothing back is also the cheapest way to see the order of the analysers a proxy
runs for a configuration.

## Filters which change the size of what passes

- Compare `decompression` behind `compression` by inflating what the server or client gets: the compressed bytes
  depend on how the data was cut into pieces. How much of a damaged stream is delivered before the error does too.
- With both directions of a `mode tcp` stream filtered, which one fails first is a race: run twice and see that the
  differing cases change.
- Test with a ratio of 1000 and hundreds of clients which do not read, and compare VmRSS: bytes forwarded and not yet
  written stay in the same buffer as what the filter adds (`tcp/pipe.rs`).
- One Python process with many peers needs `selectors`: a thread per connection fails under `RLIMIT_AS`.

## Traces and writes of the reference

- `-dt` output goes into a file: a pipe which nobody empties stops the proxy in the middle of a response.
- What was written with `MSG_MORE` and not yet sent is lost by the reset which follows: before C resets a server whose
  request fails it shuts its side (`shutdown`), which sends it. `strace -e trace=sendmsg,sendto,shutdown,setsockopt,close`
  shows the order.
- The first piece of a filtered upload goes by how soon the server is connected: where it has to wait (a server with
  `maxconn 1` and a request before), C reads `tune.maxrewrite` more into the first chunk.

## Bodies which must arrive whole

`uploads.py <binary>` sends numbered bodies around the size of a buffer, in one piece or split, through every filter
to an HTTP/1 and an HTTP/2 server and lists each which does not arrive as it was sent. Run it for both binaries after
any change of who reads the body: a proxy whose filters look at no body takes another path than one without filters.

## Reading what differs in the random cases

- `random_filters.py` drops `in=`, `out=` and the data from the callbacks' lines. For the room a filter is given, copy
  this directory, take that `re.sub` out of the copy's `run` and write from `bodies.lua` with `io.stderr:write`: a
  Lua filter of the reference cannot open files here.
- 150 cases take about five minutes a binary: run them in the background.

- A `forward` script shows C's sending (`filters/sends.rs` has its rules): one run of `process_stream` sends at most
  twice and wakes itself for a third (`sc_sync_send`, `include/haproxy/sc_strm.h`); in the wake it asked for itself
  every turn runs the analysers (`STRM_EVT_MSG`, `resync_request` of `stream.c`), so one `forward=0` more; the first
  wake on a new server connection writes three times. `-dt h1:developer,stream:developer` shows which `h1_snd_buf`
  belongs to which wake: a send after `queuing` is not the stream's own.
- A diff of the callbacks' lines of a `forward` script is misleading, as the lines are alike: compare
  `--one` outputs by `wc -l`, `grep -c forward=0` and `uniq -c`. Chunk sizes of the server's request say more: the
  first place where they differ tells a rule (same place in every run) from timing.
- `--show` joins the chunks of a body before it prints it (`dechunk`): two lines which look alike there may have been
  framed differently, and `difflib` drops frequent lines from a long diff (`autojunk`). Read the raw bytes of a small
  server of your own before concluding that the reference frames something differently.
- For HTTP/2 and a server's side of a filtered exchange, the callbacks' script alone says little: give a small server
  the bytes to print (the end of a chunked body is what goes missing first).
- To tell timing from behaviour, copy this directory and lengthen `time.sleep(0.02)` in the copy's
  `random_filters.py`. It slows the client's pieces too, so read server timeouts there with care.

## Room of a read

`sizes.py BINARY OP SIDE FRAMING SIZES...` tells what becomes of one body at each size. What a filtered buffer of C
takes (`Chain::held`, the `room` of `stream/transfer/request.rs`, `look_again` of `stream/filtering.rs`):

- What leaves the front of the buffer gives no room back at its end until the buffer is empty, or a read finds nothing
  waiting to be written and packs it.
- The first read behind a request's head keeps `tune.maxrewrite` free; what is left of it is read before the filters
  are asked again. A script which raises where it is asked with nothing (`bodies.lua`'s `set`: `msg:body(1,3)`) turns
  that order into 200 against 400. Over HTTP/2 DATA which came with the head is there at the first call.
- To see C's buffer, wrap the reference in `-dt h1:developer:advanced,stream:developer:clean` (`htx=(size,data,used,
  tail_addr,end_addr)`).
- `cargo test -p` does not build the binary the scripts run: after putting a file back, `cargo build -p haproxy` before
  any comparison.

## Where one chunk ends

The compression filter's output shows C's blocks: it encodes block by block and flushes with the last one of the
call (`filters/compression.rs`), so compare compressed bytes and chunk sizes exactly, with pieces sent 40 ms apart
and the reference against itself first. Two parts of a body which leave in one write make one chunk only where they
came from one HTX block (`Body::resumes`). A filter which replaces all a buffer holds, head forwarded, leaves the
end of the message on a block of its own (`Body::emptied`).

Some of the counts race in C itself (whether the head is written before a body frame arrives, over HTTP/2 and HTTP/3):
for a difference of one byte, run the filter and size three times with each binary, one after the other.

`checked_load.py BINARY h2 2000 64` puts many requests at once through each filter and checks every body at both ends.

## Byte counts

`counters.py <reference> <ours> [--protocols h1,h2,h3] [--filters ...] [--shapes ...] [--sizes ...] [--all]` puts one
request through a proxy for each protocol, filter (none included), end of the exchange (whole, cut short by either
side, stalled) and size, and prints what differs of `req.bytes_in`, `req.bytes_out`, `res.bytes_in`, `res.bytes_out`,
`%U`, `%B` and the byte columns of `show stat`. Run it after any change of who reads or writes a body: what a client
and a server receive can be right while these are wrong. h3 goes through the reference as a gateway. A full protocol
takes several minutes: run the three side by side in the background.

## What a filter costs

`cost.py` gives each kind of filter (a Lua filter, spoe, compression, bwlim, `http-request lua`, and none) a GET
and a POST of 60 kB:

```sh
quiet.sh python3 -B .claude/skills/compare-filters/cost.py time 3 C=$REF/haproxy new=target/release/haproxy -- lua-post
python3 -B .claude/skills/compare-filters/cost.py ir new=target/release/haproxy   # instructions per request
python3 -B .claude/skills/compare-filters/cost.py dump target/release/haproxy lua-post OUT.cg 1000   # for icount.py sum
python3 -B .claude/skills/compare-filters/cost.py strace new=target/release/haproxy   # system calls per request
```

`time` prints CPU us, the median and the minor page faults of a request. `dump` wants a binary with its symbols (copy
`target/quick/haproxy` without stripping it); then `icount.py sum OUT 1000 diff NONE_OUT` against the dump of `none-get`
or `none-post` is what the filter costs, and `calls '__rust_alloc$|grow_one|do_reserve'` who allocates for it. The
reference has no `clock_gettime` in the vDSO's place on this machine, so its count of system calls includes them.

A check which looks cheap may not filter at all, in both binaries: a Lua filter is attached to an HTTP stream only
with `flags = filter.FLT_CFG_FL_HTX`, and `http-request return` calls no payload callback (put a backend behind it).
Callgrind counts a `rep stosb` per byte, so a large `memset` in its figures is no time: take CPU times too.


## What a large body costs

`cost.py` with `SIZE=1048576` gives instructions, which are a small part of it: take CPU, system calls and wake-ups from
`saturate.py` of compare-http-exchanges (`SIZE=1048576 N=3000 CONNS=1,8 PERF=1 FILTERS="filter x ...;;http-response ..."`),
and see with `RECORD=DIR` where the CPU goes (`perf report -F period,dso,sym -s dso,sym`, per request, filtered beside
unfiltered). What the small requests beside it wait, `h1mixed.py` with the same `FILTERS=` (`HZ=gzip` for compression).

A turn of the others costs an `epoll_wait`. The reads take their own (`Reader::fill`), so a loop needs one of its own only
where it can go on without reading: ask `Chain::idle_behind_write` before a turn for what a write has made room for.

`download_sums.py BINARY` checks 1 MB responses through each built-in filter by their checksums. `random_sums.py BINARY SEED` does random
sizes up to 3 MB both ways, decompression included, with slow peers and ones which leave. Decompression does nothing
without `decompression mode-res auto`, and a check which unpacks what arrives cannot tell.

Memory per slow reader of a filtered body: `stall_memory.py` of compare-http-exchanges with `FILTERS=`.

A change of who copies what is only told by a build with the release profile: a `quick` build spent 30% more CPU than
the reference per GB compressed where the shipped one spends 10% less.

`h2_filters` of `cases.sh` goes by the clock: `compressed-pieces`, `tunnel-data`, `lua-two` and `lua-wait` differ in one run
and not in the next, in builds alike.

## A body which turns out bad

- Which read of C meets a fault decides what happens to it. Send head, chunk and fault in one write and vary the chunk
  around one read of a buffer (15200 to 16400 bytes): below it the fault is met before the analysers (`PR`), within the
  second read before the server is used, beyond it behind the head. Send the fault in a write of its own as well, and
  the request on a connection which has served one (`http-reuse always`).
- C differs from itself at the edges (server `-` or some 15 kB, `PC` or `PH`): run it twice in the same call.
- `filter trace` without `quiet` prints each payload call with its length. Calls with `len=0` follow the wakes and
  say nothing here.
- A FastCGI request which is not there whole ends as a bad request whether its body is one or not: compare the same
  sizes with a good end too.
- A scripted server for `proto h2` which only counts does not answer: it cannot serve the request which makes a
  connection a kept one.
