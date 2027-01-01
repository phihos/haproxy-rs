---
name: compare-fastcgi
description: Put a scripted FastCGI application behind the reference haproxy and ours and diff what client, application and log see; run hostile applications and clients against both and compare descriptors and memory. Use for any work on crates/hap-proxy/src/fcgi, crates/hap-http/src/fcgi, `proto fcgi` servers or fcgi-app sections.
---

# Comparing FastCGI

All scripts are in `scripts/`. They take `REF` (the reference's directory, from
`port.py where`), `OURS` (the binary) and `WORK` (a directory of your own) from
the environment.

```sh
export REF=... OURS=$PWD/target/debug/haproxy WORK=<scratchpad>/<item>
cat > $WORK/base.cfg <<'E'
defaults
    mode http
    timeout connect 2s
    timeout client 3s
    timeout server 3s
    log global
    option httplog
global
    log stderr format raw local0
frontend fe
    bind 127.0.0.1:FEPORT
    default_backend be
backend be
    use-fcgi-app app
    server s1 127.0.0.1:APPPORT proto fcgi
fcgi-app app
    log-stderr global
    docroot /srv/www
E
cat > $WORK/cases.py <<'E'
def get(q): return b'GET /a.php?%s HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n' % q
CASES = [('a', get(b'b=ok')), ('e', get(b'b=stderr')), ('par', (get(b'b=slow&t=1'), get(b'b=ok')))]
E
python3 -B .claude/skills/compare-fastcgi/scripts/diff.py $WORK/base.cfg $WORK/cases.py
python3 -B .claude/skills/compare-fastcgi/scripts/hostile.py ref 15 ok,big,split
```

`diff.py` writes `ref.out` and `ours.out`; `summ.py` shows which requests each
application connection got. `bodies.py ref|ours one|mpx` checks bodies of random
sizes in both directions under load. Which of several equally free idle connections is
chosen differs, so compare statuses and log fields with sorted lines then.

`diff.py`'s own diff is mostly the order in which connections wrote: count with `sorted.py $WORK/ref.out $WORK/ours.out`
and run it against a build from before too, or against the reference twice. A case of `random_cases.py` which differs:
`again.py SEED N` tells timing from a difference.

Traces: append a section `traces` with `trace fcgi sink stderr level developer verbosity complete start now` to the
configuration and compare the lines of the source after removing pointers and times. Ours has fewer lines than the
reference, so compare with a build from before as well.

## What a request costs

Count with `icount.py BINARY fcgi ir` (`SIZE=1048576` for a long answer, `CONNS=400 MAXC=2000` for many clients) and
compare `diff`s of the dumps of `fcgi` and `keep`: what both cost is not FastCGI's. System calls are two sends and two
reads a kept request in both. A C mux is not woken where a stream leaves it nothing to do; each wake-up of our task
which finds nothing costs some 2,000 instructions.

## What C does that surprises

- A connection which has no stream and is looked at again (data, part of a record,
  an end) is released.
- Part of a response head, or of a chunk, which is left when the application closes
  or ends the request keeps the end from the stream: it waits for `timeout server`.
  Run such cases with a short one.
- The request is sent once the connection is there (and GET_VALUES answered): what
  fails before is retried and ends in 503 `SC--`.
- Health checks have no client: no REMOTE_ADDR, SERVER_PORT is the server's.
- A stopping proxy sends ABORT_REQUEST at the next event of a connection.

- `%B` counts what `rcv_buf` returned, not what the client was sent: the response's head also when the client gets a 502
  in its place (data after a `HEAD` response once END_REQUEST has come), and a byte more when the end comes alone.
- A STDIN record is what the buffer of the connection still takes, and the channel's buffer is filled up before it is
  sent only if the rest of the body fits.
- A record is split to what a buffer has left only where all of the data fits there; else another buffer takes it
  whole. A read is `tune.bufsize` less 56 and what is left in the buffer, so a large body shows full records and no
  small ones between: small ones in ours mean that a read's rest went on alone. To see it, post bodies of a few sizes
  and compare the `len=` of the `t=5` records in the application's log.

## When a long request body reaches the application

The request waits for the body (`fcgi-app` adds `AN_REQ_HTTP_BODY`) until it is complete or the buffer is full up to
`tune.maxrewrite`. After the connect, that reserve is filled before `fcgi_snd_buf` only if the client's multiplexer had
read the socket empty or had had to wait for the body; and a read stops short where a removed header's block still
takes its 8 bytes (`htx_add_data` clamps before it defrags). Both show as the sizes of the first `STDIN` records: vary
the body around 16 kB and 32 kB, and send it at once and in two parts.

## Memory and cost

`hostile.py ref|ours SECONDS MODES [mpxs] [long]` prints every tenth of the time VmRSS, its anonymous and its file
part. Much of the first burst's growth in ours is the binary's own code paged in (the file part), which C's smaller
binary shows less of; only the anonymous part is memory which something holds. With `long` one burst lasts the whole
time, which shows whether it levels off; `SMAPS=1` prints where the memory is at the end.

`memory.py WORK NAME=BINARY...` gives the kB a pair of connections holds, idle and with a client which does not read,
over FastCGI and HTTP/1. `leave.py ref|ours SEED keep|nokeep [REST]` has clients leave at every point and counts the
descriptors and connections left. `performance.py` measures the same requests over HTTP/1 beside FastCGI: a gap which
both have is the stream's. Take CPU figures of one client with care, twins differ there by half; `icount.py` with
`SIZE=1048576/8184` (bytes and record size, PHP-FPM's are about 8000) is steady.

`performance.py WORK NAME=BINARY...` times requests through `fcgi_app.rs`, a FastCGI application fast enough to
measure against (CPU per request, latency at a fixed rate); `../compare-http-exchanges/scripts/icount.py BINARY fcgi
ir 3000 OUT` counts instructions per kept request, which holds on a loaded machine.

## Many requests on one connection

`mixed.py WORK NAME=BINARY... [--conns mpx,own] [--front h1|tls|h2]` times 1 kB requests beside large ones, with
`fcgi_app.rs` on an `m:` port (multiplexed, one record of each request in turn). Whatever a connection's task does for
each stream at each turn shows at `--busy 400`, not in a count of one kept request.

- Run more than 16384 requests over few connections: a connection's identifiers end at 32767 and another is made. The
  application's last line per connection says how many requests and the highest identifier it saw.
- `h2load --rps` counts requests as `errored`, though no connection failed and every log line is a 200, once answers
  take longer than its tick: compare latencies, and check for lost requests without `--rps`.

To find where a multiplexed load's CPU goes beside C (100 kB answers, 400 clients; 143 against 104 us a request at the
time of writing, kernel alike):

- `perf record -e cpu-clock` (the one under `/usr/lib/linux-tools-*/`) flat on both, self time grouped into kernel,
  allocator, copies, the FastCGI mux, HTTP parsing, scheduler and the stream (`compare-http-exchanges/scripts/split.py`
  does a grouping of this kind). Then the stream's futures were the largest term, not `fcgi/`.
- Run the same clients against an HTTP/1 server too: what both have is not FastCGI's.
- A record is a wake-up of its stream in both: count `take` and `readable` per request before blaming wake-ups.
- `--call-graph=dwarf` does not unwind out of glibc's `memcpy`: to see who copies how much, attach gdb to the warm proxy
  with a breakpoint on `__memcpy_avx512_unaligned_erms` which reads `$rdx` and the caller and counts a few thousand.
- callgrind writes no output for a haproxy run as root ("can not open cache simulation output file") unless `global` has
  `chroot /`.
- `RUSTC_BOOTSTRAP=1 cargo rustc -p hap-proxy --lib -- -Zprint-type-sizes` shows what a connection's task holds. An
  `async fn` keeps each argument twice, which an idle connection pays for.

## Ends (`term_events`)

The server's mux and endpoint slots come from two places of mux_fcgi.c: `fcgi_conn_report_term_evt` (the connection:
read ends at the end of `fcgi_process_demux`, send errors in `fcgi_send`, the timeout task, `fcgi_release`, the aborts
of a soft stop) and `se_report_term_evt` (the stream's endpoint: `fcgi_strm_propagate_term_flags`, which runs again
with each `rcv_buf` which leaves nothing, hence `E6E1E6`; `fcgi_strm_send_abort`: `C`; `fcgi_snd_buf` of a stream in
error). Ours tells both from `stream/ends.rs`, which asks `fcgi::Seen`: the handle leaves it behind when it is
dropped, before the end of the stream, so a new event of the connection or stream goes there.

A line which needs nothing later (no `%B`) is written when the response's head is there, and `conclude` runs at the end
of the stream: what such a line shows is added in `ends::places`. Look at one request with and without `%B`.

## The random cases

`random_cases.py SEED COUNT` runs both at once. Run it first with `OURS` set to the reference: those which differ there
go by timing. It prints three cases; to sort them all, call `one(seed, n)` for every `n` and pickle the pairs
(`one` returns client answers, the application's lines and the log for each side).

A `shut` or `raw2` case needs `h=<hex>`; without it the application's thread dies
and only that case is affected.
