---
name: term-events
description: Compare the `term_events` fetch (which layer ended a connection, in which order) of the reference haproxy and ours over every kind of end. Use for any work on crates/hap-proxy/src/stream/ends.rs, the events Transport notes, or a stream/session end path whose log shows `term_events`.
---

# term_events

Slots: `{client socket, client mux, client endpoint, stream, server endpoint, server mux, server socket}`;
`-` is a slot which does not exist, empty one has had no event. Lower case is the client's side, upper the server's.
Letters: f socket, h handshake, x TLS, m mux, e endpoint, s stream; the digit is the event
(`include/haproxy/connection-t.h`: `*_term_event_type`). A place keeps four, never the same twice in a row.

C reports from about 150 places (`grep -rn report_term_evt src include`). Here:

- the socket notes its own reads and writes (`Transport::note`, kept with the `Probe`);
- what only the place knows is noted there and kept in `Ends` or in the mux's own log (attempts given up,
  whether the response was all there, who ended a tunnel, h2 streams, the TLS layer);
- the rest is told once, from how the stream ended (`stream/ends.rs`: `conclude`);
- without a stream, `log/stream.rs` (`Failed::term_events`, `note_handshake`).

So a new way to end a stream needs a case and, where only the place knows, a note there: not one more condition
in `conclude` which guesses it. An event must cost a request nothing (`icount.py keep` and `h2`, release).

The TLS layer has `x2`/`x3` from the socket's reads and `x1` where the connection is closed
(`Probe::report_close`) or half-closed. `close_notify()` alone says nothing: a connection which C closes after
the log line has no `x1` in it.

Noise, the reference against itself: `fB`/`FB` for `f2`/`F2` (`poll()` saw the hang-up first; ours never says
`B`), `fA` in the same way, and in `tcp` mode lines of two cases joined. Compare lines with `B` read as `2`.

A change is measured against a build of `main` run on the same sets: `cases_h2b_tunnel_end.py` (35 to 47 of 102),
`cli_ends.py` and `cases_h2srv.py` differ from the reference in rows which change from run to run, so compare which
cases differ in several runs, not one count. All sets for three binaries take 5 minutes under
`catch-up/side.py -j 6 -t 400` (its limit of 120 s ends the HTTP/2 sets without a word in their output); `exchange.py`/`h2backend.py` sets take `OURS=` and need no reference run of their own.

Sets beside `ends.py`, each run with both binaries (their first lines say how):

- `cases_named.py` (`exchange.py`), `cases_named_h2.py` (`h2backend.py`): single ends with exact order;
- `cases_h2conn.py` (`h2frames.py`), `cases_h2srv.py` (`h2backend.py`): what an HTTP/2 client or server does
  to its connection;
- `h3ends.py`: HTTP/3 clients, and with `--server` QUIC servers (the reference is the other end);
- `kinds.py`: connect timeouts, queues, `option abortonclose`, FastCGI applications;
- `scripts/tcp_connect_ends.py`: what `mode tcp` logs when the client ends before, during and after the connect.
  An orderly end known before the attempt shuts nothing (`--`/`sC`), one heard of while it is made is `CC`; a failed
  attempt with a delay ahead, and a queue, end an end known before with `--`;
- `TLS=1 ends.py` (with `s.pem`): the same ends with TLS on both sides.

`tcp_connect_ends.py` varies in the reference too. Save two runs of it, and count only the rows where those agree and
ours differs from both, the last column (milliseconds) left out. Do the same for a build of `main`, to see what the
change fixed and what it broke.

`ends.py` (copy to a scratch directory): run once with `../upstream/ref/haproxy`, once with `target/debug/haproxy`,
`diff`. In `tcp` mode the `t:` cases print the line of the case before when the log is late: compare the set.
The reference's answers shift with timing for a client which closes at once after its request.

`h2tls.py` with `h2c.py` does the same for HTTP/2, TLS and PROXY protocol lines; make `s.pem` beside them with
`openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=a`.

`scripts/noserver.py` (streams which get no connection) and `scripts/cli_ends.py` (streams ended by the CLI and by a
soft stop) print what differs from the reference. A server which has not been connected to shows three ways: no
attempt `-,-` (server mux, socket), `connect()` failing at once `-,` with `bc_err`, refused `,F7`.

Which call of C is behind an event: run the reference under `strace -D -f -tt` (a wrapper script which `ONLY=`
of `h2backend.py`/`exchange.py` takes as the binary; without `-D` the script's `terminate()` leaves haproxy
running) with `-dt h1:state:advanced -dt stream:state:advanced`.

A tunnel over HTTP which a timeout had a part in records what each side did in order (`Steps` of `stream/ends.rs`,
pushed by `stream/tunnel.rs`), with the shutdowns of HTTP/1 sockets noted as they are made. Cases:
`cases_h2b_tunnel_end.py`, `cases_tunnel_client_silent.py` (with `LOG=1` and a `log-format` with `te=`). A server
which stops reading (an HTTP/2 window left shut, or 30 MB to an HTTP/1 server which sleeps) is a case of its own:
the client is not read then, and only the time for a write to the server runs (`sD`). The
`sends` cases of the former differ between two runs of the reference too: data and the client's end in one frame
or two, `fB` or `f2`.
