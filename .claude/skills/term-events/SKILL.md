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
- everything above is told once, from how the stream ended (`stream/ends.rs`: `conclude`);
- without a stream, `log/stream.rs` (`Failed::term_events`, `note_handshake`).

So a new way to end a stream needs a case in `ends.py` and a look at `conclude`, not a call at the place.

`ends.py` (copy to a scratch directory): run once with `../upstream/ref/haproxy`, once with `target/debug/haproxy`,
`diff`. In `tcp` mode the `t:` cases print the line of the case before when the log is late: compare the set.
The reference's answers shift with timing for a client which closes at once after its request.

`h2tls.py` with `h2c.py` does the same for HTTP/2, TLS and PROXY protocol lines; make `s.pem` beside them with
`openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=a`.

`scripts/noserver.py` (streams which get no connection) and `scripts/cli_ends.py` (streams ended by the CLI and by a
soft stop) print what differs from the reference. A server which has not been connected to shows three ways: no
attempt `-,-` (server mux, socket), `connect()` failing at once `-,` with `bc_err`, refused `,F7`.
