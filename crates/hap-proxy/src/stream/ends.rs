//! What `term_events` says of a stream. C reports from wherever a layer
//! notices an end; here the socket notes its own reads and writes, and the
//! rest is told from how the stream ended, once it has
//! (`.claude/skills/term-events`).

use crate::h1::Glitched;
use crate::h2::backend::ServerStream;
use hap_core::term_events::{Place, TermLog, event};

use super::Stream;
use crate::server::ServerMux;
use crate::session::ClientMux;

/// The places above the sockets.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Ends {
    client_mux: TermLog,
    client_endpoint: TermLog,
    stream: TermLog,
    server_endpoint: TermLog,
    server_mux: TermLog,
    /// The server connection was never there (`SC`), but C shows its `F7`.
    refused: bool,
    /// A connection given up before it was established, whose close C shows.
    abandoned: bool,
    /// The connection whose events C has the other way round: the one which
    /// was told of the other side's close before it read its own.
    swapped: Option<bool>,
    /// What the attempts which were given up told the stream.
    attempts: TermLog,
    /// Set once a response head is taken: whether the response was not all
    /// there with it, or came before the request had ended. C shuts the
    /// server's side first then.
    pub(crate) response_apart: Option<bool>,
    /// The server connection was closed, not kept, although the response was
    /// there or a rule's to end.
    pub(crate) server_dropped: bool,
    /// The request's body was refused by the parser.
    pub(crate) request_refused: bool,
    /// A wait for the request's body ran out of time (`HTTP_RULE_RES_ABRT`).
    pub(crate) wait_expired: bool,
    /// The same of a rule of the response, whose own time it was.
    pub(crate) own_wait_expired: bool,
    /// The two sides stood as a tunnel over HTTP.
    pub(crate) tunnelled: bool,
    /// The client's end closed the server's connection, of which nothing was
    /// read (`option nolinger`).
    pub(crate) silenced: bool,
    /// A tunnel over HTTP ended by both sides closing; `true` if the server
    /// did so first.
    pub(crate) tunnel: Option<bool>,
    /// `silent-drop` has put the client's socket into repair mode.
    pub(crate) muted: bool,
    /// What happened to a tunnel over HTTP with an HTTP/1 client, in order.
    pub(crate) steps: Steps,
    /// [`conclude`] has run: nothing more is asked of the server's mux.
    concluded: bool,
}

/// What a side of a tunnel over HTTP did, or what ran out on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    ClientEnd,
    /// The server closed, `true` with an error.
    ServerEnd(bool),
    ClientSilent,
    ServerSilent,
    /// Both at once.
    Silent,
    /// The server took no more for its time.
    Stalled,
}

/// The [`Step`]s of a tunnel; each happens once.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Steps([Option<Step>; 5]);

impl Steps {
    pub(crate) fn push(&mut self, step: Step) {
        if !self.0.contains(&Some(step))
            && let Some(free) = self.0.iter_mut().find(|s| s.is_none())
        {
            *free = Some(step);
        }
    }

    /// The server's connection still has something to send, so it has not
    /// been shut.
    fn stalled(self) -> bool {
        self.0.contains(&Some(Step::Stalled))
    }

    fn silence(self) -> bool {
        self.0.iter().flatten().any(|s| {
            matches!(
                s,
                Step::ClientSilent | Step::ServerSilent | Step::Silent | Step::Stalled
            )
        })
    }
}

/// A tunnel which a timeout had a part in: each step is told to the places as
/// C's stream passes it on. `http1` if the server's connection is the
/// stream's own.
fn timed_out_ends(ends: &mut Ends, http1: bool) {
    let steps = ends.steps;
    let mut client_mux = TermLog::default();
    let mut server_mux = TermLog::default();
    let mut client_endpoint = TermLog::default();
    let mut server_endpoint = TermLog::default();
    let mut stream = TermLog::default();
    // Whether each side has been shut, which happens once.
    let (mut client_shut, mut server_shut) = (false, false);
    macro_rules! shut {
        ($server:literal, $shut:ident, $endpoint:ident, $mux:ident) => {
            if !$shut {
                $shut = true;
                stream.report(Place::Stream, $server, event::SHUTW);
                $endpoint.report(Place::Endpoint, $server, event::SHUTW);
                if !$server || http1 {
                    $mux.report(Place::Mux, $server, event::SHUTW);
                }
            }
        };
    }
    for step in steps.0.into_iter().flatten() {
        match step {
            Step::ClientEnd => {
                stream.report(Place::Stream, false, event::SHUTR);
                client_endpoint.report(Place::Endpoint, false, event::SHUTR);
                client_mux.report(Place::Mux, false, event::SHUTR);
                shut!(true, server_shut, server_endpoint, server_mux);
            }
            Step::ServerEnd(error) => {
                let seen = if error { event::RCV_ERR } else { event::SHUTR };
                // Behind its shutdown the stream is only told of an end.
                let told = if server_shut { event::SHUTR } else { seen };
                stream.report(Place::Stream, true, told);
                server_endpoint.report(Place::Endpoint, true, seen);
                if http1 {
                    server_mux.report(Place::Mux, true, seen);
                }
                shut!(false, client_shut, client_endpoint, client_mux);
            }
            Step::ClientSilent => {
                stream.report(Place::Stream, false, event::TIMEOUT);
                shut!(true, server_shut, server_endpoint, server_mux);
            }
            Step::ServerSilent => {
                stream.report(Place::Stream, true, event::TIMEOUT);
                shut!(false, client_shut, client_endpoint, client_mux);
            }
            Step::Stalled => {
                stream.report(Place::Stream, true, event::TIMEOUT);
                shut!(true, server_shut, server_endpoint, server_mux);
                shut!(false, client_shut, client_endpoint, client_mux);
            }
            Step::Silent => {
                stream.report(Place::Stream, false, event::TIMEOUT);
                stream.report(Place::Stream, true, event::TIMEOUT);
                shut!(true, server_shut, server_endpoint, server_mux);
                shut!(false, client_shut, client_endpoint, client_mux);
            }
        }
    }
    // A connection whose end was read behind its shutdown is shut once more
    // as it is closed.
    for (mux, server) in [(&mut client_mux, false), (&mut server_mux, true)] {
        if mux.has_of(server, &[event::SHUTR, event::RCV_ERR]) {
            mux.report(Place::Mux, server, event::SHUTW);
        }
    }
    ends.stream = stream;
    ends.client_endpoint = client_endpoint;
    ends.server_endpoint = server_endpoint;
    ends.client_mux = client_mux;
    ends.server_mux = server_mux;
}

/// How an attempt which is to be made again failed.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Attempt {
    Closed,
    TimedOut,
    Refused,
}

impl Ends {
    /// Notes what the stream was told by an attempt which it gives up, as it
    /// happens: the log is the stream's, not the connection's.
    pub(crate) fn attempt_failed(&mut self, how: Attempt, reset: bool) {
        let mut note = |event| self.attempts.report(Place::Stream, true, event);
        match how {
            Attempt::Closed if reset => note(event::TRUNCATED_RCV_ERR),
            Attempt::Closed => note(event::TRUNCATED_SHUTR),
            Attempt::Refused => note(event::SHUTR),
            Attempt::TimedOut => {
                note(event::TIMEOUT);
                note(event::SHUTW);
            }
        }
    }
}

/// What of the ended stream decides which events there were.
#[derive(Clone, Copy)]
struct Outline {
    termination: [u8; 2],
    /// The client's connection goes with the stream.
    closes: bool,
    request_complete: bool,
    /// A rule ended the response (`s->scb`).
    response_rule: bool,
    close_delimited: bool,
    tcp: bool,
    /// HTTP/2 or HTTP/3 on the client's side.
    multiplexed: bool,
    /// The client gave the stream up (`RST_STREAM`, `STOP_SENDING`).
    client_reset: bool,
    /// The connection of HTTP/2 has been given up for an error, which its
    /// `GOAWAY` said.
    client_failed: bool,
    /// The stream was reset for a protocol error of its own.
    client_refused: bool,
    /// HTTP/3, whose reset of a request still being sent is not an end.
    client_quic: bool,
    /// Of a tunnel over HTTP, which went through.
    upgraded: Option<bool>,
    /// Of a tunnel.
    server_first: bool,
}

/// What the stream is told by a connection to an HTTP/2 server which other
/// streams share, in place of what its socket says: of its end.
fn shared_server_end(ends: &mut Ends, server: &ServerStream, failed_elsewhere: bool) {
    ends.server_endpoint = server.seen.events;
    let cut = server
        .seen
        .events
        .has_of(true, &[event::TRUNCATED_SHUTR, event::TRUNCATED_RCV_ERR]);
    let complete = server
        .seen
        .events
        .has_of(true, &[event::SHUTR, event::RCV_ERR]);
    if server.seen.events.has_of(true, &[event::SND_ERR]) {
        ends.stream.report(Place::Stream, true, event::SND_ERR);
    }
    if cut {
        ends.stream
            .report(Place::Stream, true, event::TRUNCATED_SHUTR);
    } else if complete {
        ends.stream.report(Place::Stream, true, event::SHUTR);
    } else if failed_elsewhere {
        ends.stream
            .report(Place::Stream, true, event::TRUNCATED_RCV_ERR);
    }
}

/// Whether the server's end cut its response short with an error.
fn server_seen_cut(endpoint: TermLog) -> bool {
    endpoint.has_of(true, &[event::TRUNCATED_RCV_ERR])
}

/// And of the shutdown of its side.
fn shared_server_shut(
    ends: &mut Ends,
    server: &ServerStream,
    request_complete: bool,
    failed_elsewhere: bool,
) {
    let cut = server
        .seen
        .events
        .has_of(true, &[event::TRUNCATED_SHUTR, event::TRUNCATED_RCV_ERR]);
    let complete = server
        .seen
        .events
        .has_of(true, &[event::SHUTR, event::RCV_ERR]);
    // The server's side is shut apart from its end being seen: while the
    // request has not ended, or with a response which came in two goes.
    let apart = if cut {
        !request_complete && !server.unconnected
    } else if complete {
        server.seen.late || !request_complete
    } else {
        failed_elsewhere
    };
    if apart {
        ends.stream.report(Place::Stream, true, event::SHUTW);
    }
}

/// What a FastCGI application has said the stream of by ending its request.
fn application_end(ends: &mut Ends, whole: bool, reset: bool) {
    let event = match (reset, whole) {
        (false, true) => event::SHUTR,
        (false, false) => event::TRUNCATED_SHUTR,
        (true, true) => event::RCV_ERR,
        (true, false) => event::TRUNCATED_RCV_ERR,
    };
    ends.stream.report(Place::Stream, true, event);
    ends.server_endpoint.report(Place::Endpoint, true, event);
}

fn fcgi_seen(stream: &Stream<'_>) -> Option<crate::fcgi::Seen> {
    match stream.server_conn.as_ref().map(|c| &c.mux) {
        Some(ServerMux::Fcgi(link, ties)) => crate::fcgi::seen(link, ties),
        _ => None,
    }
}

/// Fills in what the end of the stream means for each place.
pub(crate) fn conclude(stream: &mut Stream<'_>, request_complete: bool, closes: bool) {
    let multiplexed = stream.pipe.is_none() && !matches!(stream.session.mux, ClientMux::H1(_));
    let upgraded = stream.ends.tunnel.filter(|_| stream.termination == *b"--");
    let outline = Outline {
        termination: stream.termination,
        closes,
        request_complete,
        // `return` among the response rules answers in the server's place too.
        response_rule: stream.response_refused || stream.termination == *b"LH",
        close_delimited: stream.until_close || stream.server_cut,
        tcp: stream.pipe.is_some(),
        multiplexed,
        client_reset: multiplexed
            && stream
                .session
                .mux
                .facts()
                .is_some_and(|f| f.abort.is_some()),
        upgraded,
        client_failed: multiplexed
            && match &stream.session.mux {
                ClientMux::H2(link, _) => crate::h2::term_log(link).is_some_and(|log| {
                    let errors = [event::PROTO_ERR, event::INTERNAL_ERR, crate::h2::OTHER_ERR];
                    errors.iter().any(|&e| log.has(e))
                }),
                _ => false,
            },
        client_refused: match &stream.session.mux {
            ClientMux::H2(link, sid) if multiplexed => crate::h2::refused_stream(link, *sid),
            _ => false,
        },
        client_quic: matches!(stream.session.mux, ClientMux::Quic(..)),
        server_first: stream.pipe.as_ref().is_some_and(|p| p.server_left_first()),
    };
    let socket = stream.session.probe.as_ref();
    let client_socket = socket.map(|p| p.events()).unwrap_or_default();
    let server = stream.server_conn.as_ref();
    let server_probe = server.and_then(|c| c.probe.clone().or_else(|| c.mux.probe()));
    let server_socket = server_probe
        .as_ref()
        .map(|p| p.events())
        .unwrap_or_default();
    let unreached = matches!(&outline.termination, b"SC" | b"sC");
    // A client which was gone before the stream was made gives it up before
    // the server has anything of it.
    let connected = server.is_some() && !unreached && !stream.client_left;

    let mut ends = stream.ends;
    // Without a server to ask there was no connection to say anything of.
    let tried = server.map_or(stream.record.failure.is_some(), |c| {
        !matches!(c.mux, ServerMux::Unbegun)
    });
    ends.refused = outline.termination == *b"SC" && tried;
    // Before anything else: what its own connection tells the stream.
    let h2 = match server.map(|c| &c.mux) {
        Some(ServerMux::H2(link, ties)) if connected && !outline.tcp => {
            crate::h2::backend::server_stream(link, ties.sid.get(), &ties.seen)
        }
        _ => None,
    };
    let fcgi = (connected && !outline.tcp)
        .then(|| fcgi_seen(stream))
        .flatten();
    let [cause, state] = outline.termination;
    let eos = client_socket.has(event::SHUTR);
    let reset = client_socket.has(event::RCV_ERR);
    // The connection of a multiplexed stream outlives it, unless the client
    // has ended that.
    if outline.closes
        && (!outline.multiplexed || eos || reset)
        && let Some(ServerMux::H2(link, ..)) = server.map(|c| &c.mux)
        && connected
        && !outline.tcp
    {
        crate::h2::backend::client_leaves(link);
    }
    let client = |place: Place, event: u8, ends: &mut Ends| match place {
        Place::Mux => ends.client_mux.report(place, false, event),
        Place::Endpoint => ends.client_endpoint.report(place, false, event),
        _ => ends.stream.report(place, false, event),
    };
    let server_eos = server_socket.has(event::SHUTR);
    let server_reset = server_socket.has(event::RCV_ERR);
    let timeout = matches!(cause, b'c' | b's');
    // A connection which other streams share stays.
    let shared = server.is_some_and(|c| {
        matches!(
            c.mux,
            ServerMux::H2(..) | ServerMux::Quic(..) | ServerMux::Fcgi(..)
        )
    });
    let (glitched, answered) = stream.server_glitched;
    // In error for its glitches, with a receive error of the mux's own.
    let failed = connected && glitched == Glitched::Fails;
    // The parser of the request's body refused it: nothing more is said to the
    // client's mux, and the server's side is given up.
    let refused_request = ends.request_refused && !outline.multiplexed;
    // One which does not serve again behind a whole response says so as well,
    // and what was read of its end until then is told.
    let unkept = ends.server_dropped && (outline.response_rule || outline.termination == *b"--");
    let killed = connected
        && !shared
        && (glitched != Glitched::Tolerated
            || (outline.termination != *b"--" && !outline.response_rule)
            || unkept
            || (outline.close_delimited && (server_eos || server_reset)));
    // Whether the client's side is shut before the server's.
    // A request refused on its stream of HTTP/2 while it was being sent: the
    // stream has been told of the end before the analyser says why.
    let refused_stream = outline.client_refused && cause == b'P';
    let refused_request = refused_request || refused_stream;
    let apart = ends.response_apart == Some(true);
    // A tunnel which the server ended before it reset it: the client's side is
    // shut before the server's, as if the client had ended the stream.
    let half_ended = ends.tunnelled
        && h2.as_ref().is_some_and(|h2| {
            h2.seen
                .events
                .starts_with(true, [event::SHUTR, event::RESET_RECEIVED])
        });
    // The client took nothing of the response for its time, so its side is
    // shut first.
    let stalled_client = cause == b'c'
        && state == b'D'
        && outline.request_complete
        && !outline.tcp
        && !outline.multiplexed
        && outline.upgraded.is_none();
    let client_first = half_ended
        || stalled_client
        || refused_stream
        || (cause == b'C' || cause == b'-' && !apart) && !refused_request;

    let timed_out = ends.tunnelled && timeout && ends.steps.silence();
    let mut server_stalled = false;
    if timed_out {
        timed_out_ends(&mut ends, !shared);
        // The connection of a multiplexed client keeps its own account.
        if multiplexed {
            ends.client_mux = TermLog::default();
        }
    } else if ends.silenced && outline.upgraded.is_some() {
        silenced_ends(&mut ends, multiplexed, h2.is_some());
    } else if let Some(server_first) = outline.upgraded {
        upgraded_ends(
            &mut ends,
            &outline,
            server_first,
            (eos, server_eos),
            h2.as_ref(),
        );
    } else if outline.tcp {
        conclude_tcp(
            &mut ends,
            &outline,
            (eos, reset),
            (server_eos, server_reset),
            connected,
        );
    } else {
        // What the client did, if that is what ended the stream. A stream
        // of HTTP/2 or HTTP/3 is told of its own end by the connection.
        if cause == b'C' && outline.multiplexed {
            let whole = outline.request_complete;
            let shutr = if whole {
                event::SHUTR
            } else {
                event::TRUNCATED_SHUTR
            };
            let rcv_err = if whole {
                event::RCV_ERR
            } else {
                event::TRUNCATED_RCV_ERR
            };
            if outline.client_failed && !eos && !reset {
                client(Place::Stream, rcv_err, &mut ends);
            } else {
                if outline.client_refused {
                    client(Place::Endpoint, event::PROTO_ERR, &mut ends);
                }
                let endpoint = match (eos, reset) {
                    (_, true) => Some(rcv_err),
                    (true, _) => Some(shutr),
                    // `STOP_SENDING` of a whole request is its end;
                    // `RESET_STREAM` of one which is not says only that.
                    _ if outline.client_reset && outline.client_quic => {
                        if whole {
                            Some(shutr)
                        } else {
                            client(Place::Endpoint, event::RESET_RECEIVED, &mut ends);
                            client(Place::Stream, rcv_err, &mut ends);
                            None
                        }
                    }
                    _ if outline.client_reset => {
                        client(Place::Endpoint, event::RESET_RECEIVED, &mut ends);
                        Some(shutr)
                    }
                    _ => outline.client_refused.then_some(shutr),
                };
                if let Some(endpoint) = endpoint {
                    client(Place::Endpoint, endpoint, &mut ends);
                    client(Place::Stream, shutr, &mut ends);
                }
            }
            if reset {
                client(Place::Mux, event::TRUNCATED_RCV_ERR, &mut ends);
            } else if eos {
                client(Place::Mux, event::TRUNCATED_SHUTR, &mut ends);
            }
        } else if refused_stream {
            client(Place::Endpoint, event::PROTO_ERR, &mut ends);
            client(Place::Endpoint, event::TRUNCATED_SHUTR, &mut ends);
            client(Place::Stream, event::TRUNCATED_SHUTR, &mut ends);
        } else if refused_request {
            client(Place::Endpoint, event::PROTO_ERR, &mut ends);
            client(Place::Stream, event::SHUTR, &mut ends);
            client(Place::Stream, event::PROTO_ERR, &mut ends);
        } else if stream.client_broken {
            // A receive error of the mux's own making.
            let seen = if outline.request_complete {
                event::RCV_ERR
            } else {
                event::TRUNCATED_RCV_ERR
            };
            client(Place::Mux, seen, &mut ends);
            client(Place::Endpoint, seen, &mut ends);
            client(Place::Stream, seen, &mut ends);
        } else if cause == b'C' && (eos || reset) {
            let (endpoint, seen, mux) = match (reset, outline.request_complete) {
                (false, true) => (Some(event::SHUTR), event::SHUTR, Some(event::SHUTR)),
                (false, false) => (
                    Some(event::TRUNCATED_SHUTR),
                    event::TRUNCATED_SHUTR,
                    Some(event::TRUNCATED_SHUTR),
                ),
                (true, true) => (None, event::RCV_ERR, None),
                (true, false) => (
                    Some(event::TRUNCATED_RCV_ERR),
                    event::TRUNCATED_SHUTR,
                    Some(event::TRUNCATED_RCV_ERR),
                ),
            };
            if let Some(mux) = mux {
                client(Place::Mux, mux, &mut ends);
            }
            if let Some(endpoint) = endpoint {
                client(Place::Endpoint, endpoint, &mut ends);
            }
            client(Place::Stream, seen, &mut ends);
        }
        // A server's end which was seen before what ends the stream now.
        let early = h2
            .as_ref()
            .filter(|h2| h2.closed || (outline.response_rule && !h2.seen.late));
        if let Some(h2) = early {
            shared_server_end(&mut ends, h2, false);
        }
        let ended = fcgi.and_then(|f| f.ended);
        if let Some(whole) = ended {
            application_end(&mut ends, whole, server_reset);
        }
        // The server took none of the request for its time (`SH`): its side timed
        // out, and what it has not taken goes with no shutdown of its socket.
        server_stalled = cause == b'S'
            && state == b'H'
            && connected
            && !outline.request_complete
            && !server_eos
            && !server_reset
            // Nor has its stream been told of anything.
            && h2.as_ref().map_or(!shared || fcgi.is_some(), |h2| {
                !h2.failed && !h2.closed && h2.seen.events.is_empty()
            });
        // A rule of the response which ran out of its own time is no
        // timeout of the stream.
        if (timeout || server_stalled) && !unreached && state != b'Q' && !ends.own_wait_expired {
            let server = cause == b's' || server_stalled;
            ends.stream.report(Place::Stream, server, event::TIMEOUT);
        }
        if ends.wait_expired {
            client(Place::Stream, event::INTERCEPTED, &mut ends);
        }
        match cause {
            // A rule which waited for the response's body has given up.
            b's' if outline.response_rule => {
                ends.stream.report(Place::Stream, true, event::INTERCEPTED);
            }
            b'P' | b'L' if outline.response_rule => {
                ends.stream.report(Place::Stream, true, event::INTERCEPTED);
            }
            b'P' if state != b'R' && connected => {}
            b'P' if refused_request => {}
            b'P' | b'L' => client(Place::Stream, event::INTERCEPTED, &mut ends),
            b'I' => {
                let response = matches!(state, b'H' | b'D');
                ends.stream
                    .report(Place::Stream, response, event::INTERNAL_ERR);
            }
            _ => {}
        }
        // What the server did.
        let server_cut_it =
            cause == b'S' || (cause == b'P' && !outline.response_rule && !refused_request);
        if let Some(h2) = &h2 {
            let broken = h2.failed && !h2.closed && !h2.unconnected && cause == b'S';
            if early.is_none() {
                shared_server_end(&mut ends, h2, broken);
            }
            if !half_ended {
                shared_server_shut(&mut ends, h2, outline.request_complete, broken);
            }
            ends.refused = h2.unconnected && h2.failed;
        } else if failed {
            let seen = if answered {
                event::RCV_ERR
            } else {
                event::TRUNCATED_RCV_ERR
            };
            ends.stream.report(Place::Stream, true, seen);
            ends.server_endpoint.report(Place::Endpoint, true, seen);
            ends.server_mux.report(Place::Mux, true, seen);
        } else if connected
            && (server_eos || server_reset)
            && (server_cut_it || outline.close_delimited || unkept && !outline.response_rule)
        {
            // A tunnel has had the end of its response with the `101`.
            let truncated = server_cut_it && !ends.tunnelled;
            let (endpoint, mux) = match (server_reset, truncated) {
                (false, false) => (event::SHUTR, event::SHUTR),
                (false, true) => (event::TRUNCATED_SHUTR, event::TRUNCATED_SHUTR),
                (true, false) => (event::RCV_ERR, event::RCV_ERR),
                (true, true) => (event::TRUNCATED_RCV_ERR, event::TRUNCATED_RCV_ERR),
            };
            let seen = if truncated {
                event::TRUNCATED_SHUTR
            } else {
                event::SHUTR
            };
            ends.stream.report(Place::Stream, true, seen);
            ends.server_endpoint.report(Place::Endpoint, true, endpoint);
            ends.server_mux.report(Place::Mux, true, mux);
        }
        // A response which the parser refused.
        // A FastCGI response which the mux refuses is an error to the stream,
        // which shuts the server's side before its analyser says why.
        let mut shut_already = false;
        if cause == b'P' && state != b'R' && connected && !outline.response_rule && !refused_request
        {
            if fcgi.is_some() && ended.is_none() && !(server_eos || server_reset) {
                for event in [event::TRUNCATED_RCV_ERR, event::SHUTW] {
                    ends.stream.report(Place::Stream, true, event);
                }
                shut_already = true;
            } else if h2.is_none() && !(server_eos || server_reset) {
                ends.stream.report(Place::Stream, true, event::SHUTR);
                ends.server_endpoint
                    .report(Place::Endpoint, true, event::PROTO_ERR);
            }
            ends.stream.report(Place::Stream, true, event::PROTO_ERR);
        }
        // `h1_snd_buf` refusing the end of a message shorter than announced.
        if stream.short_of_length {
            client(Place::Endpoint, event::PROTO_ERR, &mut ends);
            client(Place::Stream, event::SND_ERR, &mut ends);
        }
        // The ends of the stream shut both sides.
        let server_seen = ends.stream.has_of(
            true,
            &[event::SHUTR, event::RCV_ERR, event::TRUNCATED_SHUTR],
        );
        let shut_server = |ends: &mut Ends| {
            // Not for the receive error of the mux's own. While the request
            // has not ended, the server's end is not the end of its side.
            // Behind a response which came apart from its head the end which
            // closed it does not shut the side.
            let delimited = apart && !server_cut_it && outline.close_delimited;
            if !shut_already
                && (!server_seen
                    || failed
                    || half_ended
                    || h2.is_none() && (!outline.request_complete || delimited))
            {
                ends.stream.report(Place::Stream, true, event::SHUTW);
            }
        };
        if client_first {
            ends.stream.report(Place::Stream, false, event::SHUTW);
            if refused_stream {
                ends.stream.report(Place::Stream, false, event::PROTO_ERR);
            }
            shut_server(&mut ends);
        } else {
            shut_server(&mut ends);
            ends.stream.report(Place::Stream, false, event::SHUTW);
        }
        ends.client_endpoint
            .report(Place::Endpoint, false, event::SHUTW);
        if connected {
            ends.server_endpoint
                .report(Place::Endpoint, true, event::SHUTW);
        }
        // A request given up while it is being sent to a QUIC server has its
        // stream cancelled, and a FastCGI application is told to abort one.
        if fcgi.is_some_and(|f| f.aborts)
            || matches!(server.map(|c| &c.mux), Some(ServerMux::Quic(..)))
                && connected
                && cause == b'C'
                && !outline.request_complete
        {
            ends.server_endpoint
                .report(Place::Endpoint, true, event::CANCELLED);
        }
        // A FastCGI stream in error says so again as it is read once more.
        if fcgi.is_some() && server_reset && server_seen_cut(ends.server_endpoint) {
            ends.server_endpoint
                .report(Place::Endpoint, true, event::TRUNCATED_RCV_ERR);
        }
        // A connection whose end has been read tells its stream once more,
        // but not behind a `GOAWAY`.
        let told_away = match server.map(|c| &c.mux) {
            Some(ServerMux::H2(link, ..)) => {
                crate::h2::term_log(link).is_some_and(|log| log.has(event::RESET_RECEIVED))
            }
            _ => false,
        };
        if let Some(h2) = &h2
            && !told_away
            && h2.closed
            && !h2.unconnected
            // Not for a request still being sent with no response yet.
            && (ends.response_apart.is_some() || outline.request_complete)
        {
            for seen in [event::TRUNCATED_SHUTR, event::TRUNCATED_RCV_ERR] {
                if h2.seen.events.has_of(true, &[seen]) {
                    ends.server_endpoint.report(Place::Endpoint, true, seen);
                }
            }
        }
        if killed {
            ends.server_mux.report(Place::Mux, true, event::SHUTW);
        }
    }
    let closes = if timed_out {
        false
    } else if outline.tcp || outline.upgraded.is_some() {
        !outline.multiplexed
    } else {
        // The connection of a multiplexed stream outlives it.
        // Nothing keeps a connection whose client has ended and which only
        // has an error to take.
        let done = eos && outline.termination != *b"--";
        // Before the response, the client still gets one of the proxy's own,
        // and its connection goes after the log line.
        (outline.closes || done)
            && (cause != b'c' || state == b'D')
            && !outline.multiplexed
            && !refused_request
    };
    if closes {
        if !outline.tcp && outline.upgraded.is_none() {
            ends.client_mux.report(Place::Mux, false, event::SHUTW);
        }
        // What the client has not taken goes with the reset, not with a shutdown.
        if let Some(probe) = socket
            && !stalled_client
            && !reset
            && !client_socket.has(event::SND_ERR)
        {
            if ends.muted {
                probe.report_muted_close();
            } else {
                probe.report_close(false);
            }
        }
    }
    // The tunnel has noted the shutdowns as it made them.
    if timed_out
        && !multiplexed
        && let Some(probe) = socket
        && !probe.events().has(event::SHUTW)
    {
        probe.report_close(false);
    }
    let kills = if timed_out {
        connected && !shared && !server_socket.has(event::SHUTW) && !ends.steps.stalled()
    } else if outline.tcp || outline.upgraded.is_some() {
        connected && !shared
    } else {
        killed
    };
    ends.abandoned = kills && server_probe.is_none() && cause == b'C' && state == b'C';
    ends.stream = ends.attempts.then(ends.stream);
    if let Some(probe) = &server_probe
        && kills
        && !server_stalled
        && !server_reset
        && !server_socket.has(event::SND_ERR)
    {
        probe.report_close(false);
    }
    ends.concluded = true;
    stream.ends = ends;
}

/// A tunnel over HTTP whose two sides have closed: as in `mode tcp`, with the
/// endpoints told besides.
fn upgraded_ends(
    ends: &mut Ends,
    outline: &Outline,
    server_first: bool,
    (eos, server_eos): (bool, bool),
    server: Option<&ServerStream>,
) {
    let outline = Outline {
        server_first,
        termination: *b"--",
        ..*outline
    };
    let multiplexed_server = server.is_some();
    conclude_tcp(ends, &outline, (eos, false), (server_eos, false), true);
    // The connection of a multiplexed client keeps its own account.
    if outline.multiplexed {
        ends.client_mux = TermLog::default();
    }
    if server_first && !eos {
        unanswered_tunnel(ends);
        return;
    }
    // The client's own end was read after the shutdown, whether or not the
    // server's connection, which others may share, has ended.
    if server_first && eos {
        ends.swapped = Some(false);
    }
    let (first, second) = if server_first {
        (&mut ends.server_endpoint, &mut ends.client_endpoint)
    } else {
        (&mut ends.client_endpoint, &mut ends.server_endpoint)
    };
    *first = TermLog::default();
    first.report(Place::Endpoint, server_first, event::SHUTR);
    first.report(Place::Endpoint, server_first, event::SHUTW);
    *second = TermLog::default();
    second.report(Place::Endpoint, !server_first, event::SHUTW);
    second.report(Place::Endpoint, !server_first, event::SHUTR);
    if multiplexed_server {
        ends.server_mux = TermLog::default();
    }
}

/// A tunnel which the server has closed: the client is shut, and its answer is
/// not there when the line is written.
fn unanswered_tunnel(ends: &mut Ends) {
    ends.stream = TermLog::default();
    ends.stream.report(Place::Stream, true, event::SHUTR);
    ends.stream.report(Place::Stream, false, event::SHUTW);
    ends.client_mux = TermLog::default();
    ends.client_mux.report(Place::Mux, false, event::SHUTW);
    ends.client_endpoint = TermLog::default();
    ends.client_endpoint
        .report(Place::Endpoint, false, event::SHUTW);
    ends.server_endpoint = TermLog::default();
    ends.server_endpoint
        .report(Place::Endpoint, true, event::SHUTR);
    ends.server_endpoint
        .report(Place::Endpoint, true, event::SHUTW);
}

/// A tunnel whose client ended and whose server was not heard any more.
fn silenced_ends(ends: &mut Ends, client_multiplexed: bool, server_multiplexed: bool) {
    ends.stream.report(Place::Stream, false, event::SHUTR);
    ends.stream.report(Place::Stream, true, event::SHUTW);
    ends.stream.report(Place::Stream, false, event::SHUTW);
    ends.client_mux = TermLog::default();
    if !client_multiplexed {
        ends.client_mux.report(Place::Mux, false, event::SHUTR);
        ends.client_mux.report(Place::Mux, false, event::SHUTW);
    }
    ends.server_mux = TermLog::default();
    if !server_multiplexed {
        ends.server_mux.report(Place::Mux, true, event::SHUTW);
    }
    ends.client_endpoint = TermLog::default();
    ends.client_endpoint
        .report(Place::Endpoint, false, event::SHUTR);
    ends.client_endpoint
        .report(Place::Endpoint, false, event::SHUTW);
    ends.server_endpoint = TermLog::default();
    ends.server_endpoint
        .report(Place::Endpoint, true, event::SHUTW);
}

/// `mode tcp`, where the pass-through mux forwards each end to the other side.
fn conclude_tcp(
    ends: &mut Ends,
    outline: &Outline,
    (eos, reset): (bool, bool),
    (server_eos, server_reset): (bool, bool),
    connected: bool,
) {
    let [cause, state] = outline.termination;
    // The queue's time is none of the stream's (`timeout queue`); a client
    // which has ended by then is told as one which ends now.
    let queued = cause == b's' && state == b'Q';
    // An attempt which failed: a client which had ended is still told as one.
    let failed = matches!(&outline.termination, b"SC" | b"sC");
    let unreached = (failed || queued && !reset) && !eos;
    // `CC`: the connection was being made.
    let established = connected && state != b'C';
    let timeout = matches!(cause, b'c' | b's') && !failed && !queued;
    let mut stream = |server: bool, event: u8| ends.stream.report(Place::Stream, server, event);
    let mut client_mux = TermLog::default();
    let mut server_mux = TermLog::default();
    if timeout && cause == b's' && eos && !server_eos {
        // The client had ended, and the server then ran out of time.
        stream(false, event::SHUTR);
        stream(true, event::SHUTW);
        stream(true, event::TIMEOUT);
        stream(false, event::SHUTW);
        client_mux.report(Place::Mux, false, event::SHUTR);
        client_mux.report(Place::Mux, false, event::SHUTW);
        server_mux.report(Place::Mux, true, event::SHUTW);
    } else if timeout {
        stream(false, event::TIMEOUT);
        // Only a connected server has a time of its own to run.
        if connected {
            stream(true, event::TIMEOUT);
        }
        stream(true, event::SHUTW);
        stream(false, event::SHUTW);
        client_mux.report(Place::Mux, false, event::SHUTW);
        server_mux.report(Place::Mux, true, event::SHUTW);
    } else if cause == b'C' && reset {
        stream(false, event::TRUNCATED_SHUTR);
        stream(false, event::SHUTW);
        stream(true, event::SHUTW);
        client_mux.report(Place::Mux, false, event::RCV_ERR);
        client_mux.report(Place::Mux, false, event::SHUTW);
        server_mux.report(Place::Mux, true, event::SHUTW);
    } else if cause == b'S' && server_reset {
        stream(true, event::TRUNCATED_SHUTR);
        stream(true, event::SHUTW);
        stream(false, event::SHUTW);
        client_mux.report(Place::Mux, false, event::SHUTW);
        server_mux.report(Place::Mux, true, event::RCV_ERR);
        server_mux.report(Place::Mux, true, event::SHUTW);
    } else if unreached {
        stream(true, event::SHUTW);
        stream(false, event::SHUTW);
        client_mux.report(Place::Mux, false, event::SHUTW);
    } else {
        // Both closed: the first one to do so, then the other in answer.
        let server = outline.server_first;
        stream(server, event::SHUTR);
        stream(!server, event::SHUTW);
        // A server which was never there ends nothing.
        if established && !failed && !queued {
            stream(!server, event::SHUTR);
        }
        stream(server, event::SHUTW);
        let (first, second) = if server {
            (&mut server_mux, &mut client_mux)
        } else {
            (&mut client_mux, &mut server_mux)
        };
        first.report(Place::Mux, server, event::SHUTR);
        first.report(Place::Mux, server, event::SHUTW);
        if connected || server {
            second.report(Place::Mux, !server, event::SHUTW);
        }
        if established {
            second.report(Place::Mux, !server, event::SHUTR);
            second.report(Place::Mux, !server, event::SHUTW);
        }
        if eos && server_eos {
            ends.swapped = Some(!server);
        }
    }
    ends.client_mux = client_mux;
    ends.server_mux = server_mux;
    ends.client_endpoint
        .report(Place::Endpoint, false, event::SHUTW);
    if connected {
        ends.server_endpoint
            .report(Place::Endpoint, true, event::SHUTW);
    }
}

/// The places as they are now.
pub(super) fn places(stream: &Stream<'_>) -> [Option<TermLog>; 7] {
    let mut ends = stream.ends;
    // Before the end of the stream: the line of a log which does not wait for
    // it, or a rule which asks.
    if !ends.concluded
        && let Some(whole) = fcgi_seen(stream).and_then(|f| f.ended)
    {
        application_end(&mut ends, whole, false);
        ends.server_endpoint
            .report(Place::Endpoint, true, event::SHUTW);
    }
    // A connection of QUIC has no socket of its own to tell of.
    let client = stream.session.probe.as_ref().map(|p| p.events());
    let client =
        client.or_else(|| matches!(stream.session.mux, ClientMux::Quic(..)).then(TermLog::default));
    let client = client.map(|log| match ends.swapped {
        Some(false) => log.swapped(),
        _ => log,
    });
    let server = stream.server_conn.as_ref();
    let server_socket = server.and_then(|c| {
        let probe = c.probe.clone().or_else(|| c.mux.probe());
        probe.map(|p| p.events().of_server())
    });
    let server_socket = server_socket.map(|log| match ends.swapped {
        Some(true) => log.swapped(),
        _ => log,
    });
    let server_socket = match server_socket {
        _ if ends.refused => {
            let mut log = TermLog::default();
            log.report(Place::Fd, true, event::CONNECT_ERR);
            Some(log)
        }
        _ if ends.abandoned => {
            let mut log = TermLog::default();
            log.report(Place::Fd, true, event::SHUTW);
            Some(log)
        }
        None if server.is_some() => Some(TermLog::default()),
        found => found,
    };
    // HTTP/2 keeps the account of its connection, which the streams only
    // read (`h2_ctl` of `MUX_CTL_TEVTS`).
    let client_mux = match &stream.session.mux {
        ClientMux::H2(link, _) => crate::h2::term_log(link),
        _ => None,
    };
    let server_mux = match server.map(|c| &c.mux) {
        Some(ServerMux::H2(link, ..)) => crate::h2::term_log(link),
        _ => None,
    };
    [
        client,
        Some(client_mux.unwrap_or(ends.client_mux)),
        Some(ends.client_endpoint),
        Some(ends.stream),
        Some(ends.server_endpoint),
        server_socket
            .filter(|_| !server.is_some_and(|c| matches!(c.mux, ServerMux::Unbegun)))
            .map(|_| server_mux.unwrap_or(ends.server_mux)),
        server_socket,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(log: TermLog) -> String {
        let mut out = String::new();
        log.write_to(&mut out);
        out
    }

    #[test]
    fn a_tunnel_the_server_closed_has_no_answer_of_the_client() {
        let mut ends = Ends::default();
        unanswered_tunnel(&mut ends);
        let logs = [
            ends.client_mux,
            ends.client_endpoint,
            ends.stream,
            ends.server_endpoint,
        ];
        assert_eq!(logs.map(written), ["m1", "e1", "S2s1", "E2E1"]);
    }

    #[test]
    fn tcp_streams_which_never_reached_a_server_or_ended_by_halves() {
        let ran = |termination: &[u8; 2], eos, connected| {
            let outline = Outline {
                termination: *termination,
                closes: true,
                request_complete: false,
                response_rule: false,
                close_delimited: false,
                tcp: true,
                multiplexed: false,
                client_reset: false,
                client_failed: false,
                client_refused: false,
                client_quic: false,
                upgraded: None,
                server_first: false,
            };
            let mut ends = Ends::default();
            conclude_tcp(&mut ends, &outline, (eos, false), (false, false), connected);
            [written(ends.client_mux), written(ends.stream)]
        };
        // The queue's time, with the client gone and with it there.
        assert_eq!(ran(b"sQ", true, false), ["m2m1", "s2S1s1"]);
        assert_eq!(ran(b"sQ", false, false), ["m1", "S1s1"]);
        assert_eq!(ran(b"cQ", false, false), ["m1", "s7S1s1"]);
        // The client ends, and the server is silent.
        assert_eq!(ran(b"sD", true, true), ["m2m1", "s2S1S7s1"]);
        assert_eq!(ran(b"sD", false, true), ["m1", "s7S7S1s1"]);
    }

    #[test]
    fn timed_out_tunnels_are_told_in_the_order_of_their_steps() {
        let ran = |steps: &[Step], http1| {
            let mut ends = Ends::default();
            steps.iter().for_each(|&step| ends.steps.push(step));
            timed_out_ends(&mut ends, http1);
            [
                written(ends.client_mux),
                written(ends.client_endpoint),
                written(ends.stream),
                written(ends.server_endpoint),
                written(ends.server_mux),
            ]
        };
        // The client runs out, then the server closes.
        assert_eq!(
            ran(&[Step::ClientSilent, Step::ServerEnd(false)], true),
            ["m1", "e1", "s7S1S2s1", "E1E2", "M1M2M1"]
        );
        // The server runs out, then the client closes in answer.
        assert_eq!(
            ran(&[Step::ServerSilent, Step::ClientEnd], false),
            ["m1m2m1", "e1e2", "S7s1s2S1", "E1", ""]
        );
        // The client closes, then the server is silent.
        assert_eq!(
            ran(&[Step::ClientEnd, Step::ServerSilent], false),
            ["m2m1", "e2e1", "s2S1S7s1", "E1", ""]
        );
        assert_eq!(ran(&[Step::Silent], false)[2], "s7S7S1s1");
    }
}
