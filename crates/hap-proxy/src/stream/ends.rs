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
    /// The connection whose events C has the other way round: the one which
    /// was told of the other side's close before it read its own.
    swapped: Option<bool>,
}

/// What of the ended stream decides which events there were.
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
    /// Of a tunnel.
    server_first: bool,
}

/// What the stream is told by a connection to an HTTP/2 server which other
/// streams share, in place of what its socket says.
fn shared_server(
    ends: &mut Ends,
    server: &ServerStream,
    request_complete: bool,
    failed_elsewhere: bool,
) {
    ends.server_endpoint = server.seen.events;
    let cut = server
        .seen
        .events
        .has_of(true, &[event::TRUNCATED_SHUTR, event::TRUNCATED_RCV_ERR]);
    let complete = server
        .seen
        .events
        .has_of(true, &[event::SHUTR, event::RCV_ERR]);
    if cut {
        ends.stream
            .report(Place::Stream, true, event::TRUNCATED_SHUTR);
    } else if complete {
        ends.stream.report(Place::Stream, true, event::SHUTR);
    } else if failed_elsewhere {
        ends.stream
            .report(Place::Stream, true, event::TRUNCATED_RCV_ERR);
    }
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

/// Fills in what the end of the stream means for each place.
pub(crate) fn conclude(stream: &mut Stream<'_>, request_complete: bool, closes: bool) {
    let multiplexed = stream.pipe.is_none() && !matches!(stream.session.mux, ClientMux::H1(_));
    let outline = Outline {
        termination: stream.termination,
        closes,
        request_complete,
        response_rule: stream.response_refused,
        close_delimited: stream.until_close || stream.server_cut,
        tcp: stream.pipe.is_some(),
        multiplexed,
        client_reset: multiplexed
            && stream
                .session
                .mux
                .facts()
                .is_some_and(|f| f.abort.is_some()),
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
        Some(ServerMux::H2(link, sid, _, left)) if connected && !outline.tcp => {
            crate::h2::backend::server_stream(link, sid.get(), left)
        }
        _ => None,
    };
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
    let shared = server.is_some_and(|c| matches!(c.mux, ServerMux::H2(..) | ServerMux::Quic(..)));
    let (glitched, answered) = stream.server_glitched;
    // In error for its glitches, with a receive error of the mux's own.
    let failed = connected && glitched == Glitched::Fails;
    let killed = connected
        && !shared
        && (glitched != Glitched::Tolerated
            || (outline.termination != *b"--" && !outline.response_rule)
            || (outline.close_delimited && (server_eos || server_reset)));
    // Whether the client's side is shut before the server's.
    let client_first = matches!(cause, b'-' | b'C');

    if outline.tcp {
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
            let endpoint = match (eos, reset) {
                (_, true) => Some(event::RCV_ERR),
                (true, _) => Some(event::SHUTR),
                _ if outline.client_reset => {
                    client(Place::Endpoint, event::RESET_RECEIVED, &mut ends);
                    Some(event::SHUTR)
                }
                _ => None,
            };
            if let Some(endpoint) = endpoint {
                client(Place::Endpoint, endpoint, &mut ends);
                client(Place::Stream, event::SHUTR, &mut ends);
            }
            if reset {
                client(Place::Mux, event::TRUNCATED_RCV_ERR, &mut ends);
            } else if eos {
                client(Place::Mux, event::TRUNCATED_SHUTR, &mut ends);
            }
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
        if timeout && !unreached {
            ends.stream
                .report(Place::Stream, cause == b's', event::TIMEOUT);
        }
        match cause {
            b'P' | b'L' if outline.response_rule => {
                ends.stream.report(Place::Stream, true, event::INTERCEPTED);
            }
            b'P' if state != b'R' && connected => {}
            b'P' | b'L' => client(Place::Stream, event::INTERCEPTED, &mut ends),
            b'I' => {
                let response = matches!(state, b'H' | b'D');
                ends.stream
                    .report(Place::Stream, response, event::INTERNAL_ERR);
            }
            _ => {}
        }
        // What the server did.
        let server_cut_it = cause == b'S' || (cause == b'P' && !outline.response_rule);
        if let Some(h2) = &h2 {
            let broken = h2.failed && !h2.closed && !h2.unconnected && cause == b'S';
            shared_server(&mut ends, h2, outline.request_complete, broken);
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
            && (server_cut_it || outline.close_delimited)
        {
            let truncated = server_cut_it;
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
        if cause == b'P' && state != b'R' && connected && !outline.response_rule {
            if h2.is_none() && !(server_eos || server_reset) {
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
            if !server_seen || failed || h2.is_none() && !outline.request_complete {
                ends.stream.report(Place::Stream, true, event::SHUTW);
            }
        };
        if client_first {
            ends.stream.report(Place::Stream, false, event::SHUTW);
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
        // A connection whose end has been read tells its stream once more.
        if let Some(h2) = &h2
            && h2.closed
            && !h2.unconnected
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
    let closes = if outline.tcp {
        true
    } else {
        // The connection of a multiplexed stream outlives it.
        outline.closes && cause != b'c' && !outline.multiplexed
    };
    if closes {
        if !outline.tcp {
            ends.client_mux.report(Place::Mux, false, event::SHUTW);
        }
        if let Some(probe) = socket
            && !reset
            && !client_socket.has(event::SND_ERR)
        {
            probe.report(Place::Fd, false, event::SHUTW);
        }
    }
    let kills = if outline.tcp { connected } else { killed };
    if let Some(probe) = &server_probe
        && kills
        && !server_reset
        && !server_socket.has(event::SND_ERR)
    {
        probe.report(Place::Fd, false, event::SHUTW);
    }
    stream.ends = ends;
}

/// `mode tcp`, where the pass-through mux forwards each end to the other side.
fn conclude_tcp(
    ends: &mut Ends,
    outline: &Outline,
    (eos, reset): (bool, bool),
    (server_eos, server_reset): (bool, bool),
    connected: bool,
) {
    let [cause, _] = outline.termination;
    let unreached = matches!(&outline.termination, b"SC" | b"sC");
    let timeout = matches!(cause, b'c' | b's') && outline.termination != *b"sC";
    let mut stream = |server: bool, event: u8| ends.stream.report(Place::Stream, server, event);
    let mut client_mux = TermLog::default();
    let mut server_mux = TermLog::default();
    if timeout {
        stream(false, event::TIMEOUT);
        stream(true, event::TIMEOUT);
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
        stream(!server, event::SHUTR);
        stream(server, event::SHUTW);
        let (first, second) = if server {
            (&mut server_mux, &mut client_mux)
        } else {
            (&mut client_mux, &mut server_mux)
        };
        first.report(Place::Mux, server, event::SHUTR);
        first.report(Place::Mux, server, event::SHUTW);
        second.report(Place::Mux, !server, event::SHUTW);
        second.report(Place::Mux, !server, event::SHUTR);
        second.report(Place::Mux, !server, event::SHUTW);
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
    let ends = stream.ends;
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
