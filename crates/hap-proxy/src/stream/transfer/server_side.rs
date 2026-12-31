//! The server's side of one exchange: its connection, or its stream of one.

use super::connect::Upstream;
use crate::h1::Glitched;
use crate::h1::split::{ReadHalf, WriteHalf};
use crate::h1::{Reader, Want, Writer};
use crate::runtime::counters::H1Stream;
use crate::server;
use crate::server::handle::Handle;
use crate::server::idle::Lease;
use crate::server::reuse;
use crate::stream::Stream;
use crate::trace::h1 as h1t;
use hap_config::proxy::options::Flags;

use hap_http::h1::Parser;
use hap_http::message::Message;
use hap_net::SpliceHandle;
use hap_net::Transport;
use tokio::io::AsyncWriteExt;

/// The server's side of one exchange.
pub(super) enum Server {
    H1 {
        /// The request the connection carries, for `h1_open_streams`.
        _counted: H1Stream,
        reader: Reader<ReadHalf<Transport>>,
        writer: WriteHalf<Transport>,
        /// The socket of both, where it can be spliced.
        splice: Option<SpliceHandle>,
        request_writer: Box<Writer>,
        lease: Box<Lease>,
    },
    H2(Box<Handle>),
}

impl Server {
    /// What carries the request of `stream` on the connection `upstream`.
    pub(super) fn of(stream: &mut Stream<'_>, upstream: Upstream, drop_trailers: bool) -> Server {
        let shared = stream.shared.clone();
        let backend = &shared.proxies[stream.backend];
        match upstream {
            Upstream::Multiplexed(handle) => {
                if let Some(connection) = &mut stream.server_conn {
                    connection.glitches = Some(handle.glitches());
                }
                if let server::handle::Handle::Fcgi(request) = &*handle {
                    request.describe(crate::fcgi::Client {
                        source: stream.client.source,
                        destination: stream.client.destination,
                        https: crate::tls::on_line(&shared, stream.session),
                        check: false,
                    });
                }
                Server::H2(handle)
            }
            Upstream::Single(mut transport, lease) => {
                if let Some(connection) = &mut stream.server_conn {
                    connection.glitches = Some(lease.glitches.clone());
                }
                let splice = transport.splice_handle();
                // Only a request whose end is not there yet is ever held back: the others
                // are spared the flag.
                let more = (!stream.request.eom()).then(|| transport.more_flag());
                let (read, writer) = crate::h1::split::split(*transport);
                let mut request_writer = Writer::new(false);
                request_writer.drop_trailers = drop_trailers;
                request_writer.more = more;
                if backend
                    .options
                    .on
                    .contains(Flags::H1_CASE_ADJUST_BOGUS_SERVER)
                {
                    request_writer.case_map = Some(shared.case_map.clone());
                }
                request_writer.server_name = backend
                    .connections
                    .server_name_header
                    .as_deref()
                    .map(Into::into);
                Server::H1 {
                    _counted: H1Stream::new(&shared.states[stream.backend].h1_back),
                    reader: Reader::new(read, shared.global.tune.bufsize as usize),
                    writer,
                    splice,
                    request_writer: Box::new(request_writer),
                    lease,
                }
            }
        }
    }

    /// Has the source `h1` write the lines of a connection of HTTP/1.
    pub(super) fn traced(&mut self, stream: &Stream<'_>, reused: bool) {
        if let Server::H1 {
            reader,
            request_writer,
            ..
        } = self
            && stream.shared.logs.trace.on(h1t::SOURCE)
        {
            let session = stream.session.client_fd.map_or(0, |fd| fd as usize + 1);
            let side = h1t::server(&stream.shared, session, stream.backend, reused);
            reader.trace = Some(side.clone());
            request_writer.trace = Some(side);
        }
    }

    /// Whether its connection is through with the response and may take
    /// another request.
    pub(super) fn serves_again(&self, parser: &Parser, want: Want) -> bool {
        match self {
            // One with too many glitches takes no further request.
            Server::H1 { reader, .. } => {
                parser.is_done()
                    && reader.buffer.is_empty()
                    && reader.glitched == Glitched::Tolerated
                    && want == Want::KeepAlive
                    && !parser.interim_close()
            }
            Server::H2(handle) => handle.complete(),
        }
    }

    /// Whether something was read behind a response which is through.
    pub(super) fn has_more_behind(&self, parser: &Parser) -> bool {
        matches!(self, Server::H1 { reader, .. } if parser.is_done() && !reader.buffer.is_empty())
    }

    /// Takes the rest of the response where all of it has been read: C's
    /// multiplexer parses what a read brought, not only the head, so the
    /// connection of a response which is to be tried again is free of it.
    pub(super) fn take_what_is_read(&mut self, parser: &mut Parser, capacity: usize) {
        let Server::H1 { reader, .. } = self else {
            return;
        };
        if parser.is_done() || reader.buffer.is_empty() {
            return;
        }
        let (mut rest, mut after) = (reader.buffer.clone(), parser.clone());
        let parsed = after.parse(&mut rest, &mut Message::new(capacity), capacity);
        if parsed.is_ok_and(|p| p.consumed == rest.len()) && after.is_done() {
            reader.buffer.clear();
            *parser = after;
        }
    }

    /// Puts the connection away. That of a stream of HTTP/2 goes on by itself.
    ///
    /// One which is listed is listed at once: nothing closes, so nobody can tell that C does it
    /// later. One which is not wanted waits for the line of the log as one to be closed does.
    pub(super) fn keep(self, stream: &mut Stream<'_>) {
        match self {
            Server::H1 {
                _counted: counted,
                reader,
                writer,
                mut lease,
                ..
            } => {
                if let Some(side) = &reader.trace {
                    h1t::detached(side, true);
                }
                if stream.server_private {
                    lease.set_private();
                }
                let most = stream.shared.proxies[stream.session.frontend]
                    .connections
                    .session_server_connections;
                if let Some((transport, lease)) = reuse::release(
                    &stream.shared,
                    &mut stream.session.private,
                    stream.session.thread,
                    most,
                    reader.into_inner().unsplit(writer),
                    lease,
                ) {
                    stream.parting = Some(Parting::new(counted, transport, lease));
                }
            }
            Server::H2(handle) => {
                if stream.server_private {
                    handle.server().set_private(&stream.session.private);
                }
            }
        }
    }

    /// Closes a connection which is not kept, with a reset if `reset` and the
    /// server has not been seen to close: C gives up `nolinger` once it has
    /// read the end. A stream of HTTP/2 only ends.
    pub(super) async fn close(self, stream: &mut Stream<'_>, reset: bool) {
        if let Server::H1 {
            _counted: counted,
            reader,
            writer,
            lease,
            ..
        } = self
        {
            if let Some(side) = &reader.trace {
                h1t::detached(side, false);
            }
            let ended = reader.ended;
            let mut transport = reader.into_inner().unsplit(writer);
            // Its end may have come behind the response (`term_events`).
            let ended = ended || reset && transport.note_waiting_end();
            if reset || ended {
                transport.set_linger_risk(!ended);
            }
            if !reset && !ended || ended && transport.is_tls() {
                // Without TLS C does no `shutdown` once it has read the end.
                let _ = transport.shutdown().await;
            }
            stream.parting = Some(Parting::new(counted, transport, lease));
        }
    }

    /// Closes a connection which is not kept, as it is.
    pub(super) fn leave(self, stream: &mut Stream<'_>) {
        if let Server::H1 {
            _counted: counted,
            reader,
            writer,
            lease,
            ..
        } = self
        {
            if let Some(side) = &reader.trace {
                h1t::detached(side, false);
            }
            let transport = reader.into_inner().unsplit(writer);
            stream.parting = Some(Parting::new(counted, transport, lease));
        }
    }
}

/// An HTTP/1 connection to a server which its stream is done with and which is to be closed. C
/// does that when it frees the stream (`stream_free`), behind the line of the access log.
pub(crate) enum Parting {
    /// What was still in the future of a stream which was ended from outside.
    Ended(#[expect(dead_code, reason = "held to be dropped")] hap_net::Held),
    Closed(
        #[expect(dead_code, reason = "held to be dropped")] H1Stream,
        #[expect(dead_code, reason = "held to be dropped")] Transport,
        #[expect(dead_code, reason = "held to be dropped")] Box<Lease>,
    ),
}

impl Parting {
    pub(crate) fn new(counted: H1Stream, transport: Transport, lease: Box<Lease>) -> Box<Parting> {
        Box::new(Parting::Closed(counted, transport, lease))
    }
}

/// Whether the server is a FastCGI application.
pub(super) fn to_application(server: &Server) -> bool {
    matches!(server, Server::H2(handle) if matches!(**handle, server::handle::Handle::Fcgi(_)))
}
