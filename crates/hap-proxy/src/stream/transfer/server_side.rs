//! The server's side of one exchange: its connection, or its stream of one.

use super::connect::Upstream;
use crate::h1::Glitched;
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
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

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
                let (read, writer) = tokio::io::split(*transport);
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

    /// Has the connection put away once the stream is done with it. That of a stream of
    /// HTTP/2 goes on by itself.
    pub(super) fn keep(self, stream: &mut Stream<'_>) {
        if let Server::H2(handle) = &self
            && stream.server_private
        {
            handle.server().set_private(&stream.session.private);
        }
        self.part(stream, true);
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
            let ended = reader.ended;
            let trace = reader.trace.clone();
            let mut transport = reader.into_inner().unsplit(writer);
            // Its end may have come behind the response (`term_events`).
            let reset = reset && !ended && !transport.note_waiting_end();
            if reset {
                transport.set_linger_risk(true);
            } else {
                let _ = transport.shutdown().await;
            }
            stream.parting = Some(Box::new(Parting::Kept(Detaching {
                _counted: counted,
                transport,
                lease,
                trace,
                keep: false,
            })));
        }
    }

    /// Closes a connection which is not kept, as it is.
    pub(super) fn leave(self, stream: &mut Stream<'_>) {
        self.part(stream, false);
    }

    fn part(self, stream: &mut Stream<'_>, keep: bool) {
        if let Server::H1 {
            _counted: counted,
            reader,
            writer,
            lease,
            ..
        } = self
        {
            stream.parting = Some(Parting::new(counted, reader, writer, lease, keep));
        }
    }
}

/// The HTTP/1 connection a stream is done with. C closes it, or puts it among the idle
/// ones, when it frees the stream (`stream_free`), behind the line of the access log.
pub(crate) enum Parting {
    /// What was still in the future of a stream which was ended from outside.
    Ended(hap_net::Held),
    Kept(Detaching),
}

/// The connection of an exchange which is over.
pub(crate) struct Detaching {
    _counted: H1Stream,
    transport: Transport,
    lease: Box<Lease>,
    trace: Option<Arc<h1t::Side>>,
    keep: bool,
}

impl Parting {
    pub(crate) fn new(
        counted: H1Stream,
        reader: Reader<ReadHalf<Transport>>,
        writer: WriteHalf<Transport>,
        lease: Box<Lease>,
        keep: bool,
    ) -> Box<Parting> {
        Box::new(Parting::Kept(Detaching {
            _counted: counted,
            trace: reader.trace.clone(),
            transport: reader.into_inner().unsplit(writer),
            lease,
            keep,
        }))
    }

    pub(crate) fn release(self, stream: &mut Stream<'_>) {
        match self {
            Parting::Ended(held) => drop(held),
            Parting::Kept(connection) => connection.release(stream),
        }
    }
}

impl Detaching {
    pub(crate) fn release(mut self, stream: &mut Stream<'_>) {
        if let Some(side) = &self.trace {
            h1t::detached(side, self.keep);
        }
        if !self.keep {
            return;
        }
        if stream.server_private {
            self.lease.set_private();
        }
        let most = stream.shared.proxies[stream.session.frontend]
            .connections
            .session_server_connections;
        reuse::release(
            &stream.shared,
            &mut stream.session.private,
            stream.session.thread,
            most,
            self.transport,
            self.lease,
        );
    }
}

/// Whether the server is a FastCGI application.
pub(super) fn to_application(server: &Server) -> bool {
    matches!(server, Server::H2(handle) if matches!(**handle, server::handle::Handle::Fcgi(_)))
}
