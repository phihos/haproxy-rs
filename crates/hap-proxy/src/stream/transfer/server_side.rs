//! The server's side of one exchange: its connection, or its stream of one.

use crate::h1::Glitched;
use crate::h1::{Reader, Want, Writer};
use crate::runtime::counters::H1Stream;
use crate::server;
use crate::server::handle::Handle;
use crate::server::idle::Lease;
use crate::server::reuse;
use crate::stream::Stream;

use hap_http::h1::Parser;
use hap_http::message::Message;
use hap_net::SpliceHandle;
use hap_net::Transport;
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

    /// Puts the connection away. That of a stream of HTTP/2 goes on by itself.
    pub(super) fn keep(self, stream: &mut Stream<'_>) {
        match self {
            Server::H1 {
                reader,
                writer,
                mut lease,
                ..
            } => {
                if stream.server_private {
                    lease.set_private();
                }
                let most = stream.shared.proxies[stream.session.frontend]
                    .connections
                    .session_server_connections;
                reuse::release(
                    &stream.shared,
                    &mut stream.session.private,
                    stream.session.thread,
                    most,
                    reader.into_inner().unsplit(writer),
                    *lease,
                );
            }
            Server::H2(handle) => {
                if stream.server_private {
                    handle.server().set_private(&stream.session.private);
                }
            }
        }
    }

    /// Closes a connection which is not kept, with a reset if `reset`. A
    /// stream of HTTP/2 only ends.
    pub(super) async fn close(self, reset: bool) {
        if let Server::H1 { reader, writer, .. } = self {
            let mut transport = reader.into_inner().unsplit(writer);
            if reset {
                transport.set_linger_risk(true);
            } else {
                let _ = transport.shutdown().await;
            }
        }
    }
}

/// Whether the server is a FastCGI application.
pub(super) fn to_application(server: &Server) -> bool {
    matches!(server, Server::H2(handle) if matches!(**handle, server::handle::Handle::Fcgi(_)))
}
