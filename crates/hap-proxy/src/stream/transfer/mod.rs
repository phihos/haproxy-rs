//! The server side of a stream: connecting, forwarding the request, waiting for
//! the response, its rules, and forwarding it, both directions at once.
//! C: http_ana.c: http_wait_for_response, http_process_res_common,
//! http_{request,response}_forward_body, http_return_srv_error

mod connect;
mod failure;
mod forward;
mod reply;
mod request;
mod response;

pub(super) use reply::{Local, answer, refuse};

pub(crate) use connect::connect_options;
use forward::forward;

use failure::{
    early_refused, request_failed, request_filter_failed, response_failed, retried_status, retries,
};

use response::receive_response;

use request::{arrived, max_rewrite, receive_all_arrived, receive_arrived, send_request};
pub(super) use request::{client_has_left, drain_request};

use connect::{Connected, Upstream, connected, describe, obtain_server, preferred_server};

use crate::cli::errors as show_errors;
use crate::h1::Glitched;
use std::cell::{Cell, RefCell};
use std::time::Duration;

use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::options::Flags;
use hap_http::h1::{Hardening, MsgFlags, Parser};
use hap_http::message::{LineFlags, Message};
use hap_http::method::Method;
use hap_net::SpliceHandle;
use hap_net::{ErrorCode, Transport};
use hap_sample::Direction;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::client::{Client, Request, RequestError, Response, SendError};
use super::count::counting;
use super::phases::Intercept;
use super::upstream::{Sink, Source};
use super::{Outcome, Stream, options, tunnel};
use crate::filters::{Facts, Failed};
use crate::h1::{Exchange, Reader, Want, Writer, response_options, server_modes, write_all};
use crate::log;
use crate::runtime::counters::H1Stream;
use crate::server::handle::Handle;
use crate::server::idle::Lease;
use crate::server::reuse::{self};
use crate::server::{self};
use std::os::fd::AsRawFd as _;

/// What stops the response.
#[derive(Debug)]
enum ResponseError<'a> {
    ServerClosed,
    ServerTimeout,
    Invalid,
    /// The response cannot be written as it is.
    Unwritable,
    /// Its body ended short of the announced length on the way to the client.
    Short,
    /// The server closed inside the head, which is a bad one.
    Truncated,
    ClientGone,
    /// Its status is one of `retry-on`.
    Status,
    /// The client took nothing for `timeout client`; `true` once the whole
    /// response was in.
    ClientTimeout(bool),
    /// A multiplexed client gave the stream up with the whole response in.
    ClientGoneLast,
    /// A rule replaces the response.
    Rule(Intercept<'a>),
    /// A filter ends the stream, at this stage of the response.
    Filter(Failed, Stage),
}

/// Where the filters of a response were when one failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// `channel_start_analyze`
    Start,
    /// `http_headers`
    Headers,
    /// The body and what follows it.
    Body,
}

impl From<SendError> for ResponseError<'_> {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Unwritable => ResponseError::Unwritable,
            SendError::Short => ResponseError::Short,
            SendError::Gone => ResponseError::ClientGone,
            SendError::TimedOut => ResponseError::ClientTimeout(false),
        }
    }
}

/// What stops the request on its way to the server.
#[derive(Debug)]
enum UploadError {
    Client(RequestError),
    /// The server took nothing for `timeout server`.
    ServerStalled,
    /// Writing to the server has failed, with its response through.
    ServerGone,
    /// The request cannot be written as it is; `short` as
    /// [`WriteError::Short`].
    Unwritable {
        short: bool,
    },
    /// An application is to be told the length of the body, which neither
    /// the request nor what has arrived of it gives.
    NotWhole,
    /// A filter ends the stream once the server has the request (`http_request_forward_body`).
    Filter(Failed),
}

impl From<RequestError> for UploadError {
    fn from(error: RequestError) -> Self {
        UploadError::Client(error)
    }
}

/// What both directions tell each other.
#[derive(Default)]
struct Progress {
    request_done: Cell<bool>,
    /// The end of the request has gone out to an HTTP/1 server.
    request_sent: Cell<bool>,
    /// The request is all here and its filters hold some of it, during which the server's time runs.
    request_held: Cell<bool>,
    response_done: Cell<bool>,
    /// The response's filters are full and have no time of their own: only the client can end it.
    response_stuck: Cell<bool>,
    /// Told when either of these has become true.
    answered: Notify,
    /// Writing to an HTTP/1 server has failed, before its response was through.
    server_failed: Cell<bool>,
    /// The final response head is going, or has gone, to the client.
    head_sent: Cell<bool>,
    /// The request as sent to the server asks for an upgrade.
    upgrade_asked: bool,
    /// The client is multiplexed: what arrived with its request head is not yet
    /// in the head sent to the server, as it is for HTTP/1.
    body_follows_head: bool,
    /// The client has sent more than its request.
    client_sent: Cell<bool>,
    /// Part of the request was not passed on, or not as announced.
    request_cut: Cell<bool>,
    /// The server had closed when an interim response of it went on to the
    /// client: with `empty-response` C then neither sends the request again
    /// nor answers.
    closed_with_interim: Cell<bool>,
    /// `H1S_F_*` of what has been written of the request to an HTTP/1 server.
    request_flags: u32,
    /// The bytes of the request read after its head.
    received: Cell<u64>,
    /// What [`Request::hardening`] says, trailers included.
    client_hardening: Cell<Option<(Hardening, Hardening)>>,
    /// `tcp-response content close` has run.
    server_closed: Cell<bool>,
    /// `lra` of the server's side, which its `timeout server` counts from.
    ///
    /// The one rule of the server's read timeout (C: `sc_ep_rcv_ex`,
    /// `sc_rcv_may_expire`): it expires `timeout server` after the later of
    /// the connection's establishment, the last time the response gave the
    /// stream something (bytes which do not complete anything, such as part of
    /// a head, a chunk size line or part of the trailers, give nothing), and
    /// the last write to the server, unless `option independent-streams`. It
    /// does not run while the request is still to be received from the client.
    server_active: Cell<Option<Instant>>,
    /// `option independent-streams` of the backend.
    independent: bool,
    /// `timeout server` as it applies to what is sent to the server, which a
    /// response rule may change while the upload goes on.
    server_timeout: Cell<Option<Duration>>,
    server_timeout_changed: Notify,
    /// A Lua function of the response rules waits: it is told when the client fails, and has one more turn.
    script_waits: Cell<bool>,
    /// Why the client's side ended while a function waited: `C` or `c`.
    client_left: Cell<Option<u8>>,
    /// A filter waits with the whole head of the response here: it goes on without what it waits for when the
    /// client leaves, and the response's status is the server's.
    filter_holds_head: Cell<bool>,
    /// When the client last took something.
    client_took: Cell<Option<Instant>>,
    changed: Notify,
    /// What `retry-on` may still send the request again for.
    retry_on: Option<RetryOn>,
}

impl Progress {
    /// Something of the response has come.
    fn server_read(&self) {
        self.server_active.set(Some(Instant::now()));
    }

    /// The server has taken something.
    fn server_wrote(&self) {
        if !self.independent {
            self.server_read();
        }
    }

    /// When a server's side with `limit` as its `timeout server` expires.
    fn server_due(&self, limit: Option<Duration>) -> Option<Instant> {
        Some(self.server_active.get()? + limit?)
    }
}

pub(super) async fn run<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    if stream.client_left {
        // A stream reset before anything was looked at has no status.
        stream.status = if stream.unanswered { 0 } else { 400 };
        stream.end(b"CR");
        return Outcome::Close;
    }
    // C: process_stream: asking for a server turns the request's variables
    // into the response's, ahead of the balancing which may read them.
    stream.enter_response_scope();
    let preferred = preferred_server(stream);
    let mut server = match obtain_server(stream, client, preferred).await {
        Ok(server) => server,
        Err(outcome) => return outcome,
    };
    stream.record.queue = stream.elapsed();
    // What a layer 7 retry sends again.
    let mut replay = None;
    loop {
        let choose = match connected(stream, client, server).await {
            Connected::To(mut upstream, reused) => {
                // A reused connection's is not at hand.
                stream.server_fd.get_or_insert(0);
                describe(stream, &mut upstream);
                let reused = reused || stream.record.reused;
                match forward(stream, client, upstream, reused, &mut replay).await {
                    Some(outcome) => return outcome,
                    None => stream.l7_retry(),
                }
            }
            Connected::Again(choose) => choose,
            Connected::Ended(outcome) => return outcome,
        };
        if choose {
            server = match obtain_server(stream, client, None).await {
                Ok(server) => server,
                Err(outcome) => return outcome,
            };
        }
    }
}

/// Whether the server is a FastCGI application.
fn to_application(server: &Server) -> bool {
    matches!(server, Server::H2(handle) if matches!(**handle, server::handle::Handle::Fcgi(_)))
}

/// The server's side of one exchange.
enum Server {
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
    fn serves_again(&self, parser: &Parser, want: Want) -> bool {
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
    fn take_what_is_read(&mut self, parser: &mut Parser, capacity: usize) {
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
    fn keep(self, stream: &mut Stream<'_>) {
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
    async fn close(self, reset: bool) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_timeout_counts_from_activity() {
        let second = Duration::from_secs(1);
        let long_ago = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        let mut progress = Progress::default();
        progress.server_active.set(Some(long_ago));
        assert_eq!(progress.server_due(Some(second)), Some(long_ago + second));
        assert_eq!(progress.server_due(None), None);
        progress.server_wrote();
        assert!(progress.server_due(Some(second)) > Some(long_ago + second));
        // `option independent-streams`: only what the server says counts.
        progress.independent = true;
        progress.server_active.set(Some(long_ago));
        progress.server_wrote();
        assert_eq!(progress.server_due(Some(second)), Some(long_ago + second));
        progress.server_read();
        assert!(progress.server_due(Some(second)) > Some(long_ago + second));
    }
}
