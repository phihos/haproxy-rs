//! The server side of a stream: connecting, forwarding the request, waiting for
//! the response, its rules, and forwarding it, both directions at once.
//! C: http_ana.c: http_wait_for_response, http_process_res_common,
//! http_{request,response}_forward_body, http_return_srv_error

mod connect;
mod reply;
mod request;
mod response;

pub(super) use reply::{Local, answer, refuse};

pub(crate) use connect::connect_options;
use response::receive_response;

use request::{arrived, max_rewrite, receive_all_arrived, receive_arrived, send_request};
pub(super) use request::{client_has_left, drain_request};

use connect::{Connected, Upstream, connected, describe, obtain_server, preferred_server};

use crate::checks::Observed;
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
use hap_stick::Event;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::client::{Client, Request, RequestError, Response, SendError};
use super::count::counting;
use super::phases::{self, Intercept};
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

/// The request as it went out, kept to be sent again (`l7_buffer`).
struct Replay {
    /// The request which the choice of another server looks at.
    request: Message,
    /// As the filters left it, which HTTP/2 writes anew.
    sent: Message,
    /// As it went over HTTP/1, if it has.
    written: Option<Written>,
}

/// An HTTP/1 request head, and what writing it has told.
#[derive(Clone)]
struct Written {
    head: Vec<u8>,
    method: Method,
    generated_key: Option<[u8; 24]>,
    upgrade_asked: bool,
    exchange: Exchange,
    server_name_at: Option<usize>,
    request_flags: u32,
}

/// Sends the request and passes the response on. `None` if the request is to
/// be sent again, which `replay` then has.
async fn forward<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    upstream: Upstream,
    reused: bool,
    replay: &mut Option<Replay>,
) -> Option<Outcome> {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let drop_trailers = backend
        .options
        .on
        .contains(Flags::HTTP_DROP_REQUEST_TRAILERS);
    let mut server = match upstream {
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
        Upstream::Single(transport, lease) => {
            if let Some(connection) = &mut stream.server_conn {
                connection.glitches = Some(lease.glitches.clone());
            }
            let splice = transport.splice_handle();
            let (read, writer) = tokio::io::split(*transport);
            let mut request_writer = Writer::new(false);
            request_writer.drop_trailers = drop_trailers;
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
    };
    let mut exchange = Exchange::default();
    exchange.modes = server_modes(
        &shared.proxies[stream.session.frontend],
        &shared.proxies[stream.backend],
        &shared.global,
    );
    let filters = stream.filters.clone();
    let request_11 = stream
        .request
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::VER_11));
    let method = stream
        .request
        .request_line()
        .map_or(Method::Other, |line| line.method);
    // What a layer 7 retry may need again, and the request as it is to go
    // out.
    let mut announced = 0;
    let mut message = if let Some(replay) = replay {
        replay.sent.clone()
    } else {
        let retry_on = shared.proxies[stream.backend].connections.retry_on;
        let may_retry = !(retry_on - RetryOn::CONN_FAILED).is_empty() && !stream.no_l7_retry;
        // What has arrived of the body by now counts as here: a multiplexed
        // client may not have been asked for it yet.
        if may_retry && filters.is_none() {
            let held = log::payload(&stream.request);
            receive_arrived(client, &mut stream.request, max_rewrite(&shared)).await;
            stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
            stream.body_sizes[0] = client.split().0.body_size();
        }
        // Only a request which is here as a whole can be sent again.
        let request = (may_retry
            && client.split().0.complete()
            // What filters still hold is not there to be sent again.
            && filters.as_ref().is_none_or(|f| f.held(Direction::Request) == 0))
        .then(|| stream.request.clone());
        // What filters have made of the body is not what the client announced.
        let filtered = filters
            .as_ref()
            .is_some_and(|f| f.filters_data(Direction::Request));
        announced = if filtered {
            0
        } else {
            client.split().0.announced()
        };
        // Once the server is there nothing is kept free for rules any more,
        // and the application is sent what the whole buffer takes.
        if to_application(&server) {
            let held = log::payload(&stream.request);
            receive_all_arrived(client, &mut stream.request).await;
            stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
            stream.body_sizes[0] = client.split().0.body_size();
        }
        let empty = Message::new(shared.message_capacity());
        let sent = std::mem::replace(&mut stream.request, empty);
        stream.sent.req_out += log::payload(&sent);
        // Only a request which is here as a whole can be sent again.
        if let Some(request) = request {
            *replay = Some(Replay {
                request,
                sent: sent.clone(),
                written: None,
            });
        }
        sent
    };
    let sent_method;
    let generated_key;
    let upgrade_asked;
    let request_flags;
    let (mut head, mut server_name_at) = (Vec::new(), None);
    let written = replay.as_ref().and_then(|r| r.written.clone());
    match &mut server {
        Server::H1 {
            writer,
            request_writer,
            ..
        } => match written {
            Some(kept) => {
                head = kept.head;
                exchange = kept.exchange;
                sent_method = kept.method;
                generated_key = kept.generated_key;
                upgrade_asked = kept.upgrade_asked;
                server_name_at = kept.server_name_at;
                request_flags = kept.request_flags;
            }
            None => {
                if request_writer
                    .write(
                        &mut exchange,
                        &mut message,
                        announced,
                        shared.closes(stream.backend),
                        &mut head,
                    )
                    .is_err()
                {
                    // The server has what preceded the fault.
                    let timeout = stream.timeouts.server(&backend.timeouts);
                    let _ = write_all(writer, &head, timeout).await;
                    server.close(true).await;
                    stream.end(b"IH");
                    return Some(answer(stream, client, Local::Error(500)).await);
                }
                // The server's answer is checked against a key made up here.
                generated_key = request_writer.generated_key;
                upgrade_asked = request_writer.upgrades();
                server_name_at = request_writer.server_name_at;
                request_flags = request_writer.stream_flags(&exchange);
                // The method may have been changed by a rule.
                sent_method = if head.starts_with(b"HEAD ") {
                    Method::Head
                } else if head.starts_with(b"CONNECT ") {
                    Method::Connect
                } else {
                    method
                };
                if let Some(replay) = replay {
                    replay.written = Some(Written {
                        head: head.clone(),
                        method: sent_method,
                        generated_key,
                        upgrade_asked,
                        exchange: exchange.clone(),
                        server_name_at,
                        request_flags,
                    });
                }
            }
        },
        Server::H2(_) => {
            let line = message.request_line();
            sent_method = line.map_or(method, |line| line.method);
            upgrade_asked = line.is_some_and(|line| line.flags.has(LineFlags::CONN_UPG));
            generated_key = None;
            request_flags = 0;
        }
    }
    // Named anew for each attempt: a request sent again may go elsewhere.
    if let Some(at) = server_name_at
        && let Some(line) = options::server_name_header(stream)
    {
        head.splice(at..at, line);
    }
    let mut parser = Parser::response(
        response_options(
            shared.server_parser,
            backend,
            stream
                .server
                .and_then(|at| backend.servers[at].settings.hardening.as_ref()),
            &shared.global,
        ),
        sent_method,
        generated_key,
    );

    let sent_before = stream.sent.res_out;
    let retry_on = replay
        .is_some()
        .then(|| shared.proxies[stream.backend].connections.retry_on);
    let attempts_left = stream.record.retries < stream.max_retries();
    let progress = Progress {
        upgrade_asked,
        request_flags: request_flags
            | if server_name_at.is_some() {
                show_errors::stream_flags::HAVE_SRV_NAME
            } else {
                0
            },
        body_follows_head: !client.drains(),
        retry_on,
        server_active: Cell::new(Some(Instant::now())),
        independent: backend.options.on.contains(Flags::INDEPENDENT_STREAMS),
        ..Progress::default()
    };
    let client_timeout = stream.timeouts.client();
    let server_timeout = stream
        .timeouts
        .server(&shared.proxies[stream.backend].timeouts);
    let server_name = backend
        .connections
        .server_name_header
        .as_deref()
        .zip(stream.server)
        .map(|(header, at)| {
            (
                header.to_ascii_lowercase(),
                backend.servers[at].name.to_vec(),
            )
        });
    let max_headers = shared.client_parser.max_headers;
    let (mut client_request, mut client_response) = client.split();
    let fast_forward = shared.global.tune.fast_forward && filters.is_none();
    if let Server::H1 { request_writer, .. } = &mut server {
        // Data goes straight from one connection of HTTP/1 to another.
        request_writer.fast_forward = fast_forward && !client_response.multiplexed();
    }
    if !fast_forward {
        client_response.no_fast_forward();
    }
    if backend.options.on.contains(Flags::HTTP_NO_DELAY) {
        client_response.no_delay();
    }
    progress.server_timeout.set(server_timeout);
    let uploaded = Uploaded {
        stream: RefCell::new(&mut *stream),
        progress: &progress,
    };
    let cell = &uploaded.stream;
    // The response was through before the request.
    let mut answered_early = false;
    let (request_result, response_result) = {
        let facts = Facts {
            method,
            request_11,
            status: 0,
            body_size: 0,
            compressing: false,
        };
        let backend_at = cell.borrow().backend;
        let contstats = cell.borrow().counts_running();
        let (sink, mut source) = match &mut server {
            Server::H1 {
                reader,
                writer,
                splice,
                request_writer,
                ..
            } => (
                Sink::H1 {
                    server: writer,
                    writer: request_writer,
                    exchange: exchange.clone(),
                    head,
                    splice: splice.as_ref(),
                },
                Source::H1 {
                    reader,
                    parser: &mut parser,
                    splice: splice.as_ref(),
                },
            ),
            Server::H2(handle) => (
                Sink::H2 {
                    stream: handle,
                    first: Box::new(message),
                    name: server_name,
                    max_headers,
                    drop_trailers,
                },
                Source::H2 {
                    stream: handle,
                    received: 0,
                    failed: false,
                },
            ),
        };
        let request = send_request(
            (&shared, backend_at, &filters, cell),
            &mut client_request,
            sink,
            &progress,
            client_timeout,
        );
        let response = receive_response(
            &shared,
            cell,
            &mut source,
            &mut exchange,
            &mut client_response,
            (&progress, facts),
        );
        tokio::pin!(request, response);
        let mut request_result = None;
        let running = || {
            // Held only while something is done to the stream.
            let mut stream = cell.try_borrow_mut().ok()?;
            let events = u8::from(progress.head_sent.get())
                | u8::from(progress.request_done.get()) << 1
                | u8::from(progress.client_left.get().is_some()) << 2;
            let (due, next) = stream.woken(events, false);
            if due {
                stream.count_running(progress.received.get(), 0);
            }
            Some(next)
        };
        let response_result = async {
            loop {
                tokio::select! {
                    biased;
                    result = &mut response => break Some(result),
                    result = &mut request, if request_result.is_none() => {
                        let cause = match result {
                            Err(UploadError::Client(RequestError::Closed | RequestError::Reset)) => Some(b'C'),
                            Err(UploadError::Client(RequestError::TimedOut)) => Some(b'c'),
                            _ => None,
                        };
                        // A filter of the response which waits gives up and notes it (`SPOE_CTX_ERR_INTERRUPT`).
                        if matches!(cause, Some(b'C'))
                            && let Ok(mut stream) = cell.try_borrow_mut()
                            && let Some(filters) = stream.filters.clone()
                        {
                            filters.interrupt(&mut **stream);
                        }
                        if let Some(cause) = cause
                            && (progress.script_waits.get()
                                || cause == b'C' && progress.filter_holds_head.get())
                        {
                            progress.client_left.set(Some(cause));
                            progress.changed.notify_one();
                            request_result = Some(result);
                            continue;
                        }
                        let failed = result.is_err();
                        request_result = Some(result);
                        if failed {
                            break None;
                        }
                    }
                }
            }
        };
        let response_result = counting(response_result, contstats, running).await;
        if matches!(response_result, Some(Ok(()))) {
            progress.response_done.set(true);
            progress.answered.notify_one();
            if !progress.request_done.get() && request_result.is_none() {
                answered_early = true;
                request_result = Some(if progress.server_failed.get() {
                    Err(UploadError::ServerGone)
                } else {
                    counting(request, contstats, running).await
                });
            }
        }
        (request_result, response_result)
    };
    drop(uploaded);
    if let Server::H1 { reader, .. } = &server {
        stream.server_glitched = (reader.glitched, parser.is_done());
    }
    if let Server::H1 { reader, .. } = &server
        && let Some(errno) = reader.errno()
        && let Some(connection) = &mut stream.server_conn
    {
        connection.error = Some(ErrorCode::from_errno(errno));
    }
    if let Some(report) = progress.client_hardening.get() {
        stream.hardening[0] = Some(report);
    }
    // A tunnel the server has agreed to takes the connection with it; after a
    // `CONNECT` it refused, the connection serves on.
    let tunnelled = sent_method == Method::Connect
        && stream
            .record
            .server_status
            .is_some_and(|status| (200..300).contains(&status));

    if matches!(response_result, Some(Ok(()))) && client_response.is_tunnel() {
        let end = match server {
            Server::H1 {
                reader,
                writer,
                splice,
                ..
            } => tunnel::Server::H1(reader, Box::new(parser), writer, splice),
            Server::H2(handle) => tunnel::Server::H2(handle),
        };
        return Some(tunnel::run(stream, client_request, client_response, end).await);
    }
    drop((client_request, client_response));
    // A connection which closes short of a whole response is a failure of its
    // own, on top of what is made of the response (`SC_FL_ERROR`).
    if matches!(
        response_result,
        Some(Err(ResponseError::ServerClosed | ResponseError::Truncated))
    ) {
        stream.both(|c| c.failed_responses += 1);
    }
    if let Some(Err(error)) = &response_result
        && !progress.head_sent.get()
        && !(matches!(error, ResponseError::ServerClosed) && progress.closed_with_interim.get())
        && attempts_left
        && retry_on.is_some_and(|on| match error {
            // Not an empty response, but a retry of its own.
            ResponseError::ServerClosed if early_refused(stream) => {
                on.contains(RetryOn::EARLY_DATA_REJECTED)
            }
            _ => retries(on, error),
        })
    {
        // A connection whose response is through serves again.
        if matches!(error, ResponseError::Status)
            && {
                server.take_what_is_read(&mut parser, stream.response.capacity());
                server.serves_again(&parser, exchange.want)
            }
            && progress.request_done.get()
        {
            server.keep(stream);
        } else {
            // A handshake which failed for its early data leaves nothing to
            // reset.
            let reset = !early_refused(stream);
            server.close(reset).await;
        }
        if let Some(kept) = replay {
            stream.request.clone_from(&kept.request);
        }
        // The failed response is forgotten.
        stream.status = 0;
        stream.record.server_status = None;
        stream.server_conn = None;
        stream.record.data = -1;
        stream.record.bytes_out = 0;
        // Nor are the interim responses which the client has had of it.
        stream.sent.res_out = sent_before;
        stream.response = Message::new(shared.message_capacity());
        return None;
    }
    Some(match (response_result, request_result) {
        (Some(Ok(())), _) if stream.left_by_script && !stream.until_close => {
            std::future::pending().await
        }
        // `act.ABORT` alone: nothing ends the transaction but the client.
        (Some(Ok(())), _) if stream.abandoned != [false; 2] => {
            if stream.abandoned[1] {
                stream.end(b"PH");
            } else {
                stream.unlogged = true;
            }
            // A response which the server's close ends is passed on as such.
            if !stream.until_close {
                client.split().0.gone(None).await;
            }
            // Closed, not reset, as far as this side still can.
            if let Server::H1 { writer, .. } = &mut server {
                let _ = writer.shutdown().await;
            }
            Outcome::Close
        }
        (Some(Ok(())), upload) => {
            // The whole response was here when the connection was put in
            // error, which the stream still sees.
            let broken = matches!(
                &server,
                Server::H1 { reader, .. } if reader.glitched == Glitched::Fails
            );
            if broken {
                stream.both(|c| c.failed_responses += 1);
                stream.end(b"SD");
            }
            if let Some(filters) = &filters
                && progress.request_done.get()
            {
                filters.release_backend();
            }
            // The response is through and the rest of the request is not: what
            // stops it ends the stream (`http_request_forward_body`).
            let client_closed = matches!(
                upload,
                Some(Err(UploadError::Client(
                    RequestError::Closed | RequestError::Reset
                )))
            );
            // A connection whose request cannot be read further carries no
            // other one.
            let client_broken = matches!(
                upload,
                Some(Err(UploadError::Client(RequestError::Invalid(_))))
            );
            match upload {
                Some(Err(UploadError::Client(error))) => stream.end(match error {
                    RequestError::Closed | RequestError::Reset => b"CL",
                    RequestError::TimedOut => b"cL",
                    RequestError::Invalid(_) => {
                        stream.front(|c| c.failed_requests += 1);
                        b"PL"
                    }
                }),
                Some(Err(UploadError::ServerStalled)) => stream.end(b"sD"),
                // `return_bad_req`
                Some(Err(UploadError::Filter(Failed::Error))) => {
                    stream.front(|c| c.failed_requests += 1);
                    stream.end(b"PL");
                }
                Some(Err(UploadError::ServerGone)) => {
                    stream.both(|c| c.failed_responses += 1);
                    stream.server_abort();
                    // C has the request done by the write which found the
                    // server gone, or not.
                    stream.end(if progress.request_sent.get() {
                        b"SD"
                    } else {
                        b"SL"
                    });
                }
                _ => {}
            }
            // Kept if both messages are through and the server does not close.
            let reusable = !matches!(upload, Some(Err(_)))
                && !progress.request_cut.get()
                && progress.request_done.get()
                && server.serves_again(&parser, exchange.want)
                && !tunnelled
                && !shared.leaves(stream.backend);
            if reusable || matches!(server, Server::H2(_)) {
                server.keep(stream);
            } else if !progress.server_closed.get() {
                // A connection a rule has closed is reset instead, and so is
                // one which is not kept although the response said where it
                // ends, or under `option nolinger` (`http_end_request`), or
                // whose client has left in the middle of the request.
                let reset = client_closed
                    || backend.options.on.contains(Flags::NOLINGER)
                    || !broken
                        && progress.request_done.get()
                        && parser.flags().has(MsgFlags::XFER_LEN);
                server.close(reset).await;
            }
            if client_closed || client_broken && !client.split().1.multiplexed() {
                Outcome::Close
            } else {
                // What the server will not take, or the client is late with,
                // is still read off the connection.
                stream.unread = client.drains() && !client.split().0.complete();
                if client.keeps_alive()
                    && !(answered_early && !stream.unread && client_has_left(client).await)
                {
                    Outcome::KeepAlive
                } else {
                    Outcome::Close
                }
            }
        }
        // The server closed a kept connection as the request went out: the
        // client learns of it by losing its own (C: SF_SRV_REUSED).
        // Not where a retry was asked for and none is left.
        (Some(Err(ResponseError::ServerClosed)), _)
            if reused
                && !progress.head_sent.get()
                && !retry_on.is_some_and(|on| on.contains(RetryOn::DISCONNECTED)) =>
        {
            stream.end(b"SH");
            stream.unlogged = true;
            Outcome::Close
        }
        (Some(Err(error)), _) => {
            // A response of the proxy's own in place of one which is here as
            // a whole leaves the connection to serve again.
            let replaced = matches!(
                error,
                ResponseError::Rule(
                    Intercept::Reply(..) | Intercept::Made(..) | Intercept::Error(..)
                )
            );
            if replaced
                && server.serves_again(&parser, exchange.want)
                && progress.request_done.get()
                && !tunnelled
                && !shared.leaves(stream.backend)
            {
                server.keep(stream);
            } else {
                // A refused response leaves the server with a closed
                // connection, unless the request was still going to it
                // (`h1_shutw_conn`); after other failures it is reset.
                let refused =
                    matches!(error, ResponseError::Rule(_)) && progress.request_done.get();
                // One in error for its glitches is only closed.
                let failed = stream.server_glitched.0 == Glitched::Fails;
                let reset = !refused && !failed && !early_refused(stream);
                server.close(reset).await;
            }
            response_failed(stream, client, &progress, error).await
        }
        (None, Some(Err(UploadError::Unwritable { short }))) => {
            server.close(true).await;
            // The side which was written to is blamed (`SH`), or else the
            // proxy itself (`IH`).
            let (cause, status) = if short { (b'S', 502) } else { (b'I', 500) };
            let started = progress.head_sent.get();
            stream.end(&[cause, if started { b'D' } else { b'H' }]);
            if started {
                Outcome::Close
            } else {
                answer(stream, client, Local::Error(status)).await
            }
        }
        (None, Some(Err(UploadError::NotWhole))) => {
            server.close(true).await;
            stream.end(b"PH");
            answer(stream, client, Local::Error(400)).await
        }
        (None, Some(Err(UploadError::Client(error)))) => {
            // A multiplexed stream knows that only the client's side is left
            // once the whole response is in.
            let last = match &server {
                Server::H1 { .. } => parser.is_done(),
                Server::H2(handle) => handle.complete(),
            } && !client.drains();
            // The server of a client which is late, or has sent what cannot
            // be, is closed and not reset.
            if matches!(error, RequestError::TimedOut | RequestError::Invalid(_)) {
                server.close(false).await;
            }
            request_failed(stream, client, &progress, (error, last)).await
        }
        (None, Some(Err(UploadError::ServerStalled))) => {
            // A server which takes nothing has failed, as a stream of HTTP/2
            // whose window stays shut has: the log shows its doing.
            stream.end(match (&server, progress.head_sent.get()) {
                (_, false) => b"SH",
                (_, true) => b"sD",
            });
            if progress.head_sent.get() {
                Outcome::Close
            } else {
                answer(stream, client, Local::Error(502)).await
            }
        }
        (None, Some(Err(UploadError::Filter(failed)))) => {
            request_filter_failed(stream, client, &progress, failed).await
        }
        (None, _) => Outcome::Close,
    })
}

/// Whether `retry-on` has the request sent again for this.
fn retries(on: RetryOn, error: &ResponseError<'_>) -> bool {
    match error {
        ResponseError::ServerClosed => on.contains(RetryOn::DISCONNECTED),
        ResponseError::ServerTimeout => on.contains(RetryOn::TIMEOUT),
        ResponseError::Invalid | ResponseError::Truncated => on.contains(RetryOn::JUNK_RESPONSE),
        ResponseError::Status => true,
        ResponseError::Unwritable
        | ResponseError::Short
        | ResponseError::ClientGone
        | ResponseError::ClientTimeout(_)
        | ResponseError::ClientGoneLast
        | ResponseError::Rule(_)
        | ResponseError::Filter(..) => false,
    }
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

/// Adds what has come of the request to the stream's count, also where the
/// stream is ended in the middle.
struct Uploaded<'a, 's> {
    stream: RefCell<&'a mut Stream<'s>>,
    progress: &'a Progress,
}

impl Drop for Uploaded<'_, '_> {
    fn drop(&mut self) {
        let received = self.progress.received.get();
        let stream = self.stream.get_mut();
        stream.record.bytes_in += received;
        stream.sent.req_out += received;
    }
}

/// The statuses `retry-on` names (`l7_status_match`).
fn retried_status(on: RetryOn, status: u16) -> bool {
    let flag = match status {
        401 => RetryOn::STATUS_401,
        403 => RetryOn::STATUS_403,
        404 => RetryOn::STATUS_404,
        408 => RetryOn::STATUS_408,
        421 => RetryOn::STATUS_421,
        425 => RetryOn::STATUS_425,
        429 => RetryOn::STATUS_429,
        500 => RetryOn::STATUS_500,
        501 => RetryOn::STATUS_501,
        502 => RetryOn::STATUS_502,
        503 => RetryOn::STATUS_503,
        504 => RetryOn::STATUS_504,
        _ => return false,
    };
    on.contains(flag)
}

/// Whether the server has refused the early data the request went as.
fn early_refused(stream: &Stream<'_>) -> bool {
    stream
        .server_conn
        .as_ref()
        .is_some_and(server::ServerConn::early_refused)
}

/// Ends a stream whose response could not be had or finished.
async fn response_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    error: ResponseError<'_>,
) -> Outcome {
    let started = progress.head_sent.get();
    let phase = if started { b'D' } else { b'H' };
    // With `empty-response` C leaves it to the end of the stream, which has
    // no status after an interim response: it logs 0.
    if !started
        && matches!(error, ResponseError::ServerClosed)
        && progress.closed_with_interim.get()
        && progress
            .retry_on
            .is_some_and(|on| on.contains(RetryOn::DISCONNECTED))
    {
        stream.close_without_status();
        stream.end(b"SD");
        return Outcome::Close;
    }
    // What the server has not taken it has not seen: the client may send it
    // again (425), and no failure of the request is counted.
    let early = matches!(error, ResponseError::ServerClosed) && early_refused(stream);
    let (cause, local) = match error {
        ResponseError::ServerClosed if early => (b'S', Some(Local::Error(425))),
        ResponseError::ServerClosed => (b'S', Some(Local::Error(502))),
        ResponseError::ServerTimeout => (b's', Some(Local::Error(504))),
        ResponseError::Invalid | ResponseError::Truncated => (b'P', Some(Local::Error(502))),
        ResponseError::Unwritable => (b'I', Some(Local::Error(500))),
        ResponseError::Short => (b'C', None),
        ResponseError::ClientGone => (b'C', None),
        // Not retried after all.
        ResponseError::Status => return Outcome::Close,
        ResponseError::ClientGoneLast => {
            stream.end(b"CL");
            return Outcome::Close;
        }
        ResponseError::ClientTimeout(last) => {
            stream.end(&[b'c', if last { b'L' } else { phase }]);
            return Outcome::Close;
        }
        ResponseError::Filter(failed, stage) => {
            return filter_failed(stream, client, started, (failed, stage)).await;
        }
        ResponseError::Rule(intercept) => {
            // Nothing can be said once the response is under way.
            if started {
                return Outcome::Close;
            }
            return phases::answer(stream, client, intercept).await;
        }
    };
    if !started {
        match error {
            ResponseError::ServerClosed => stream.observe(Observed::Closed),
            ResponseError::ServerTimeout => stream.observe(Observed::ReadTimeout),
            ResponseError::Invalid | ResponseError::Truncated => {
                stream.observe(Observed::InvalidHeaders);
            }
            _ => {}
        }
    }
    // The server's doing, before the head or inside the response
    // (`stream_inc_http_fail_ctr`).
    if matches!(cause, b'S' | b's' | b'P') && !early {
        stream.count_tracked(Event::HttpFail);
    }
    stream.end(&[cause, phase]);
    match local {
        // Nothing can be said once the response is under way.
        Some(local) if !started => answer(stream, client, local).await,
        _ => Outcome::Close,
    }
}

/// Ends a stream a filter of the response has failed. What can still be said depends on how far the response
/// has got (`handle_analyzer_result`).
async fn filter_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    started: bool,
    (failed, stage): (Failed, Stage),
) -> Outcome {
    // `txn:done` ends the response in its head, whatever has gone (`SF_FINST_H`).
    let body = stage == Stage::Body && matches!(failed, Failed::Error);
    let phase = if body { b'D' } else { b'H' };
    let cause = match failed {
        Failed::Error => b'P',
        _ => b'L',
    };
    stream.end(&[cause, phase]);
    if matches!(failed, Failed::Closed) {
        stream.close_without_status();
    }
    if started {
        return Outcome::Close;
    }
    match failed {
        Failed::Reply(message) => answer(stream, client, Local::Made(message)).await,
        // Once the status is the response's, nothing is said in its place.
        Failed::Error | Failed::Refused if stage == Stage::Start => {
            answer(stream, client, Local::Error(502)).await
        }
        Failed::Refused if stage == Stage::Headers => {
            answer(stream, client, Local::Error(502)).await
        }
        _ => Outcome::Close,
    }
}

/// Ends a stream a filter of the request has failed while the body was passed on.
async fn request_filter_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    failed: Failed,
) -> Outcome {
    let started = progress.head_sent.get();
    // `txn:done` of the request ends it there (`SF_FINST_R`).
    stream.end(&match failed {
        Failed::Error if started => *b"PD",
        Failed::Error => *b"PH",
        _ => *b"LR",
    });
    // `return_bad_req`
    if matches!(failed, Failed::Error) {
        stream.front(|c| c.failed_requests += 1);
    }
    if matches!(failed, Failed::Closed) {
        stream.close_without_status();
    }
    if started {
        return Outcome::Close;
    }
    match failed {
        Failed::Reply(message) => answer(stream, client, Local::Made(message)).await,
        Failed::Error | Failed::Refused => refuse(stream, client, 400).await,
        Failed::Closed => Outcome::Close,
    }
}

async fn request_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    (error, last): (RequestError, bool),
) -> Outcome {
    let started = progress.head_sent.get();
    // The server is connected: what is missing is its response or the rest.
    let phase = match (started, last) {
        (false, _) => b'H',
        (true, false) => b'D',
        (true, true) => b'L',
    };
    let (cause, status) = match error {
        // What was left of it is not looked at, and no status is noted.
        RequestError::Closed | RequestError::Reset if client.split().0.overtaken() => (b'C', 0),
        RequestError::Closed | RequestError::Reset => (b'C', 400),
        // C answers an upload that stalls as it does one that is cut off.
        RequestError::TimedOut => (b'c', 400),
        RequestError::Invalid(status) => (b'P', status),
    };
    stream.end(&[cause, phase]);
    // `return_bad_req`
    if matches!(error, RequestError::Invalid(_)) {
        stream.front(|c| c.failed_requests += 1);
    }
    if started {
        return Outcome::Close;
    }
    stream.status = status;
    // A client which has closed is not answered: the status is for the log.
    if matches!(error, RequestError::Closed | RequestError::Reset) {
        return Outcome::Close;
    }
    refuse(stream, client, status).await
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
