//! The server side of a stream: connecting, forwarding the request, waiting for
//! the response, its rules, and forwarding it, both directions at once.
//! C: http_ana.c: http_wait_for_response, http_process_res_common,
//! http_{request,response}_forward_body, http_return_srv_error

use crate::checks::Observed;
use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::http_rules::Reply;
use hap_config::proxy::options::Flags;
use hap_config::proxy::persistence::Reuse;
use hap_http::h1::{Hardening, MsgFlags, Parser, Violations};
use hap_http::message::{Block, LineFlags, Message};
use hap_http::method::Method;
use hap_net::{ConnectOptions, ErrorCode, Transport};
use hap_sample::{Direction, SmpType, opt};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep, sleep_until};

use super::client::{Client, Request, RequestError, Response, SendError};
use super::phases::{self, Intercept, ResponseRules};
use super::queue::{self, Refusal, Retry};
use super::{Outcome, Stream, options, tunnel};
use crate::balance;
use crate::filters::{Facts, Failed, Filters};
use crate::h1::{
    Exchange, ReadError, Reader, Want, WriteError, Writer, announced, response_options,
    server_modes, write_all,
};
use crate::log;
use crate::lua::Wake;
use crate::server::idle::{Key, Lease, Place};
use crate::server::reuse::{self, Demand};
use crate::server::{self, millis};
use crate::tcp::content::{Look, ResponseContent};
use crate::tcp::header;
use crate::{errors, runtime::Shared};

/// A response made by the proxy.
#[derive(Debug)]
pub(super) enum Local<'a> {
    Reply(&'a Reply),
    /// One a rule has built.
    Made(Box<Message>),
    Error(u16),
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadError {
    Client(RequestError),
    /// The server took nothing for `timeout server`.
    ServerStalled,
    /// The request cannot be written as it is; `short` as
    /// [`WriteError::Short`].
    Unwritable {
        short: bool,
    },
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
    response_done: Cell<bool>,
    /// The final response head is going, or has gone, to the client.
    head_sent: Cell<bool>,
    /// The request as sent to the server asks for an upgrade.
    upgrade_asked: bool,
    /// The client has sent more than its request.
    client_sent: Cell<bool>,
    /// Part of the request was not passed on, or not as announced.
    request_cut: Cell<bool>,
    /// An interim response has gone to the client, after which the request
    /// is not sent again.
    interim_sent: Cell<bool>,
    /// The bytes of the request read after its head.
    received: Cell<u64>,
    /// What [`Request::hardening`] says, trailers included.
    client_hardening: Cell<Option<(Hardening, Hardening)>>,
    /// `tcp-response content close` has run.
    server_closed: Cell<bool>,
    /// A Lua function of the response rules waits: it is told when the client fails, and has one more turn.
    script_waits: Cell<bool>,
    /// Why the client's side ended while a function waited: `C` or `c`.
    client_left: Cell<Option<u8>>,
    /// When the client last took something.
    client_took: Cell<Option<Instant>>,
    changed: Notify,
    /// What `retry-on` may still send the request again for.
    retry_on: Option<RetryOn>,
}

fn build_message(stream: &mut Stream<'_>, local: Local<'_>) -> (u16, Option<Message>) {
    let shared = stream.shared.clone();
    let sources = stream.reply_sources(&shared);
    let (status, message) = match local {
        Local::Error(status) => (status, sources.error_message(status, stream)),
        Local::Made(message) => {
            let status = message.status_line().map_or(500, |line| line.status);
            (status, Ok(*message))
        }
        Local::Reply(reply) => {
            stream.status = reply.status;
            (reply.status, sources.reply(reply, stream))
        }
    };
    match message {
        Ok(message) => (status, Some(message)),
        Err(errors::TooLarge) => (500, errors::default_message(500, shared.limits)),
    }
}

/// A response of the proxy's own after `http-after-response`: if the rules fail
/// on it they run on a `500`, and if they fail again that goes out as it is
/// (`http_reply_and_close`).
fn finished_message(stream: &mut Stream<'_>, local: Local<'_>) -> Option<Message> {
    let (mut status, mut message) = build_message(stream, local);
    stream.record.answered = true;
    let mut rules = true;
    loop {
        stream.status = status;
        stream.response = message?;
        // Nothing is not a response: no rules see an empty error file.
        if !rules || stream.response.status_line().is_none() || phases::after_response(stream) {
            let empty = Message::new(stream.shared.message_capacity());
            return Some(std::mem::replace(&mut stream.response, empty));
        }
        rules = status != 500;
        status = 500;
        let shared = stream.shared.clone();
        message = stream
            .reply_sources(&shared)
            .error_message(500, stream)
            .ok()
            // The last attempt cannot fail.
            .or_else(|| errors::default_message(500, shared.limits));
    }
}

/// Sends a response of the proxy's own and ends the request
/// (`http_reply_and_close`).
pub(super) async fn answer<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    local: Local<'_>,
) -> Outcome {
    let Some(mut message) = finished_message(stream, local) else {
        return Outcome::Close;
    };
    // An empty error file answers by closing, at once and whatever is left of
    // the request (`http_reply_and_close`).
    if stream.client_left || message.status_line().is_none() {
        return Outcome::Close;
    }
    client.notice_early().await;
    let shared = stream.shared.clone();
    let timeout = millis(shared.proxies[stream.session.frontend].timeouts.client);
    let drains = client.drains();
    let complete = {
        let (mut request, mut response) = client.split();
        stream.sent.res_out += log::payload(&message);
        if response.send(&mut message, 0, timeout).await.is_err() {
            return Outcome::Close;
        }
        if drains {
            stream.record.bytes_in += drain_request(&mut request, &shared, timeout).await;
        }
        request.complete() || !drains
    };
    if complete && client.keeps_alive() {
        Outcome::KeepAlive
    } else {
        Outcome::Close
    }
}

/// Reads and drops what is left of a request whose response is out.
/// Returns the bytes read, as logs count them.
pub(super) async fn drain_request(
    request: &mut impl Request,
    shared: &Shared,
    timeout: Option<std::time::Duration>,
) -> u64 {
    let mut read = 0;
    while !request.complete() {
        let mut sink = Message::new(shared.message_capacity());
        if request.receive(&mut sink, timeout).await.is_err() {
            break;
        }
        read += log::payload(&sink);
    }
    read
}

pub(crate) fn connect_options(stream: &Stream<'_>) -> ConnectOptions {
    let tune = &stream.shared.global.tune;
    let size = |value: u32| (value != 0).then_some(value as i32);
    ConnectOptions {
        keepalive: options::server_keep_alive(&stream.shared.proxies[stream.backend]),
        sndbuf: size(tune.server_sndbuf),
        rcvbuf: size(tune.server_rcvbuf),
        max_fd: stream.shared.max_fd,
        ..ConnectOptions::default()
    }
}

pub(super) async fn run<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    if stream.client_left {
        // A stream reset before anything was looked at has no status.
        stream.status = if stream.unanswered { 0 } else { 400 };
        stream.end(b"CR");
        return Outcome::Close;
    }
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
            Connected::To(transport, lease, reused) => {
                match forward(stream, client, *transport, *lease, reused, &mut replay).await {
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

/// A server for the stream, or how the stream ends without one.
async fn obtain_server<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    preferred: Option<usize>,
) -> Result<usize, Outcome> {
    let obtained = {
        let (mut request, _) = client.split();
        queue::obtain(stream, preferred, request.gone(None)).await
    };
    let why = match obtained {
        Ok(server) => return Ok(server),
        Err(why) => why,
    };
    stream.refused(why);
    Err(if why == Refusal::Gone {
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// What an attempt to reach a server comes to.
enum Connected {
    /// The connection, and whether it has served before.
    To(Box<Transport>, Box<Lease>, bool),
    /// Another attempt, to a server chosen anew if so.
    Again(bool),
    Ended(Outcome),
}

/// A connection to `server`, one kept from before or a new one.
async fn connected<C: Client>(stream: &mut Stream<'_>, client: &mut C, server: usize) -> Connected {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let state = &shared.states[stream.backend];
    let thread = stream.session.thread;
    let settings = state.servers[server].settings();
    stream.server_conn = None;
    if let Some(redirect) = phases::server_redirect(stream, &backend.servers[server]) {
        return Connected::Ended(phases::answer(stream, client, redirect).await);
    }

    let Some(header) = header::build(&backend.servers[server], stream) else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    let (address, port) = server::destination(&settings, stream.client.destination);
    let name = backend.servers[server]
        .pool_conn_name
        .as_ref()
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec());
    let key = Key {
        address,
        port,
        name,
        // What the server is told of the client is part of what the
        // connection is.
        proxy: header,
    };
    let place = Place {
        backend: stream.backend,
        server,
    };
    let demand = Demand {
        place,
        key: &key,
        thread,
        first: stream.first,
    };
    if let Some((transport, lease)) =
        reuse::acquire(&shared, &mut stream.session.private, demand).await
    {
        (stream.record.source_address, stream.record.server_address) = lease.log_addresses;
        stream.record.connect = stream.elapsed();
        stream.record.reused = true;
        stream.server_conn = Some(server::ServerConn {
            tls: lease.tls.clone(),
            error: Some(ErrorCode::None),
        });
        stream.count_connection(true);
        stream.observe(Observed::Connected);
        return Connected::To(Box::new(transport), Box::new(lease), true);
    }
    if !state.servers[server].may_connect(&backend.servers[server]) {
        return connect_failed(stream, client, server::Failure::Refused).await;
    }
    let tls = server::tls::attempt(&shared, stream, server, &key.proxy);
    // Without `http-reuse` a connection is the session's own from the start.
    let private = backend.persistence.reuse == Reuse::Never;
    let mut lease = Lease::new(&shared, place, key, private);
    let options = connect_options(stream);
    stream.count_connection(false);
    let mut opening = server::Opening::new(tls);
    let opened = {
        let (mut request, _) = client.split();
        server::open(
            backend,
            &settings,
            stream.client.destination,
            &options,
            &mut stream.record,
            &mut opening,
            // abortonclose, which HTTP has unless told otherwise
            request.gone(None),
        )
        .await
    };
    stream.server_conn = opening.connection(opened.as_ref().ok());
    lease.tls = stream.server_conn.as_ref().and_then(|c| c.tls.clone());
    let mut transport = match opened {
        Ok(transport) => {
            stream.record.connect = stream.elapsed();
            transport
        }
        Err(failure) => {
            drop(lease);
            return connect_failed(stream, client, failure).await;
        }
    };
    if opening.tls.is_none() && !lease.key.proxy.is_empty() {
        let limit = millis(backend.timeouts.connect);
        if write_all(&mut transport, &lease.key.proxy, limit)
            .await
            .is_err()
        {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        }
    }
    lease.log_addresses = (stream.record.source_address, stream.record.server_address);
    stream.observe(Observed::Connected);
    Connected::To(Box::new(transport), Box::new(lease), false)
}

/// Retries, after a moment if the server has refused, or gives up.
async fn connect_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    failure: server::Failure,
) -> Connected {
    let failure = if failure == server::Failure::Aborted {
        failure
    } else {
        match stream.connect_failed(failure) {
            Retry::GiveUp(first) => first,
            Retry::Again { delay, choose } => {
                // The connection which failed is gone.
                stream.server_conn = None;
                let Some(delay) = delay else {
                    return Connected::Again(choose);
                };
                let (mut request, _) = client.split();
                tokio::select! {
                    () = sleep(delay) => return Connected::Again(choose),
                    () = request.gone(None) => server::Failure::Aborted,
                }
            }
        }
    };
    let termination = match failure {
        server::Failure::Timeout => b"sC",
        server::Failure::Refused | server::Failure::WrongName => b"SC",
        server::Failure::Aborted => b"CC",
    };
    stream.end(termination);
    Connected::Ended(if failure == server::Failure::Aborted {
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// The server the session has a connection of its own to, which it goes back
/// to under `option prefer-last-server` or once it has to. Algorithms which
/// hash the request do not care. C: backend.c: assign_server
fn preferred_server(stream: &mut Stream<'_>) -> Option<usize> {
    let backend = &stream.shared.proxies[stream.backend];
    let wanted =
        stream.session.prefer_last.get() || backend.options.on.contains(Flags::PREFER_LAST_SERVER);
    if !wanted || balance::hashes(&backend.balance) {
        return None;
    }
    let state = &stream.shared.states[stream.backend];
    let (servers, load) = (&state.servers, state.balancer.load());
    let insists = stream.session.prefer_last.get();
    // `max-keep-alive-queue`, less one.
    let patience = backend.connections.max_keep_alive_queue;
    stream.session.private.server_in(stream.backend, |server| {
        let room = load.max_conn(server) == 0
            || servers[server].current.load(Ordering::Relaxed) < load.dynamic_max(server);
        (insists || patience == 0 || room || load.queued(server) + 1 < patience)
            && servers[server].settings().usable()
    })
}

/// The parts of the server side that the directions share out.
struct Back {
    reader: Reader<ReadHalf<Transport>>,
    writer: WriteHalf<Transport>,
    parser: Parser,
    exchange: Exchange,
}

/// The request as it went out, kept to be sent again (`l7_buffer`).
struct Replay {
    /// The request which the choice of another server looks at.
    request: Message,
    head: Vec<u8>,
    method: Method,
    generated_key: Option<[u8; 24]>,
    upgrade_asked: bool,
    exchange: Exchange,
    server_name_at: Option<usize>,
}

/// Sends the request and passes the response on. `None` if the request is to
/// be sent again, which `replay` then has.
async fn forward<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    transport: Transport,
    mut lease: Lease,
    reused: bool,
    replay: &mut Option<Replay>,
) -> Option<Outcome> {
    let shared = stream.shared.clone();
    let (read, writer) = tokio::io::split(transport);
    let mut request_writer = Writer::new(false);
    let backend = &shared.proxies[stream.backend];
    request_writer.drop_trailers = backend
        .options
        .on
        .contains(Flags::HTTP_DROP_REQUEST_TRAILERS);
    if backend
        .options
        .on
        .contains(Flags::H1_CASE_ADJUST_BOGUS_SERVER)
    {
        request_writer.case_map = Some(shared.case_map.clone());
    }
    let mut exchange = Exchange::default();
    exchange.modes = server_modes(
        &shared.proxies[stream.session.frontend],
        &shared.proxies[stream.backend],
        &shared.global,
    );
    let mut head = Vec::new();
    let filters = stream.filters.clone();
    let request_11 = stream
        .request
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::VER_11));
    let method = stream
        .request
        .request_line()
        .map_or(Method::Other, |line| line.method);
    request_writer.server_name = backend
        .connections
        .server_name_header
        .as_deref()
        .map(Into::into);
    let server_name_at;
    let sent_method;
    let generated_key;
    let upgrade_asked;
    if let Some(kept) = replay {
        head.clone_from(&kept.head);
        exchange = kept.exchange.clone();
        sent_method = kept.method;
        generated_key = kept.generated_key;
        upgrade_asked = kept.upgrade_asked;
        server_name_at = kept.server_name_at;
    } else {
        // Writing it empties the message.
        let retry_on = shared.proxies[stream.backend].connections.retry_on;
        let request = (!(retry_on - RetryOn::CONN_FAILED).is_empty()
            && !stream.no_l7_retry
            && client.split().0.complete())
        .then(|| stream.request.clone());
        let Ok(mut filtered) = filter_body(&filters, Direction::Request, &mut stream.request)
        else {
            stream.end(b"IC");
            return Some(answer(stream, client, Local::Error(500)).await);
        };
        // A chunk a filter has made is not the one the client announced.
        let more = match filtered {
            Some(_) => 0,
            None => client.split().0.announced(),
        };
        let message = filtered.as_mut().unwrap_or(&mut stream.request);
        stream.sent.req_out += log::payload(message);
        if request_writer
            .write(
                &mut exchange,
                message,
                more,
                shared.closing(stream.backend),
                &mut head,
            )
            .is_err()
        {
            // The server has what preceded the fault.
            let mut writer = writer;
            let timeout = millis(backend.timeouts.server);
            let _ = write_all(&mut writer, &head, timeout).await;
            close_server(Reader::new(read, 0), writer, true).await;
            stream.end(b"IH");
            return Some(answer(stream, client, Local::Error(500)).await);
        }
        // The server's answer is checked against a key made up here.
        generated_key = request_writer.generated_key;
        upgrade_asked = request_writer.upgrades();
        server_name_at = request_writer.server_name_at;
        // The method may have been changed by a rule.
        sent_method = if head.starts_with(b"HEAD ") {
            Method::Head
        } else if head.starts_with(b"CONNECT ") {
            Method::Connect
        } else {
            method
        };
        // Only a request which is here as a whole can be sent again.
        if let Some(request) = request {
            *replay = Some(Replay {
                request,
                head: head.clone(),
                method: sent_method,
                generated_key,
                upgrade_asked,
                exchange: exchange.clone(),
                server_name_at,
            });
        }
    }
    // Named anew for each attempt: a request sent again may go elsewhere.
    if let Some(at) = server_name_at
        && let Some(line) = options::server_name_header(stream)
    {
        head.splice(at..at, line);
    }
    let mut back = Back {
        reader: Reader::new(read, shared.global.tune.bufsize as usize),
        writer,
        parser: Parser::response(
            response_options(
                shared.server_parser,
                backend,
                stream
                    .server
                    .and_then(|at| backend.servers[at].settings.hardening),
                &shared.global,
            ),
            sent_method,
            generated_key,
        ),
        exchange,
    };

    let retry_on = replay
        .is_some()
        .then(|| shared.proxies[stream.backend].connections.retry_on);
    let attempts_left = stream.record.retries < stream.max_retries();
    let progress = Progress {
        upgrade_asked,
        retry_on,
        ..Progress::default()
    };
    let frontend = &shared.proxies[stream.session.frontend];
    let client_timeout = millis(frontend.timeouts.client);
    let server_timeout = millis(shared.proxies[stream.backend].timeouts.server);
    let (mut client_request, mut client_response) = client.split();
    let fast_forward = shared.global.tune.fast_forward && filters.is_none();
    request_writer.fast_forward = fast_forward && !client_response.multiplexed();
    if !fast_forward {
        client_response.no_fast_forward();
    }
    if backend.options.on.contains(Flags::HTTP_NO_DELAY) {
        client_response.no_delay();
    }
    let (request_result, response_result) = {
        let facts = Facts {
            method,
            request_11,
            status: 0,
            body_size: 0,
            compressing: false,
        };
        let request = send_request(
            (&shared, stream.backend, &filters),
            &mut client_request,
            (&mut back.writer, &mut request_writer, back.exchange.clone()),
            head,
            &progress,
            (client_timeout, server_timeout),
        );
        let response = receive_response(
            &shared,
            stream,
            &mut back.reader,
            &mut back.parser,
            &mut back.exchange,
            &mut client_response,
            (&progress, facts),
        );
        tokio::pin!(request, response);
        let mut request_result = None;
        let response_result = loop {
            tokio::select! {
                biased;
                result = &mut response => break Some(result),
                result = &mut request, if request_result.is_none() => {
                    let cause = match result {
                        Err(UploadError::Client(RequestError::Closed | RequestError::Reset)) => Some(b'C'),
                        Err(UploadError::Client(RequestError::TimedOut)) => Some(b'c'),
                        _ => None,
                    };
                    if let Some(cause) = cause
                        && progress.script_waits.get()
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
        };
        if matches!(response_result, Some(Ok(()))) {
            progress.response_done.set(true);
            if !progress.request_done.get() && request_result.is_none() {
                request_result = Some(request.await);
            }
        }
        (request_result, response_result)
    };
    if let Some(errno) = back.reader.errno()
        && let Some(connection) = &mut stream.server_conn
    {
        connection.error = Some(ErrorCode::from_errno(errno));
    }
    if let Some(report) = progress.client_hardening.get() {
        stream.hardening[0] = Some(report);
    }
    stream.record.bytes_in += progress.received.get();
    stream.sent.req_out += progress.received.get();
    // A tunnel the server has agreed to takes the connection with it; after a
    // `CONNECT` it refused, the connection serves on.
    let tunnelled = sent_method == Method::Connect
        && stream
            .record
            .server_status
            .is_some_and(|status| (200..300).contains(&status));

    if matches!(response_result, Some(Ok(()))) && client_response.is_tunnel() {
        let server = (back.reader, back.parser, back.writer);
        return Some(tunnel::run(stream, client_request, client_response, server).await);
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
        && !progress.interim_sent.get()
        && attempts_left
        && retry_on.is_some_and(|on| retries(on, error))
    {
        // A connection whose response is through serves again.
        if matches!(error, ResponseError::Status)
            && back.parser.is_done()
            && back.reader.buffer.is_empty()
            && back.exchange.want == Want::KeepAlive
            && progress.request_done.get()
        {
            let transport = back.reader.into_inner().unsplit(back.writer);
            let most = shared.proxies[stream.session.frontend]
                .connections
                .session_server_connections;
            reuse::release(
                &shared,
                &mut stream.session.private,
                stream.session.thread,
                most,
                transport,
                lease,
            );
        } else {
            close_server(back.reader, back.writer, true).await;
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
        stream.response = Message::new(shared.message_capacity());
        return None;
    }
    Some(match (response_result, request_result) {
        // `act.ABORT` alone: nothing ends the transaction but the client.
        (Some(Ok(())), _) if stream.abandoned != [false; 2] => {
            if stream.abandoned[1] {
                stream.end(b"PH");
            } else {
                stream.unlogged = true;
            }
            client.split().0.gone(None).await;
            // Closed, not reset, as far as this side still can.
            let _ = back.writer.shutdown().await;
            Outcome::Close
        }
        (Some(Ok(())), upload) => {
            if let Some(filters) = &filters
                && progress.request_done.get()
            {
                filters.borrow_mut().release_backend();
            }
            // Kept if both messages are through and the server does not close.
            let reusable = !matches!(upload, Some(Err(_)))
                && !progress.request_cut.get()
                && progress.request_done.get()
                && back.exchange.want == Want::KeepAlive
                && back.parser.is_done()
                && back.reader.buffer.is_empty()
                && !tunnelled
                && !shared.closing(stream.backend);
            if reusable {
                if stream.server_private {
                    lease.set_private();
                }
                let most = shared.proxies[stream.session.frontend]
                    .connections
                    .session_server_connections;
                let transport = back.reader.into_inner().unsplit(back.writer);
                reuse::release(
                    &shared,
                    &mut stream.session.private,
                    stream.session.thread,
                    most,
                    transport,
                    lease,
                );
            } else if !progress.server_closed.get() {
                // A connection a rule has closed is reset instead, and so is
                // one which is not kept although the response said where it
                // ends, or under `option nolinger` (`http_end_request`).
                let reset = backend.options.on.contains(Flags::NOLINGER)
                    || progress.request_done.get() && back.parser.flags().has(MsgFlags::XFER_LEN);
                close_server(back.reader, back.writer, reset).await;
            }
            // What the server will not take, or the client is late with, is
            // still read off the connection.
            let unread = matches!(
                upload,
                Some(Err(
                    UploadError::ServerStalled | UploadError::Client(RequestError::TimedOut)
                ))
            );
            if unread && client.drains() {
                let (mut request, _) = client.split();
                stream.record.bytes_in +=
                    drain_request(&mut request, &shared, client_timeout).await;
            }
            let complete = client.split().0.complete();
            // A client that was late is not waited for again.
            let late = matches!(
                upload,
                Some(Err(UploadError::Client(RequestError::TimedOut)))
            );
            if complete && !late && client.keeps_alive() {
                Outcome::KeepAlive
            } else {
                Outcome::Close
            }
        }
        // The server closed a kept connection as the request went out: the
        // client learns of it by losing its own (C: SF_SRV_REUSED).
        (Some(Err(ResponseError::ServerClosed)), _) if reused && !progress.head_sent.get() => {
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
                && back.parser.is_done()
                && back.reader.buffer.is_empty()
                && back.exchange.want == Want::KeepAlive
                && progress.request_done.get()
                && !tunnelled
                && !shared.closing(stream.backend)
            {
                let most = shared.proxies[stream.session.frontend]
                    .connections
                    .session_server_connections;
                reuse::release(
                    &shared,
                    &mut stream.session.private,
                    stream.session.thread,
                    most,
                    back.reader.into_inner().unsplit(back.writer),
                    lease,
                );
            } else {
                // A refused response leaves the server with a closed
                // connection, after other failures it is reset.
                let reset = !matches!(error, ResponseError::Rule(_));
                close_server(back.reader, back.writer, reset).await;
            }
            response_failed(stream, client, &progress, error).await
        }
        (None, Some(Err(UploadError::Unwritable { short }))) => {
            close_server(back.reader, back.writer, true).await;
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
        (None, Some(Err(UploadError::Client(error)))) => {
            // A multiplexed stream knows that only the client's side is left
            // once the whole response is in.
            let last = back.parser.is_done() && !client.drains();
            request_failed(stream, client, &progress, (error, last)).await
        }
        (None, Some(Err(UploadError::ServerStalled))) => {
            stream.end(if progress.head_sent.get() {
                b"sD"
            } else {
                b"sH"
            });
            if progress.head_sent.get() {
                Outcome::Close
            } else {
                answer(stream, client, Local::Error(502)).await
            }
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
        | ResponseError::Rule(_) => false,
    }
}

/// Closes a server connection which is not kept, with a reset if `reset`.
async fn close_server(
    reader: Reader<ReadHalf<Transport>>,
    writer: WriteHalf<Transport>,
    reset: bool,
) {
    let mut transport = reader.into_inner().unsplit(writer);
    if reset {
        transport.set_linger_risk(true);
    } else {
        let _ = transport.shutdown().await;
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
    // no status to send after an interim response.
    if !started
        && matches!(error, ResponseError::ServerClosed)
        && progress.interim_sent.get()
        && progress
            .retry_on
            .is_some_and(|on| on.contains(RetryOn::DISCONNECTED))
    {
        stream.end(b"SD");
        return Outcome::Close;
    }
    let (cause, local) = match error {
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
    stream.end(&[cause, phase]);
    match local {
        // Nothing can be said once the response is under way.
        Some(local) if !started => answer(stream, client, local).await,
        _ => Outcome::Close,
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
        RequestError::Closed | RequestError::Reset => (b'C', 400),
        // C answers an upload that stalls as it does one that is cut off.
        RequestError::TimedOut => (b'c', 400),
        RequestError::Invalid(status) => (b'P', status),
    };
    stream.end(&[cause, phase]);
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

/// Answers a request which has failed with the error of `status`; what is left of it is not waited for.
pub(super) async fn refuse<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    status: u16,
) -> Outcome {
    client.close_after();
    if let Some(mut message) = finished_message(stream, Local::Error(status)) {
        let timeout = millis(
            stream.shared.proxies[stream.session.frontend]
                .timeouts
                .client,
        );
        let (_, mut response) = client.split();
        stream.sent.res_out += log::payload(&message);
        let _ = response.send(&mut message, 0, timeout).await;
    }
    Outcome::Close
}

/// Forwards the request, then watches the client until the response is over.
async fn send_request(
    (shared, backend, filters): (&Shared, usize, &Option<Filters>),
    client: &mut impl Request,
    (server, writer, mut exchange): (&mut WriteHalf<Transport>, &mut Writer, Exchange),
    head: Vec<u8>,
    progress: &Progress,
    (client_timeout, server_timeout): (Option<Duration>, Option<Duration>),
) -> Result<(), UploadError> {
    let mut server_reads = true;
    forward_to(server, &head, server_timeout, &mut server_reads).await?;
    drop(head);
    let mut message = Message::new(shared.message_capacity());
    let mut out = Vec::new();
    while !client.complete() {
        let held = log::payload(&message);
        let received = receive(client, &mut message, client_timeout, progress).await;
        progress.client_hardening.set(Some(client.hardening()));
        received?;
        let got = log::payload(&message).saturating_sub(held);
        progress.received.set(progress.received.get() + got);
        out.clear();
        let mut filtered = filter_body(filters, Direction::Request, &mut message)
            .map_err(|_| RequestError::Invalid(500))?;
        let more = match filtered {
            Some(_) => 0,
            None => client.announced(),
        };
        let written = writer.write(
            &mut exchange,
            filtered.as_mut().unwrap_or(&mut message),
            more,
            shared.closing(backend),
            &mut out,
        );
        if writer.cut || written.is_err() {
            progress.request_cut.set(true);
        }
        // What could be written before a fault still goes out.
        forward_to(server, &out, server_timeout, &mut server_reads).await?;
        written.map_err(|error| UploadError::Unwritable {
            short: error == WriteError::Short,
        })?;
    }
    progress.request_done.set(true);
    progress.changed.notify_one();
    if progress.response_done.get() {
        return Ok(());
    }
    // abortonclose, which HTTP has unless told otherwise
    client.gone(Some(&progress.client_sent)).await;
    Err(RequestError::Closed.into())
}

/// Writes to the server within `timeout server`. One that stops reading may
/// still answer, so after an error nothing more is written.
async fn forward_to(
    server: &mut WriteHalf<Transport>,
    data: &[u8],
    timeout: Option<Duration>,
    reads: &mut bool,
) -> Result<(), UploadError> {
    if !*reads || data.is_empty() {
        return Ok(());
    }
    match write_all(server, data, timeout).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            Err(UploadError::ServerStalled)
        }
        Err(_) => {
            *reads = false;
            Ok(())
        }
    }
}

/// [`Request::receive`] with `timeout client`, which what the client takes of
/// the response renews too.
async fn receive(
    client: &mut impl Request,
    message: &mut Message,
    limit: Option<Duration>,
    progress: &Progress,
) -> Result<(), RequestError> {
    let Some(limit) = limit else {
        return client.receive(message, None).await;
    };
    let mut since = Instant::now();
    let received = client.receive(message, None);
    tokio::pin!(received);
    loop {
        tokio::select! {
            result = &mut received => return result,
            () = sleep_until(since + limit) => match progress.client_took.get() {
                Some(took) if took > since => since = took,
                _ => return Err(RequestError::TimedOut),
            },
        }
    }
}

/// Takes what `message` holds through the filters which see bodies, if the
/// stream has such.
fn filter_body(
    filters: &Option<Filters>,
    direction: Direction,
    message: &mut Message,
) -> Result<Option<Message>, Failed> {
    match filters {
        Some(filters) => filters.borrow_mut().payload(direction, message),
        None => Ok(None),
    }
}

/// Whether the response asks for an authentication which belongs to the
/// connection, `NTLM` or `Negotiate`. C: http_ana.c: http_process_res_common
fn ties_connection(status: u16, response: &Message) -> bool {
    let name: &[u8] = match status {
        401 => b"www-authenticate",
        407 => b"proxy-authenticate",
        _ => return false,
    };
    let mut after = None;
    while let Some(at) = response.find_header(name, after.as_ref(), false) {
        let value = response.header_value(&at);
        let scheme = value.get(..4).unwrap_or_default();
        if scheme.eq_ignore_ascii_case(b"nego") || scheme.eq_ignore_ascii_case(b"ntlm") {
            return true;
        }
        after = Some(at);
    }
    false
}

/// Whether `1xx` from or for HTTP/1.0 passes (`http-1.0-status-1xx`).
fn interim_accepted(backend: &Proxy, shared: &Shared) -> bool {
    backend.options.on.contains(Flags::ACCEPT_UNSAFE_RESPONSE)
        && shared
            .global
            .accept_response_violations
            .allows(Violations::HTTP10_STATUS_1XX)
}

async fn receive_response<'r>(
    shared: &'r Shared,
    stream: &mut Stream<'_>,
    reader: &mut Reader<ReadHalf<Transport>>,
    parser: &mut Parser,
    back: &mut Exchange,
    client: &mut impl Response,
    (progress, mut facts): (&Progress, Facts),
) -> Result<(), ResponseError<'r>> {
    let filters = stream.filters.clone();
    let backend = &shared.proxies[stream.backend];
    let server_timeout = millis(backend.timeouts.server);
    let client_timeout = millis(shared.proxies[stream.session.frontend].timeouts.client);
    let mut closed = false;
    let mut head_done = false;
    let mut counted = false;
    let mut rules = ResponseRules::default();
    // Whether what a waiting function waits for has happened, and whether it was the server's time running
    // out.
    let mut woken = false;
    let mut late = false;
    let mut server_since = Instant::now();
    let mut request_sent = false;
    let mut content = ResponseContent::new(backend);
    let max_rewrite = shared.global.tune.max_rewrite.max(0) as usize;
    if !content.done() {
        stream.enter_response_scope();
        // The request goes out before the rules look at the server.
        yield_now().await;
    }
    loop {
        let used = stream.response.used();
        let held = log::payload(&stream.response);
        let parsed = parser.parse(
            &mut reader.buffer,
            &mut stream.response,
            shared.payload_limit().saturating_sub(used),
        );
        // What refused a message is what the log is to name.
        stream.hardening[1] = Some(parser.hardening_report());
        let parsed = parsed.map_err(|_| ResponseError::Invalid)?;
        stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
        reader.buffer.drain(..parsed.consumed);
        stream.body_sizes[1] = parser.body_len();
        if let Some(report) = progress.client_hardening.get() {
            stream.hardening[0] = Some(report);
        }
        if closed
            && parsed.consumed == 0
            && rules.waiting.is_none()
            && rules.lua.is_none()
            && !parser.end_of_input(&mut stream.response)
        {
            return Err(ResponseError::ServerClosed);
        }
        while !head_done {
            let Some(line) = stream.response.status_line() else {
                break;
            };
            let (status, flags) = (line.status, line.flags);
            // Statuses below 200 need HTTP/1.1 on both sides.
            if status < 200
                && !(flags.has(LineFlags::VER_11) && client.takes_interim())
                && !interim_accepted(backend, shared)
            {
                return Err(ResponseError::Invalid);
            }
            if status < 200 && (status == 100 || status >= 102) {
                let mut interim = Message::new(shared.message_capacity());
                while let Some(block) = stream.response.pop_front() {
                    let end = block == Block::EndOfHeaders;
                    interim.push(block).map_err(|_| ResponseError::Invalid)?;
                    if end {
                        break;
                    }
                }
                stream.sent.res_out += log::payload(&interim);
                progress.interim_sent.set(true);
                client.send(&mut interim, 0, client_timeout).await?;
                progress.client_took.set(Some(Instant::now()));
                continue;
            }
            if status == 101 && !(progress.upgrade_asked && flags.has(LineFlags::CONN_UPG)) {
                return Err(ResponseError::Invalid);
            }
            if !progress.interim_sent.get()
                && progress
                    .retry_on
                    .is_some_and(|on| retried_status(on, status))
                && stream.record.retries < stream.max_retries()
            {
                return Err(ResponseError::Status);
            }
            head_done = true;
            stream.observe(Observed::of_status(status));
            stream.status = status;
            if ties_connection(status, &stream.response) {
                stream.server_private = true;
                stream.session.prefer_last.set(true);
            }
            stream.record.server_status = Some(status);
            stream.cache.response_status(status);
            back.server_response(status, parser.flags(), shared.closing(stream.backend));
            stream.record.data = stream.elapsed();
            stream.enter_response_scope();
            stream.captured.headers(
                &shared.proxies[stream.session.frontend],
                Direction::Response,
                &stream.response,
            );
            facts.status = status;
            if let Some(filters) = &filters {
                facts.body_size = parser.body_len();
                filters
                    .borrow_mut()
                    .response_received(&stream.response, facts);
            }
        }
        let finished = closed || head_done && stream.response.free_data() <= max_rewrite;
        match content.look(stream, finished) {
            Look::Go => {}
            Look::Reject => {
                stream.count_response_refusal(false);
                return Err(ResponseError::Rule(Intercept::Abort(*b"PD")));
            }
            Look::Drop(ttl) => {
                stream.count_response_refusal(true);
                return Err(ResponseError::Rule(Intercept::Drop(ttl)));
            }
            Look::Scripted => {
                let end = match stream.script_reply.take() {
                    Some(message) => Intercept::Made(message, *b"LH"),
                    None => {
                        stream.close_without_status();
                        Intercept::Abort(*b"LH")
                    }
                };
                return Err(ResponseError::Rule(end));
            }
            Look::Broken { internal } => {
                let cause = if internal { *b"ID" } else { *b"PD" };
                return Err(ResponseError::Rule(Intercept::Abort(cause)));
            }
            Look::CloseServer => {
                stream.server_cut |= !parser.flags().has(MsgFlags::XFER_LEN);
                closed = true;
                back.want = Want::Close;
                progress.server_closed.set(true);
            }
        }
        // A response the content rules refuse is not one the server is
        // credited with.
        if head_done
            && content.done()
            && !std::mem::replace(&mut counted, true)
            && let Some(status) = stream.record.server_status
        {
            stream.count_answer(status);
        }
        // `act.ABORT` of a content rule: no response rule looks at it.
        if stream.abandoned[1] && head_done && !rules.done {
            rules.done = true;
            log::response_read(stream);
        }
        // The response rules may wait for more of the body.
        while head_done && content.done() && !rules.done {
            if let Some(wait) = &rules.waiting {
                if !closed && !wait.over(stream) {
                    break;
                }
                rules.waiting = None;
            }
            if rules.lua.is_some() {
                if !std::mem::take(&mut woken) {
                    break;
                }
                rules.lua = None;
            }
            // A server which failed lets no function wait.
            if closed && !parser.is_done() && !parser.end_of_input(&mut stream.response) {
                rules.refuse();
            }
            match progress.client_left.get() {
                // Not even a last turn for a client which is late.
                Some(b'c') => {
                    return Err(ResponseError::Rule(Intercept::Abort(*b"cH")));
                }
                Some(_) => rules.refuse(),
                None => {}
            }
            let result = phases::response_rules(shared, stream, &mut rules).await;
            progress.script_waits.set(rules.lua.is_some());
            if progress.client_left.get().is_some() {
                return Err(ResponseError::Rule(Intercept::Abort(*b"CL")));
            }
            result.map_err(ResponseError::Rule)?;
            if late {
                return Err(ResponseError::Rule(Intercept::Abort(*b"sD")));
            }
            if rules.done {
                stream.captured.cookie(
                    &shared.proxies[stream.session.frontend],
                    Direction::Response,
                    &stream.response,
                );
                if !stream.abandoned[1] && options::blocks_response(stream) {
                    stream.front(|c| c.denied_responses += 1);
                    stream.both(|c| c.denied_responses += 1);
                    let blocked = Intercept::Error(502, *b"PH");
                    return Err(ResponseError::Rule(blocked));
                }
                if !stream.abandoned[1] && !phases::after_response(stream) {
                    let failed = Intercept::Error(500, *b"PH");
                    return Err(ResponseError::Rule(failed));
                }
                if let Some(line) = stream.response.status_line() {
                    stream.status = line.status;
                }
                log::response_read(stream);
                if let Some(filters) = &filters {
                    facts.body_size = parser.body_len();
                    filters
                        .borrow_mut()
                        .headers(Direction::Response, &mut stream.response, facts);
                }
            }
        }
        if head_done && content.done() && rules.done {
            // With the whole response read and the whole request passed on the
            // server's slot is free, however slow the client.
            if parser.is_done() && progress.request_done.get() && stream.status != 101 {
                stream.release_server();
            }
            let mut filtered = filter_body(&filters, Direction::Response, &mut stream.response)
                .map_err(|_| ResponseError::Invalid)?;
            let more = match filtered {
                Some(_) => 0,
                None => announced(parser),
            };
            let message = filtered.as_mut().unwrap_or(&mut stream.response);
            progress.head_sent.set(true);
            if progress.client_sent.get() {
                client.early_data();
            }
            stream.sent.res_out += log::payload(message);
            let multiplexed = client.multiplexed();
            client
                .send(message, more, client_timeout)
                .await
                .map_err(|error| match error {
                    SendError::TimedOut => ResponseError::ClientTimeout(parser.is_done()),
                    SendError::Gone if parser.is_done() && multiplexed => {
                        ResponseError::ClientGoneLast
                    }
                    error => error.into(),
                })?;
            progress.client_took.set(Some(Instant::now()));
            if client.complete() {
                if let Some(filters) = &filters {
                    filters.borrow_mut().completed(Direction::Response);
                }
                return Ok(());
            }
        }
        if parsed.consumed != 0 && !reader.buffer.is_empty() {
            continue;
        }
        // A function waits: for the server's data or end, the client's end, its time or `timeout server`.
        if let Some(wake) = rules.lua.filter(|_| !rules.done) {
            if progress.client_left.get().is_some() {
                woken = true;
                continue;
            }
            let until = match wake {
                Wake::Now => {
                    yield_now().await;
                    woken = true;
                    continue;
                }
                Wake::After(millis) => Some(Instant::now() + Duration::from_millis(millis)),
                Wake::Event | Wake::Sent => None,
            };
            // The server's time starts over once it has the whole request.
            if !std::mem::replace(&mut request_sent, progress.request_done.get()) {
                server_since = Instant::now();
            }
            let reads = !closed && !parser.is_done() && stream.response.free_data() > max_rewrite;
            let left = server_timeout
                .filter(|_| progress.request_done.get())
                .map(|limit| limit.saturating_sub(server_since.elapsed()));
            if reads {
                reader.read_at_most(usize::MAX);
            }
            let timer = async {
                match until {
                    Some(until) => sleep_until(until).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                read = reader.fill_before(left, None), if reads => match read {
                    Ok(_) => {
                        server_since = Instant::now();
                        woken = true;
                    }
                    Err(ReadError::TimedOut) => {
                        woken = true;
                        late = true;
                    }
                    Err(_) => {
                        closed = true;
                        woken = true;
                    }
                },
                () = progress.changed.notified() => {}
                () = timer => woken = true,
            }
            continue;
        }
        if closed {
            if parser.end_of_input(&mut stream.response) {
                continue;
            }
            return Err(ResponseError::ServerClosed);
        }
        // The server's time runs once it has the whole request.
        let timeout = server_timeout.filter(|_| progress.request_done.get());
        let waiting = !progress.request_done.get();
        reader.read_at_most(if head_done {
            usize::MAX
        } else {
            shared.head_read_limit()
        });
        let waits = rules.waiting.and_then(|wait| wait.deadline);
        let content_waits = content.deadline.filter(|_| !content.done());
        let deadline = waits
            .into_iter()
            .chain(content_waits)
            .chain(content.wake())
            .min();
        let read = tokio::select! {
            read = reader.fill_before(timeout, deadline) => Some(read),
            () = progress.changed.notified(), if waiting => None,
        };
        match read {
            Some(Ok(_)) => server_since = Instant::now(),
            None => {}
            Some(Err(ReadError::TimedOut))
                if content.expired() || content.wake().is_some_and(|at| at <= Instant::now()) => {}
            Some(Err(ReadError::TimedOut)) => match rules.waiting {
                Some(wait) if wait.no_fail => rules.waiting = None,
                Some(_) => {
                    let late = Intercept::Error(504, *b"sH");
                    return Err(ResponseError::Rule(late));
                }
                None => return Err(ResponseError::ServerTimeout),
            },
            Some(Err(ReadError::Failed)) => return Err(ResponseError::ServerClosed),
            Some(Err(ReadError::Closed)) => {
                if !head_done {
                    // A head cut short is a bad one.
                    if !reader.buffer.is_empty() {
                        return Err(ResponseError::Truncated);
                    }
                    return Err(ResponseError::ServerClosed);
                }
                closed = true;
            }
        }
    }
}
