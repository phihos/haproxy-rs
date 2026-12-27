//! The server side of a stream: connecting, forwarding the request, waiting for
//! the response, its rules, and forwarding it, both directions at once.
//! C: http_ana.c: http_wait_for_response, http_process_res_common,
//! http_{request,response}_forward_body, http_return_srv_error

use crate::checks::Observed;
use crate::cli::errors as show_errors;
use crate::h1::{GlitchLimit, Glitched};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::http_rules::Reply;
use hap_config::proxy::options::Flags;
use hap_config::proxy::persistence::Reuse;
use hap_config::proxy::server::{Namespace, Websocket};
use hap_core::addr::Address;
use hap_http::h1::{Hardening, MsgFlags, Parser, Violations};
use hap_http::message::{Block, LineFlags, Message};
use hap_http::method::Method;
use hap_net::SpliceHandle;
use hap_net::{ConnectOptions, ErrorCode, Transport};
use hap_sample::logformat::LogAddress;
use hap_sample::{Direction, SmpType, opt};
use hap_stick::Event;
use std::net::SocketAddr;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::client::{APPLICATION_KEEPS, Client, Request, RequestError, Response, SendError};
use super::count::counting;
use super::debug;
use super::phases::{self, Intercept, ResponseRules};
use super::queue::{self, Refusal, Retry};
use super::upstream::{Captured, Sink, Source};
use super::{Outcome, Stream, options, tunnel};
use crate::balance;
use crate::filters::{Facts, Failed, Filters, Step, Which, analysers as ana};
use crate::h1::{
    Exchange, ReadError, Reader, Want, WriteError, Writer, response_options, server_modes,
    write_all,
};
use crate::log;
use crate::lua::Wake;
use crate::runtime::counters::{H1Connection, H1Stream};
use crate::server::handle::Handle;
use crate::server::idle::{Key, Lease, Place};
use crate::server::mux;
use crate::server::reuse::{self, Demand, Found};
use crate::server::{self, millis};
use crate::splicing::{self, Lane, Stuck, Taken};
use crate::stick;
use crate::tcp::content::{Look, ResponseContent};
use crate::tcp::header;
use crate::{errors, runtime::Shared};
use std::os::fd::AsRawFd as _;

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
    // C: `http_forward_proxy_resp()`; no server has given a status.
    stream.record.server_status.get_or_insert(0);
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
    if stream.termination[0] != b'-' {
        client.split().1.failed();
    }
    if std::mem::take(&mut stream.challenged) {
        stream.count_tracked(Event::HttpErr);
    }
    // An empty error file answers by closing, at once and whatever is left of
    // the request (`http_reply_and_close`).
    if stream.client_left || message.status_line().is_none() {
        return Outcome::Close;
    }
    // C: `http_forward_proxy_resp()`: nothing of the payload goes to a `HEAD`.
    if stream.request_method.as_deref() == Some(b"HEAD") {
        skip_payload(&mut message);
    }
    client.notice_early().await;
    let shared = stream.shared.clone();
    let timeout = stream.timeouts.client();
    let drains = client.drains();
    {
        let (mut request, mut response) = client.split();
        stream.sent.res_out += log::payload(&message);
        if response.send(&mut message, 0, timeout).await.is_err() {
            return Outcome::Close;
        }
        if drains {
            stream.unread = !request.complete();
        } else {
            stream.record.bytes_in += arrived(&mut request, &shared).await;
        }
    }
    if client.keeps_alive() {
        Outcome::KeepAlive
    } else {
        Outcome::Close
    }
}

/// Drops the data blocks of a message (`htx_skip_msg_payload`).
fn skip_payload(message: &mut Message) {
    let ends = message.eom();
    let mut kept = Message::new(message.capacity());
    while let Some(block) = message.pop_front() {
        if !matches!(block, Block::Data(_)) {
            // What has fitted before fits again.
            let _ = kept.push(block);
        }
    }
    if ends {
        kept.set_eom();
    }
    *message = kept;
}

/// Takes what a stream of HTTP/2 has of its request, which the stream has
/// received although nothing was done with it. Returns the bytes, as logs
/// count them.
async fn arrived(request: &mut impl Request, shared: &Shared) -> u64 {
    let mut read = 0;
    while !request.complete() {
        let mut sink = Message::new(shared.message_capacity());
        tokio::select! {
            biased;
            received = request.receive(&mut sink, None) => if received.is_err() {
                break;
            },
            () = std::future::ready(()) => break,
        }
        read += log::payload(&sink);
    }
    read
}

/// Reads and drops what is left of a request whose stream has ended (the mux's
/// `H1_CS_DRAINING`), and says whether all of it came.
pub(super) async fn drain_request(
    request: &mut impl Request,
    shared: &Shared,
    timeout: Option<std::time::Duration>,
) -> bool {
    while !request.complete() {
        let mut sink = Message::new(shared.message_capacity());
        if request.receive(&mut sink, timeout).await.is_err() {
            return false;
        }
    }
    true
}

/// How `stream` connects to `server` of its backend, from the address
/// `taken_over` from the request if there is one. `data` is whether something
/// of the client's waits to be sent (`CONNECT_HAS_DATA`), `header` whether a
/// PROXY protocol header does.
pub(crate) fn connect_options(
    stream: &Stream<'_>,
    server: usize,
    taken_over: Option<SocketAddr>,
    data: bool,
    header: bool,
) -> ConnectOptions {
    let backend = &stream.shared.proxies[stream.backend];
    let line = &backend.servers[server];
    let state = &stream.shared.states[stream.backend].servers[server];
    let socks4 = line.settings.socks4_proxy();
    let smart = backend.options.on.contains(Flags::TCP_SMART_CONNECT);
    let options = server::connect::of_server(&stream.shared, backend, line, state);
    let netns = match line.settings.namespace {
        Namespace::FromProxyProtocol => server::connect::client_netns(stream),
        _ => options.netns.clone(),
    };
    ConnectOptions {
        netns,
        delay_ack: smart && (data || header || socks4.is_some()),
        // Only the first attempt, and only with something to send with it.
        fastopen: line.settings.fast_open && stream.record.retries == 0 && data,
        source: server::connect::bind_of(
            Some(backend),
            &line.settings,
            state.source_ports.as_ref(),
            taken_over,
        ),
        mark: stream.bc_mark,
        tos: stream.bc_tos.map(i32::from),
        socks4,
        ..options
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

/// A server for the stream, or how the stream ends without one.
async fn obtain_server<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    preferred: Option<usize>,
) -> Result<usize, Outcome> {
    let obtained = {
        let (mut request, _) = client.split();
        let (limit, used) = (stream.timeouts.client(), stream.request.used());
        queue::obtain(stream, preferred, request.gone_or_idle(limit, used, false)).await
    };
    let why = match obtained {
        Ok(server) => return Ok(server),
        Err(why) => why,
    };
    stream.refused(why);
    if why == Refusal::Idle {
        return Err(abandon(stream, client).await);
    }
    if why == Refusal::Gone && client.split().0.overtaken() {
        stream.status = 400;
    }
    count_arrived(stream, client).await;
    Err(if why == Refusal::Gone {
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// The answer to a client whose time ran out while no server was at hand: the
/// `400` of the request's analyser, which the log does not show.
async fn abandon<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    count_arrived(stream, client).await;
    let outcome = refuse(stream, client, 400).await;
    stream.status = 0;
    outcome
}

/// What of the body has come by the time the stream gives up counts as
/// received.
async fn count_arrived<C: Client>(stream: &mut Stream<'_>, client: &mut C) {
    let shared = stream.shared.clone();
    stream.record.bytes_in += arrived(&mut client.split().0, &shared).await;
}

/// What a request is carried by.
enum Upstream {
    /// A connection of HTTP/1 to itself.
    Single(Box<Transport>, Box<Lease>),
    /// A stream of one of HTTP/2.
    Multiplexed(Box<Handle>),
}

/// Notes on the stream's connection which multiplexer it has got and how to
/// ask the system about it.
fn describe(stream: &mut Stream<'_>, upstream: &mut Upstream) {
    let Some(connection) = &mut stream.server_conn else {
        return;
    };
    match upstream {
        Upstream::Single(transport, lease) => {
            connection.mux = server::ServerMux::H1(lease.requests);
            lease.requests += 1;
            connection.probe = Some(transport.probe());
        }
        Upstream::Multiplexed(handle) => {
            connection.mux = handle.mux();
            connection.probe = handle.probe();
        }
    }
}

/// What an attempt to reach a server comes to.
enum Connected {
    /// The connection, and whether it has served before.
    To(Upstream, bool),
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
    let mut settings = state.servers[server].settings();
    if let Some((address, port)) = stream.forced.as_ref().and_then(|f| f.address.clone()) {
        (settings.address, settings.port, settings.map_ports) = (address, port, false);
    }
    stream.server_conn = None;
    if let Some(redirect) = phases::server_redirect(stream, &backend.servers[server]) {
        stream.count_redirected();
        return Connected::Ended(phases::answer(stream, client, redirect).await);
    }

    let Some(header) = header::build(&backend.servers[server], stream) else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    let (address, port) = server::destination(&settings, stream.client.destination);
    let Ok(source) = server::connect::taken_over_from(stream, server) else {
        stream.end(b"IC");
        stream.count_no_address();
        return Connected::Ended(answer(stream, client, Local::Error(500)).await);
    };
    let name = backend.servers[server]
        .pool_conn_name
        .as_ref()
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec())
        .filter(|name| !name.is_empty());
    let key = Key {
        address,
        port,
        name,
        // What the server is told of the client is part of what the
        // connection is.
        proxy: header,
        source: source.and_then(|s| s.0),
        mark: stream.bc_mark,
        tos: stream.bc_tos,
    };
    // What the server is told first, the key aside.
    let proxy_header = key.proxy.clone();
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
    stream.websocket = is_websocket(&stream.request);
    let found = if !stream.websocket
        || server::reuses_for_websocket(
            &backend.servers[server],
            state.servers[server].use_ssl() == 1,
        ) {
        reuse::acquire(&shared, &mut stream.session.private, demand).await
    } else {
        None
    };
    if let Some(found) = found {
        let (upstream, addresses, (tls, late)) = match found {
            Found::Single(transport, lease) => {
                let (addresses, tls) =
                    (lease.log_addresses, (lease.tls.clone(), lease.late.clone()));
                let upstream = Upstream::Single(Box::new(transport), lease);
                (upstream, addresses, tls)
            }
            Found::Stream(handle) => {
                // Another stream may still be making the connection.
                let limit = stream.timeouts.connect();
                let ready = {
                    let (mut request, _) = client.split();
                    let ready = async {
                        match limit {
                            Some(limit) => timeout(limit, handle.server().established())
                                .await
                                .map_err(|_| server::Failure::Timeout),
                            None => Ok(handle.server().established().await),
                        }
                    };
                    tokio::select! {
                        biased;
                        ready = ready => ready,
                        () = request.gone(None) => Err(server::Failure::Aborted),
                    }
                };
                match ready {
                    Ok(true) => {}
                    Ok(false) => {
                        return connect_failed(stream, client, server::Failure::Refused).await;
                    }
                    Err(failure) => return connect_failed(stream, client, failure).await,
                }
                let (addresses, tls) = (handle.log_addresses(), (handle.tls(), handle.late()));
                (Upstream::Multiplexed(handle), addresses, tls)
            }
        };
        (stream.record.source_address, stream.record.server_address) = addresses;
        stream.server_established();
        stream.record.reused = true;
        stream.server_conn = Some(server::ServerConn {
            glitches: None,
            mux: server::ServerMux::None,
            probe: None,
            tls,
            error: Some(ErrorCode::None),
            late,
        });
        stream.count_connection(true);
        stream.observe(Observed::Connected);
        return Connected::To(upstream, true);
    }
    // The connections of a server of reverse HTTP come from its side only.
    if key.address == Address::Rhttp {
        stream.end(b"SC");
        stream.count_redirected();
        stream.slot = None;
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    }
    if !state.servers[server].may_connect(&backend.servers[server]) {
        return connect_failed(stream, client, server::Failure::Refused).await;
    }
    let mut tls = server::tls::attempt(&shared, stream, server, &proxy_header);
    if tls.is_none() && server::tls::lacking(&shared, (stream.backend, server)) {
        return connect_failed(stream, client, server::Failure::Refused).await;
    }
    // What the server of a TLS line agreed to for connections like this one,
    // if the request is to go before the handshake.
    let agreed = (!backend.servers[server].settings.quic)
        .then(|| {
            let attempt = tls.as_mut()?;
            server::tls::allow_early(stream, server, &key, attempt)
        })
        .flatten();
    // Without `http-reuse` a connection is the session's own from the start.
    let private = backend.persistence.reuse == Reuse::Never;
    let lease = Lease::new(&shared, place, key, private);
    let header = !proxy_header.is_empty();
    let options = connect_options(stream, server, source.and_then(|s| s.0), true, header);
    // C closes a connection nobody keeps at once; here its task does, which
    // gets its turn before another may need the same source port.
    if options.source.as_ref().is_some_and(|s| {
        s.port != 0 || s.port_range.is_some() || s.transparent.is_some_and(|(_, a)| a.port() != 0)
    }) {
        tokio::task::yield_now().await;
    }
    if backend.servers[server].settings.quic {
        return connected_over_quic(stream, client, lease, tls, &options).await;
    }
    // HTTP/2 which `proto` asks for, with nothing to agree on first, can be
    // shared from here on.
    let server_line = &backend.servers[server];
    let ssl = &server_line.settings.ssl;
    // `set server ... ssl` may have switched it.
    let tls_on = state.servers[server].use_ssl() == 1;
    let fcgi = server_line.settings.mux.is_some_and(|m| m.name == "fcgi");
    let fixed = (fcgi || server_line.settings.mux.is_some_and(|m| m.name == "h2"))
        && !(tls_on && ssl.alpn.is_some())
        && !(!fcgi && stream.websocket && server_line.settings.websocket == Websocket::H1);
    let max_reuse = server_line.settings.max_reuse;
    let (mut pending, mut single) = (None, None);
    // FastCGI sends nothing before it is connected: what fails until then is
    // a connection which failed.
    // With early data C installs HTTP/2 before the connection is made, and
    // counts it as made.
    let early_h2 = tls.as_ref().is_some_and(|tls| tls.early.is_some())
        && server_line
            .settings
            .mux
            .map_or_else(|| agreed.as_deref() == Some(b"h2"), |mux| mux.name == "h2")
        && !(stream.websocket && server_line.settings.websocket == Websocket::H1);
    if fixed && !tls_on && !fcgi || early_h2 {
        // Without TLS C has no connect stage for it: the request is taken at
        // once, and what becomes of the connection is learnt as of the
        // response.
        stream.count_connection(false);
        let connecting = hap_net::connect(&lease.key.address, lease.key.port, &options);
        let connecting = match connecting {
            Ok(connecting) => connecting,
            Err(error) => {
                drop(lease);
                server::connect::report(&shared, backend, error);
                return connect_failed(stream, client, server::Failure::Unreached).await;
            }
        };
        let server_address = match lease.key.address {
            Address::V4(ip) => LogAddress::Ip((ip, lease.key.port).into()),
            Address::V6(ip) => LogAddress::Ip((ip, lease.key.port).into()),
            _ => LogAddress::Unix,
        };
        stream.record.server_address = Some(server_address);
        if let Ok(local) = connecting.local_address() {
            stream.record.source_address =
                Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
        }
        if let Some(taken) = source {
            stream.record.source_address = Some(taken.logged());
        }
        stream.server_established();
        let mut lease = lease;
        lease.log_addresses = (stream.record.source_address, stream.record.server_address);
        let (mut first, mut setup, mut data, mut late) = (proxy_header, None, None, None);
        if let Some(tls) = tls.filter(|_| early_h2) {
            data = tls.data_of(None, true).map(Arc::new);
            late = tls.early.clone();
            lease.tls = data.clone();
            lease.late = late.clone();
            // The handshake sends the header itself.
            first = Vec::new();
            setup = Some(tls.behind_connect(stream.timeouts.connect()));
        }
        let attached = mux::start_connecting(&shared, lease, max_reuse, connecting, first, setup)
            .and_then(|connection| Some((connection.attach(thread)?, connection)));
        let Some((handle, connection)) = attached else {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        };
        list(stream, &connection, false);
        stream.server_conn = Some(server::ServerConn {
            glitches: None,
            mux: server::ServerMux::None,
            probe: None,
            tls: data,
            error: Some(ErrorCode::None),
            late,
        });
        stream.observe(Observed::Connected);
        return Connected::To(Upstream::Multiplexed(Box::new(handle)), false);
    }
    if fixed {
        let attached = mux::Pending::new(fcgi, &shared, lease, max_reuse).and_then(|made| {
            let connection = made.server()?;
            let handle = connection.attach(thread)?;
            list(stream, connection, false);
            Some((made, handle))
        });
        let Some((made, handle)) = attached else {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        };
        pending = Some((made, handle));
    } else {
        single = Some(lease);
    }
    stream.count_connection(false);
    let began = tokio::time::Instant::now();
    // A client's time which has run out before the server is connected
    // (`set-timeout client` with what becomes no time at all): the connection
    // is begun and given up.
    let expired = stream.timeouts.client() == Some(Duration::ZERO) && !client.split().0.complete();
    let mut opening = server::Opening::new(tls);
    opening.http = true;
    // What a buffer cannot take is not read, and the close behind it not met.
    let room = shared
        .message_capacity()
        .saturating_sub(max_rewrite(&shared));
    opening.leaving_seen = client.split().0.body_size() <= room as u64;
    // C installs HTTP/1 on a connection before it is made, unless a handshake
    // has to say what it speaks. The request is then forwarded towards it.
    let speaks_h1 = !fcgi && !fixed && !(tls_on && ssl.alpn.is_some());
    let attached = speaks_h1 && forwards_early(&shared);
    let idle = Cell::new(false);
    let (limit, used) = (stream.timeouts.client(), stream.request.used());
    let opened = {
        let (mut request, _) = client.split();
        server::open(
            &settings,
            stream.client.destination,
            &options,
            &mut stream.record,
            &mut opening,
            stream.timeouts.connect(),
            // abortonclose, which HTTP has unless told otherwise
            async {
                if !expired {
                    idle.set(request.gone_or_idle(limit, used, attached).await);
                }
            },
        )
        .await
    };
    if let Some(taken) = source {
        stream.record.source_address = Some(taken.logged());
    }
    if expired && matches!(opened, Ok(_) | Err(server::Failure::Aborted))
        || idle.get() && matches!(opened, Err(server::Failure::Aborted))
    {
        stream.end(b"cC");
        stream.status = 400;
        if idle.get() {
            stream.both(|c| c.client_aborts += 1);
            count_arrived(stream, client).await;
        }
        return Connected::Ended(refuse(stream, client, 400).await);
    }
    stream.server_conn = opening.connection(opened.as_ref().ok());
    let tls_data = stream.server_conn.as_ref().and_then(|c| c.tls.clone());
    let late = stream.server_conn.as_ref().and_then(|c| c.late.clone());
    let mut transport = match opened {
        Ok(transport) => {
            stream.server_fd = Some(transport.as_raw_fd());
            transport
        }
        Err(failure) => {
            if let Some(error) = opening.unmade {
                server::connect::report(&shared, backend, error);
            }
            // C installs HTTP/1 on a connection before it is made, unless a
            // handshake has to say what it speaks.
            if speaks_h1 && !matches!(failure, server::Failure::Unreached) {
                let counted = &shared.states[stream.backend].h1_back;
                drop(H1Connection::new(counted));
                drop(H1Stream::new(counted));
            }
            drop((pending, single));
            return connect_failed(stream, client, failure).await;
        }
    };
    let qmux = crate::quic::backend::speaks_qmux(backend, server_line, &transport);
    if !qmux {
        stream.server_established();
    }
    if opening.tls.is_none() && !proxy_header.is_empty() {
        let limit = stream.timeouts.connect();
        if write_all(&mut transport, &proxy_header, limit)
            .await
            .is_err()
        {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        }
    }
    if qmux && let Some(lease) = single.take() {
        let limit = stream.timeouts.connect();
        let limit = limit.map(|limit| limit.saturating_sub(began.elapsed()));
        return connected_over_qmux(stream, client, lease, transport, limit).await;
    }
    let addresses = (stream.record.source_address, stream.record.server_address);
    let probe = transport.probe();
    let learn = |lease: &mut Lease| {
        lease.probe = Some(probe);
        lease.tls = tls_data;
        lease.late = late;
        lease.log_addresses = addresses;
    };
    stream.observe(Observed::Connected);
    if let Some((made, handle)) = pending {
        if made.established(transport, learn).is_none() {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        }
        return opened_stream(stream, client, handle).await;
    }
    let Some(mut lease) = single else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    let agreed = agreed.as_deref();
    if !fcgi && !server::speaks_h2(backend, server_line, stream.websocket, &transport, agreed) {
        learn(&mut lease);
        let counted = &shared.states[stream.backend].h1_back;
        transport.set_meter(Some(H1Connection::new(counted)));
        let upstream = Upstream::Single(Box::new(transport), Box::new(lease));
        return Connected::To(upstream, false);
    }
    // With ALPN the protocol is only known now, and C's lists differ then.
    let made = mux::Pending::new(fcgi, &shared, lease, max_reuse);
    let connection = made.and_then(|made| made.established(transport, learn));
    let attached = connection.and_then(|c| Some((c.attach(thread)?, c)));
    let Some((handle, connection)) = attached else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    // With early data the multiplexer is there before the handshake.
    let negotiated = tls_on && ssl.alpn.is_some() && agreed.is_none();
    list(stream, &connection, negotiated);
    opened_stream(stream, client, handle).await
}

/// A stream of a connection which was just made. Over FastCGI with
/// `option get-values` the request waits for what the application says first,
/// and to C the connection is not there until then.
async fn opened_stream<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    handle: Handle,
) -> Connected {
    if let Handle::Fcgi(request) = &handle {
        let limit = stream
            .timeouts
            .server(&stream.shared.proxies[stream.backend].timeouts);
        let wait = async {
            match limit {
                Some(limit) => timeout(limit, request.answered()).await.ok(),
                None => Some(request.answered().await),
            }
        };
        let answered = {
            let (mut peer, _) = client.split();
            tokio::select! {
                answered = wait => answered,
                () = peer.gone(None) => Some(true),
            }
        };
        match answered {
            Some(true) => {}
            Some(false) => {
                drop(handle);
                return connect_failed(stream, client, server::Failure::Refused).await;
            }
            None => {
                drop(handle);
                stream.end(b"sH");
                return Connected::Ended(answer(stream, client, Local::Error(504)).await);
            }
        }
    }
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// A new connection to a server over QUIC. As with ALPN over TCP, what it
/// speaks is known once the handshake is done, and others find it then.
async fn connected_over_quic<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    lease: Lease,
    tls: Option<server::tls::Attempt>,
    options: &ConnectOptions,
) -> Connected {
    let shared = stream.shared.clone();
    let place = lease.place;
    let thread = stream.session.thread;
    let server_address = match lease.key.address {
        Address::V4(ip) => Some((ip, lease.key.port).into()),
        Address::V6(ip) => Some((ip, lease.key.port).into()),
        _ => None,
    };
    stream.record.server_address = Some(server_address.map_or(LogAddress::Unix, LogAddress::Ip));
    stream.count_connection(false);
    let expired = stream.timeouts.client() == Some(Duration::ZERO) && !client.split().0.complete();
    let limit = stream.timeouts.connect();
    // `set server ... ssl off`, and no address of the internet.
    let (Some(mut tls), Some(peer)) = (tls, server_address) else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    let made = {
        let (mut request, _) = client.split();
        let dial = crate::quic::backend::Dial {
            shared: &shared,
            place,
            peer,
            options,
        };
        let attempt = async {
            let attempt = crate::quic::backend::connect(dial, &mut tls);
            match limit {
                Some(limit) => timeout(limit, attempt)
                    .await
                    .unwrap_or_else(|_| Err(server::Failure::Timeout.into())),
                None => attempt.await,
            }
        };
        tokio::select! {
            biased;
            made = attempt => made,
            // abortonclose, which HTTP has unless told otherwise
            () = async {
                if !expired {
                    request.gone(None).await;
                } else {
                    std::future::pending().await
                }
            } => Err(server::Failure::Aborted.into()),
        }
    };
    if expired && !matches!(&made, Err(e) if !matches!(e.failure, server::Failure::Aborted)) {
        stream.end(b"cC");
        stream.status = 400;
        return Connected::Ended(refuse(stream, client, 400).await);
    }
    let (made, error) = match made {
        Ok(made) => (Some(made), ErrorCode::None),
        Err(refused) => {
            stream.server_conn = Some(server::ServerConn {
                glitches: None,
                mux: server::ServerMux::None,
                probe: None,
                tls: tls.data_of(None, true).map(Arc::new),
                error: Some(refused.error),
                late: None,
            });
            return connect_failed(stream, client, refused.failure).await;
        }
    };
    let Some(made) = made else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    let data = tls.data_of(made.tls(), false).map(Arc::new);
    stream.record.source_address = made.local_address().map(LogAddress::Ip);
    stream.server_established();
    stream.server_conn = Some(server::ServerConn {
        glitches: None,
        mux: server::ServerMux::None,
        probe: None,
        tls: data.clone(),
        error: Some(error),
        late: None,
    });
    stream.observe(Observed::Connected);
    let mut lease = lease;
    lease.tls = data;
    lease.log_addresses = (stream.record.source_address, stream.record.server_address);
    // Its task stays on this thread.
    lease.bound = true;
    let connection = made.launch(&shared, lease);
    let attached = connection.and_then(|c| Some((c.attach(thread)?, c)));
    let Some((handle, connection)) = attached else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    list(stream, &connection, true);
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// The greetings of QMux on a connection to a server, which are part of the
/// attempt. The server is found by others once they are over.
async fn connected_over_qmux<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    mut lease: Lease,
    mut transport: Transport,
    limit: Option<Duration>,
) -> Connected {
    let shared = stream.shared.clone();
    let thread = stream.session.thread;
    let probe = transport.probe();
    let made = {
        let (mut request, _) = client.split();
        let attempt = async {
            let attempt = crate::quic::backend::connect_qmux(&shared, lease.place, transport);
            match limit {
                Some(limit) => timeout(limit, attempt)
                    .await
                    .unwrap_or(Err(server::Failure::Timeout)),
                None => attempt.await,
            }
        };
        tokio::select! {
            biased;
            made = attempt => made,
            // abortonclose, which HTTP has unless told otherwise
            () = request.gone(None) => Err(server::Failure::Aborted),
        }
    };
    let made = match made {
        Ok(made) => made,
        Err(failure) => {
            if let Some(connection) = &mut stream.server_conn {
                connection.error = Some(ErrorCode::Qmux);
            }
            return connect_failed(stream, client, failure).await;
        }
    };
    stream.server_established();
    stream.observe(Observed::Connected);
    // C's mux cannot be had for a server which allows no stream, and the
    // stream is left waiting for its response.
    if made.takes_no_stream() {
        let timeouts = &stream.shared.proxies[stream.backend].timeouts;
        let limit = stream.timeouts.server(timeouts);
        let gone = {
            let (mut request, _) = client.split();
            tokio::select! {
                () = async {
                    match limit {
                        Some(limit) => sleep(limit).await,
                        None => std::future::pending().await,
                    }
                } => false,
                () = request.gone(None) => true,
            }
        };
        if gone {
            stream.end(b"CH");
            return Connected::Ended(Outcome::Close);
        }
        stream.end(b"sH");
        return Connected::Ended(answer(stream, client, Local::Error(504)).await);
    }
    lease.probe = Some(probe);
    lease.tls = stream.server_conn.as_ref().and_then(|c| c.tls.clone());
    lease.log_addresses = (stream.record.source_address, stream.record.server_address);
    // Its task stays on this thread.
    lease.bound = true;
    let connection = made.launch(&shared, lease);
    let Some(handle) = connection.attach(thread) else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    list(stream, &connection, true);
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// Whether a request asks for a WebSocket.
fn is_websocket(request: &Message) -> bool {
    let upgrade = request
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::CONN_UPG));
    upgrade
        && request
            .find_header(b"upgrade", None, false)
            .is_some_and(|at| request.header_value(&at).eq_ignore_ascii_case(b"websocket"))
}

/// Says who finds a new connection besides the stream which made it;
/// `negotiated` if its protocol was agreed by ALPN.
fn list(stream: &mut Stream<'_>, connection: &Rc<mux::Server>, negotiated: bool) {
    let proxy = &stream.shared.proxies[stream.backend];
    let private = connection.private();
    match proxy.persistence.reuse {
        Reuse::Always if !private => connection.make_available(),
        Reuse::Safe if !negotiated => connection.give_to(&stream.session.private),
        _ if private => connection.give_to(&stream.session.private),
        _ => {}
    }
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
                let (limit, used) = (stream.timeouts.client(), stream.request.used());
                let idle = {
                    let (mut request, _) = client.split();
                    tokio::select! {
                        () = sleep(delay) => return Connected::Again(choose),
                        idle = request.gone_or_idle(limit, used, false) => idle,
                    }
                };
                if idle {
                    stream.end(b"cC");
                    stream.both(|c| c.client_aborts += 1);
                    return Connected::Ended(abandon(stream, client).await);
                }
                server::Failure::Aborted
            }
        }
    };
    // A CONNECT ends with its head, so a client which leaves it is seen among
    // what would go through the tunnel (`http_request_forward_body`).
    let connect = stream
        .request
        .request_line()
        .is_some_and(|line| line.method == Method::Connect);
    let termination = match failure {
        server::Failure::Timeout => b"sC",
        server::Failure::Refused | server::Failure::Unreached | server::Failure::WrongName => b"SC",
        server::Failure::Aborted if connect => b"CD",
        server::Failure::Aborted => b"CC",
    };
    stream.end(termination);
    count_arrived(stream, client).await;
    Connected::Ended(if failure == server::Failure::Aborted {
        Outcome::Close
    } else if failure == server::Failure::Timeout && !stream.first {
        // A request which may be sent again is not answered for a server
        // which was too slow to reach (`TX_NOT_FIRST`), and to C that is
        // every stream of HTTP/2.
        stream.status = 503;
        client.split().1.failed();
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// Whether a request's body is passed to a server's connection without the
/// stream looking at it, as far as the settings go.
fn forwards_early(shared: &Shared) -> bool {
    let global = &shared.global;
    global.tune.fast_forward
        && global.tune.zero_copy_forwarding
        && global.no_effect.h1_zero_copy_recv
        && global.no_effect.h1_zero_copy_send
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

/// Takes into `message` what has arrived of the request's body, without
/// waiting, leaving `rewrite` bytes of it free. A fault in the body is met
/// again by whoever waits for the rest.
async fn receive_arrived<C: Client>(client: &mut C, message: &mut Message, rewrite: usize) {
    let (mut request, _) = client.split();
    if request.complete() {
        return;
    }
    request.keep_free(rewrite);
    tokio::select! {
        biased;
        _ = request.receive(message, None) => {}
        () = std::future::ready(()) => {}
    }
}

/// Takes in all of the request which has arrived and fits a whole buffer.
async fn receive_all_arrived<C: Client>(client: &mut C, message: &mut Message) {
    loop {
        let had = message.used();
        let (mut request, _) = client.split();
        let left = request.fill_for_application();
        // C's buffer is filled up only if what is left of the body, or of
        // the chunk, goes into it.
        let room = message.capacity().saturating_sub(had + APPLICATION_KEEPS);
        if left > room as u64 {
            return;
        }
        drop(request);
        receive_arrived(client, message, APPLICATION_KEEPS).await;
        if message.used() == had {
            return;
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

/// Answers a request which has failed with the error of `status`, after which the connection closes, once
/// what is left of the request has come or been given up.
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
        let drains = client.drains();
        let (request, mut response) = client.split();
        stream.sent.res_out += log::payload(&message);
        if response.send(&mut message, 0, timeout).await.is_ok() {
            stream.unread = drains && !request.complete();
        }
    }
    Outcome::Close
}

/// Whether the client is by now seen to have closed, without waiting for it. A
/// connection whose stream ended only once that was known keeps nothing, whatever
/// came behind the request (`h1s_must_shut_conn`, `H1C_F_EOS`).
pub(super) async fn client_has_left(client: &mut impl Client) -> bool {
    let (mut request, _) = client.split();
    tokio::select! {
        biased;
        () = request.gone(None) => true,
        () = std::future::ready(()) => false,
    }
}

/// Forwards the request, then watches the client until the response is over.
async fn send_request(
    (shared, backend, filters, stream): (
        &Shared,
        usize,
        &Option<Filters>,
        &RefCell<&mut Stream<'_>>,
    ),
    client: &mut impl Request,
    mut server: Sink<'_>,
    progress: &Progress,
    client_timeout: Option<Duration>,
) -> Result<(), UploadError> {
    let mut server_reads = true;
    let mut first_chunk = progress.body_follows_head;
    if matches!(&server, Sink::H2 { stream, .. } if matches!(**stream, server::handle::Handle::Fcgi(_)))
    {
        let _ = client.fill_for_application();
    }
    match &mut server {
        Sink::H1 {
            server,
            head,
            writer,
            ..
        } => {
            forward_to(server, head, progress, &mut server_reads).await?;
            progress.server_failed.set(!server_reads);
            progress.request_sent.set(writer.is_done());
            *head = Vec::new();
        }
        Sink::H2 {
            stream,
            first,
            name,
            max_headers,
            drop_trailers,
        } => {
            let name = name.as_ref().map(|(n, v)| (&n[..], &v[..]));
            let mut result = stream
                .send_head(first, name, *max_headers, progress.server_timeout.get())
                .await;
            if result.is_ok() {
                result = stream
                    .send_body(
                        first,
                        *drop_trailers,
                        *max_headers,
                        progress.server_timeout.get(),
                    )
                    .await;
            }
            server_reads = written(result)?;
            progress.server_wrote();
            if let server::handle::Handle::Fcgi(request) = &**stream {
                match request.refusal() {
                    Some(crate::fcgi::Refusal::NotWhole) => return Err(UploadError::NotWhole),
                    Some(crate::fcgi::Refusal::Params) => {
                        return Err(UploadError::Unwritable { short: false });
                    }
                    Some(crate::fcgi::Refusal::Gone) | None => {}
                }
            }
        }
    }
    let mut message = Message::new(shared.message_capacity());
    let mut out = Vec::new();
    let filtered = filters
        .as_ref()
        .filter(|f| f.filters_data(Direction::Request));
    // As much as a buffer takes may be held back by the filters.
    let limit = shared.message_capacity() - max_rewrite(shared).min(shared.message_capacity());
    // What the filters held back before the server was connected goes first.
    let mut due =
        filtered.is_some_and(|f| !f.take_looked_again() && !f.sent_end(Direction::Request));
    let tune = &shared.global.tune;
    let (size, filled) = (
        tune.bufsize as usize,
        shared.message_capacity() - max_rewrite(shared).min(shared.message_capacity()),
    );
    let mut lane = {
        let stream = stream.borrow();
        let proxies = (
            &shared.proxies[stream.session.frontend],
            &shared.proxies[backend],
        );
        Lane::new(
            shared
                .splicing
                .when(proxies.0, proxies.1, Direction::Request, true),
        )
    };
    loop {
        if std::mem::take(&mut due) {
            let more = match filtered {
                Some(_) => 0,
                None => client.announced(),
            };
            loop {
                let mut given = match filtered {
                    Some(filters) => {
                        let mut taken = std::mem::replace(&mut message, Message::new(0));
                        let given = if filters.scripted() {
                            let mut stream = stream.borrow_mut();
                            let stream: &mut Stream<'_> = &mut stream;
                            filters.payload(Direction::Request, &mut taken, Some(stream), false)
                        } else {
                            filters.payload(Direction::Request, &mut taken, None, false)
                        };
                        message = Message::new(shared.message_capacity());
                        let given = given.map_err(UploadError::Filter)?;
                        given.map(|given| filters.pace(Direction::Request, given))
                    }
                    None => None,
                };
                // What has gone out makes room: the filters are asked again.
                let again = filtered.is_some_and(|f| {
                    f.moved(Direction::Request) && !f.sent_end(Direction::Request)
                });
                let body = given.as_mut().unwrap_or(&mut message);
                // Whether these bytes came after the response was through. What
                // came with the head goes out with it in the reference.
                let through = !std::mem::take(&mut first_chunk) && progress.response_done.get();
                match &mut server {
                    Sink::H1 {
                        server,
                        writer,
                        exchange,
                        ..
                    } => {
                        out.clear();
                        let torn = filtered.is_some_and(|f| f.torn(Direction::Request));
                        if torn {
                            // The room holds it: it is empty.
                            let _ = body.push(crate::filters::torn_trailers());
                        }
                        let written =
                            writer.write(exchange, body, more, shared.closes(backend), &mut out);
                        if writer.cut || written.is_err() {
                            progress.request_cut.set(true);
                        }
                        // What could be written before a fault still goes out.
                        forward_to(server, &out, progress, &mut server_reads).await?;
                        if !server_reads && !progress.response_done.get() {
                            progress.server_failed.set(true);
                        }
                        // With the response through, nothing else would end the stream.
                        if !server_reads && through {
                            progress.request_sent.set(writer.is_done());
                            return Err(UploadError::ServerGone);
                        }
                        if writer.is_done() {
                            progress.request_sent.set(true);
                        }
                        written.map_err(|error| UploadError::Unwritable {
                            short: error == WriteError::Short,
                        })?;
                        if torn {
                            return Err(UploadError::Unwritable { short: false });
                        }
                    }
                    Sink::H2 {
                        stream,
                        max_headers,
                        drop_trailers,
                        ..
                    } => {
                        if server_reads {
                            let some = !body.is_empty() || body.eom();
                            let result = stream
                                .send_body(
                                    body,
                                    *drop_trailers,
                                    *max_headers,
                                    progress.server_timeout.get(),
                                )
                                .await;
                            server_reads = written(result)?;
                            if some {
                                progress.server_wrote();
                            }
                        }
                        // What the server will not take is read all the same.
                        while body.pop_front().is_some() {}
                    }
                }
                if !again {
                    break;
                }
                yield_now().await;
            }
        }
        let complete = client.complete();
        if complete && filtered.is_none_or(|f| f.sent_end(Direction::Request)) {
            break;
        }
        let held = log::payload(&message);
        let wake = filtered.and_then(|f| f.wake(Direction::Request));
        let reads = !complete && filtered.is_none_or(|f| f.held(Direction::Request) + 32 < limit);
        let turn = async {
            match wake {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        if complete && !progress.request_held.replace(true) {
            progress.changed.notify_one();
        }
        // Where the body passes to an HTTP/1 server with nothing to look at it.
        let spliced = match &server {
            Sink::H1 {
                writer,
                exchange,
                splice,
                ..
            } if reads && filtered.is_none() && server_reads && lane.wants() => splice
                .zip(writer.body_room(exchange))
                .zip(client.splice_from())
                .map(|((to, room), (from, left))| (to, from, left.min(room))),
            _ => None,
        };
        if let Some(filters) = filtered {
            client.filtered(filters.held(Direction::Request));
        }
        let received = if let Some((to, from, count)) = spliced {
            let taken = take_request(shared, &from, count, client_timeout, progress).await;
            match taken {
                Ok(Taken::Data(pipe)) => {
                    let n = pipe.len();
                    client.pass_body(n as u64);
                    let Sink::H1 { writer, .. } = &mut server else {
                        unreachable!("only an HTTP/1 server is spliced to");
                    };
                    writer.pass_body(n as u64);
                    progress.received.set(progress.received.get() + n as u64);
                    lane.streamer.received(n, size, filled);
                    let through = progress.response_done.get();
                    let at = stream.borrow().session.frontend;
                    shared.states[at].front.lock().spliced[0] += n as u64;
                    shared.states[at].h1_front.received(n as u64);
                    give_server(shared, backend, pipe, to, progress, &mut server_reads).await?;
                    if !server_reads && !progress.response_done.get() {
                        progress.server_failed.set(true);
                    }
                    if let Sink::H1 { writer, .. } = &server
                        && writer.is_done()
                    {
                        progress.request_sent.set(true);
                    }
                    if !server_reads && through {
                        return Err(UploadError::ServerGone);
                    }
                    continue;
                }
                // Reading tells what has become of the client.
                Ok(Taken::NoPipe | Taken::Unsupported | Taken::Closed) => {
                    lane.give_up();
                    continue;
                }
                Ok(Taken::Failed(_)) => Err(RequestError::Reset),
                Err(error) => Err(error),
            }
        } else if reads {
            tokio::select! {
                biased;
                received = receive(client, &mut message, client_timeout, progress) => received,
                () = turn => Ok(()),
            }
        } else {
            // Only the filter's own time is left to wait for. Where `timeout server` does not end the stream,
            // or no longer can, the client's leaving does.
            // The response will not wake this side any more.
            let ends_alone = progress.response_done.get() || progress.response_stuck.get();
            // With the response through or stuck nothing else ends the stream, and the filters may have left
            // no room to read the client's end into.
            let left = async {
                match ends_alone {
                    true => client.gone_unread().await,
                    false => client.gone(None).await,
                }
            };
            tokio::select! {
                biased;
                () = turn => Ok(()),
                // The response can be through meanwhile, or stuck.
                () = progress.answered.notified(), if !ends_alone => Ok(()),
                () = left, if ends_alone || progress.server_timeout.get().is_none() => {
                    Err(RequestError::Closed)
                }
            }
        };
        progress.client_hardening.set(Some(client.hardening()));
        received?;
        let got = log::payload(&message).saturating_sub(held);
        progress.received.set(progress.received.get() + got);
        lane.streamer.received(client.take_read(), size, filled);
        due = true;
    }
    if let Some(filters) = filtered {
        loop {
            let step = {
                let mut stream = stream.borrow_mut();
                let stream: &mut Stream<'_> = &mut stream;
                filters.http_end(Direction::Request, stream)
            };
            match step.map_err(UploadError::Filter)? {
                Step::Done => break,
                Step::Wait => {
                    let wake = filters.wake(Direction::Request);
                    tokio::select! {
                        () = async {
                            match wake {
                                Some(at) => sleep_until(at).await,
                                None => std::future::pending().await,
                            }
                        } => {}
                        () = client.gone(None) => return Err(RequestError::Closed.into()),
                    }
                }
            }
        }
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

fn max_rewrite(shared: &Shared) -> usize {
    shared.global.tune.max_rewrite.max(0) as usize
}

/// Waits for what a filter of the response may be asked again for: the server's bytes or end, the request
/// being through, or its time. True if the server's time has run out.
async fn filter_wait(
    source: &mut Source<'_>,
    closed: &mut bool,
    progress: &Progress,
    wake: Option<Instant>,
    (reads, due): (bool, Option<Instant>),
    poke: Option<Rc<Notify>>,
) -> bool {
    let turn = async {
        match wake {
            Some(at) => sleep_until(at).await,
            None => std::future::pending().await,
        }
    };
    if reads {
        source.read_at_most(usize::MAX);
    }
    tokio::select! {
        read = source.fill_before(None, due), if reads => match read {
            Ok(_) => {}
            Err(ReadError::TimedOut) => return true,
            Err(_) => *closed = true,
        },
        () = progress.changed.notified() => {}
        () = turn => {}
        () = crate::filters::poked(poke) => {}
    }
    false
}

/// Whether a stream of HTTP/2 takes more after what `result` says.
fn written(result: Result<(), SendError>) -> Result<bool, UploadError> {
    match result {
        Ok(()) => Ok(true),
        Err(SendError::TimedOut) => Err(UploadError::ServerStalled),
        // The response side learns what has happened; a request which HTTP/2
        // cannot carry is a stream which failed.
        Err(SendError::Gone | SendError::Unwritable | SendError::Short) => Ok(false),
    }
}

/// Writes to the server within `timeout server`. One that stops reading may
/// still answer, so after an error nothing more is written.
async fn forward_to(
    server: &mut WriteHalf<Transport>,
    mut data: &[u8],
    progress: &Progress,
    reads: &mut bool,
) -> Result<(), UploadError> {
    // When the server last took something.
    let mut since = Instant::now();
    while *reads && !data.is_empty() {
        let limit = progress.server_timeout.get();
        let expired = async {
            match limit {
                Some(limit) => sleep_until(since + limit).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            written = server.write(data) => match written {
                Ok(0) | Err(_) => *reads = false,
                Ok(written) => {
                    data = &data[written..];
                    since = Instant::now();
                    progress.server_wrote();
                }
            },
            () = expired => return Err(UploadError::ServerStalled),
            () = progress.server_timeout_changed.notified() => {}
        }
    }
    Ok(())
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

/// [`receive`] of a part of the body which goes into a pipe.
async fn take_request(
    shared: &Shared,
    from: &SpliceHandle,
    count: u64,
    limit: Option<Duration>,
    progress: &Progress,
) -> Result<Taken, RequestError> {
    let Some(limit) = limit else {
        return Ok(shared.splicing.take(from, count).await);
    };
    let mut since = Instant::now();
    let taken = shared.splicing.take(from, count);
    tokio::pin!(taken);
    loop {
        tokio::select! {
            taken = &mut taken => return Ok(taken),
            () = sleep_until(since + limit) => match progress.client_took.get() {
                Some(took) if took > since => since = took,
                _ => return Err(RequestError::TimedOut),
            },
        }
    }
}

/// [`forward_to`] of what is in a pipe.
async fn give_server(
    shared: &Shared,
    backend: usize,
    pipe: hap_net::Pipe,
    server: &SpliceHandle,
    progress: &Progress,
    reads: &mut bool,
) -> Result<(), UploadError> {
    let sent = |n| {
        progress.server_wrote();
        shared.states[backend].back.lock().spliced[1] += n as u64;
        shared.states[backend].h1_back.sent(n as u64);
    };
    match splicing::give(pipe, server, || progress.server_timeout.get(), sent).await {
        Ok(()) => Ok(()),
        Err(Stuck::TimedOut) => Err(UploadError::ServerStalled),
        Err(Stuck::Failed) => {
            *reads = false;
            Ok(())
        }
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

/// What records, for `show errors`, what is wrong with the server's response.
fn errors_of_response(
    stream: &Stream<'_>,
    progress: &Progress,
    back: &Exchange,
) -> impl FnOnce(&Captured<'_>) -> Glitched + use<> {
    use show_errors::stream_flags as flag;
    let shared = stream.shared.clone();
    let (backend, frontend) = (stream.backend, stream.session.frontend);
    let server = stream.server;
    let source = stream.session.connection.source;
    let mut flags = progress.request_flags & !(flag::WANT_KAL | flag::WANT_CLO | flag::WANT_TUN);
    flags |= match back.want {
        Want::KeepAlive => flag::WANT_KAL,
        Want::Close => flag::WANT_CLO,
        Want::Tunnel => flag::WANT_TUN,
    };
    if stream.record.reused {
        flags |= flag::NOT_FIRST;
    }
    if progress.request_sent.get() {
        flags |= flag::EOM_SENT;
    }
    let counter = stream.server_conn.as_ref().and_then(|c| c.glitches.clone());
    let limit = GlitchLimit {
        threshold: shared.global.h1.be_glitches_threshold,
        max_idle: shared.global.tune.glitch_kill_max_idle,
    };
    move |captured: &Captured<'_>| {
        let mut verdict = Glitched::Tolerated;
        if let Some(counter) = &counter
            && captured.glitches != 0
        {
            let total = counter.fetch_add(captured.glitches, Ordering::Relaxed) + captured.glitches;
            verdict = limit.judge(total);
        }
        let in_body = captured.refused.is_some_and(|error| error.in_body);
        let flags = show_errors::response_flags(flags, captured.at.flags, in_body);
        shared
            .error_count
            .fetch_add(captured.overtaken, Ordering::Relaxed);
        let refused = captured
            .refused
            .filter(|error| !error.unmarked)
            .map_or(0, |_| flag::PARSING_ERROR);
        show_errors::capture(
            &shared,
            &show_errors::Report {
                response: true,
                proxy: backend,
                other: show_errors::Other::Proxy(frontend),
                server,
                source,
                data: captured.data,
                head: captured.head,
                at: captured.at,
                mux: captured.fcgi.map_or(
                    show_errors::Mux::H1 {
                        stream: flags | refused,
                    },
                    |(connection, stream)| show_errors::Mux::Fcgi { connection, stream },
                ),
            },
        );
        verdict
    }
}

// Every wait is `parked!`, which drops the borrow of the stream the request's side takes meanwhile.
#[allow(clippy::await_holding_refcell_ref)]
async fn receive_response<'r>(
    shared: &'r Shared,
    cell: &RefCell<&mut Stream<'_>>,
    source: &mut Source<'_>,
    back: &mut Exchange,
    client: &mut impl Response,
    (progress, mut facts): (&Progress, Facts),
) -> Result<(), ResponseError<'r>> {
    let mut guard = cell.borrow_mut();
    let mut stream: &mut Stream<'_> = &mut guard;
    let filters = stream.filters.clone();
    let backend = &shared.proxies[stream.backend];
    // The request's side borrows the stream while this one waits.
    macro_rules! parked {
        ($wait:expr) => {{
            drop(guard);
            let out = $wait;
            guard = cell.borrow_mut();
            stream = &mut guard;
            out
        }};
    }
    let mut started = false;
    let mut filtered_head = false;
    let mut server_timeout = stream.timeouts.server(&backend.timeouts);
    let mut client_timeout = stream.timeouts.client();
    let mut closed = false;
    // Something of the body went on: the filters are asked again before more is parsed.
    let mut made_room = false;
    let mut reads_on = false;
    // The next round is for a rest only: the filters are not called if it gives nothing.
    let mut rest_only = false;
    let mut head_done = false;
    let mut counted = false;
    let mut rules = ResponseRules::default();
    // Whether what a waiting function waits for has happened, and whether it was the server's time running
    // out.
    let mut woken = false;
    let (mut inspected, mut processed) = (false, false);
    let mut late = false;
    let mut content = ResponseContent::new(backend);
    let mut lane = Lane::new(shared.splicing.when(
        &shared.proxies[stream.session.frontend],
        backend,
        Direction::Response,
        true,
    ));
    let size = shared.global.tune.bufsize as usize;
    let filled = size.saturating_sub(shared.global.tune.max_rewrite.max(0) as usize);
    let max_rewrite = shared.global.tune.max_rewrite.max(0) as usize;
    if !content.done() {
        stream.enter_response_scope();
        // The request goes out before the rules look at the server.
        parked!(yield_now().await);
    }
    loop {
        if let Some(filters) = &filters
            && !started
        {
            // The request's variables are gone once a server is looked for.
            stream.enter_response_scope();
            match filters.start(Which::Response, stream) {
                Ok(Step::Done) => {
                    started = true;
                    // The first of the two which the response has to go through.
                    filters.before(ana::RES_INSPECT);
                    if !filters.pending(ana::RES_INSPECT) {
                        filters.before(ana::RES_WAIT_HTTP);
                    }
                }
                Ok(Step::Wait) => {
                    let wake = filters.wake(Direction::Response);
                    let reads = !closed && source.buffered() < shared.head_read_limit();
                    let late = parked!(
                        filter_wait(
                            source,
                            &mut closed,
                            progress,
                            wake,
                            (reads, progress.server_due(server_timeout)),
                            Some(filters.poke())
                        )
                        .await
                    );
                    if late {
                        return Err(ResponseError::ServerTimeout);
                    }
                    continue;
                }
                Err(failed) => return Err(ResponseError::Filter(failed, Stage::Start)),
            }
        }
        // What the filters do before the content rules, and before the
        // `http-response` rules.
        let due = match &filters {
            Some(_) if !inspected => Some(ana::RES_INSPECT),
            Some(_) if head_done && content.done() && !processed && !rules.done => {
                Some(ana::RES_HTTP_PROCESS)
            }
            _ => None,
        };
        if let (Some(filters), Some(bit)) = (&filters, due) {
            match filters.pre_analyze(bit, stream) {
                Ok(Step::Done) if bit == ana::RES_INSPECT => inspected = true,
                Ok(Step::Done) => {
                    processed = true;
                    progress.filter_holds_head.set(false);
                }
                Ok(Step::Wait) => {
                    progress.filter_holds_head.set(bit == ana::RES_HTTP_PROCESS);
                    let wake = filters.wake(Direction::Response);
                    // Nothing is read for a filter which waits.
                    parked!(
                        filter_wait(
                            source,
                            &mut closed,
                            progress,
                            wake,
                            (false, None),
                            Some(filters.poke()),
                        )
                        .await
                    );
                    continue;
                }
                Err(failed) => return Err(ResponseError::Filter(failed, Stage::Start)),
            }
        }
        // Past the head, C passes the body from the server's socket into the
        // multiplexer of the client, whole buffers at a time.
        let forwarded = head_done
            && !source.is_application()
            && rules.done
            && filters
                .as_ref()
                .is_none_or(|f| !f.filters_data(Direction::Response))
            && stream.response.is_empty()
            && client.multiplexed()
            && !closed
            && !source.is_done();
        if forwarded && !source.top_up(stream.response.free_data()).await {
            closed = true;
        }
        // Behind a rest which filters have left no room for, C reads on before it parses.
        // Where room has just been made, C reads on behind the rest before it parses it. The server's end is
        // only taken once the rest is parsed.
        if std::mem::take(&mut reads_on) && !closed && !source.is_done() {
            source.top_up(shared.global.tune.bufsize as usize).await;
        }
        let held_back = filters.as_ref().map_or(0, |f| f.held(Direction::Response));
        let used = stream.response.used() + held_back;
        let held = log::payload(&stream.response);
        source.set_held(held_back > 0);
        // Once a response of a FastCGI application is on its way nothing is
        // kept free for rules any more.
        let room = if source.is_application() && source.body_len() > 0 && used == 0 {
            (shared.message_capacity() + stream.response.grown()).saturating_sub(APPLICATION_KEEPS)
        } else if forwarded {
            stream.response.free_data()
        } else {
            (shared.payload_limit() + stream.response.grown()).saturating_sub(used)
        };
        let record = errors_of_response(stream, progress, back);
        let (before, was_done) = (stream.response.used(), source.is_done());
        // The filters are asked again for the room they have made before any more is taken in.
        let asks_again = std::mem::take(&mut made_room) && !closed && !source.is_done();
        reads_on = asks_again;
        let room = if asks_again { 0 } else { room };
        let parsed = source.parse(&mut stream.response, room, record);
        if stream.response.used() > before || source.is_done() && !was_done {
            progress.server_read();
        }
        // What refused a message is what the log is to name.
        stream.hardening[1] = Some(source.hardening_report());
        if parsed.is_err() && source.counts_refused() {
            stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
        }
        let parsed = parsed.map_err(|()| ResponseError::Invalid)?;
        stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
        stream.record.bytes_out += source.take_uncounted();
        stream.body_sizes[1] = source.body_len();
        if let Some(report) = progress.client_hardening.get() {
            stream.hardening[0] = Some(report);
        }
        if closed
            && parsed.consumed == 0
            && rules.waiting.is_none()
            && rules.lua.is_none()
            && !source.end_of_input(&mut stream.response)
        {
            return Err(ResponseError::ServerClosed);
        }
        while !head_done {
            let Some(line) = stream.response.status_line() else {
                break;
            };
            let (status, flags) = (line.status, line.flags);
            stream.until_close = !flags.has(LineFlags::XFER_LEN);
            // Statuses below 200 need HTTP/1.1 on both sides.
            if status < 200
                && !(flags.has(LineFlags::VER_11) && client.takes_interim())
                && !interim_accepted(backend, shared)
            {
                return Err(ResponseError::Invalid);
            }
            if status < 200 && (status == 100 || status >= 102) {
                if let Some(filters) = &filters {
                    filters.reset(Direction::Response);
                }
                let mut interim = Message::new(shared.message_capacity());
                while let Some(block) = stream.response.pop_front() {
                    let end = block == Block::EndOfHeaders;
                    interim.push(block).map_err(|_| ResponseError::Invalid)?;
                    if end {
                        break;
                    }
                }
                stream.observe(Observed::of_status(status));
                stream.count_answer(status);
                // One which came with a status to send the request again
                // for goes with that response.
                if stream.response.status_line().is_some_and(|next| {
                    progress
                        .retry_on
                        .is_some_and(|on| retried_status(on, next.status))
                        && stream.record.retries < stream.max_retries()
                }) {
                    continue;
                }
                if progress
                    .retry_on
                    .is_some_and(|on| on.contains(RetryOn::DISCONNECTED))
                    && stream.response.status_line().is_none()
                {
                    // Whether the close is there already, as far as one more
                    // look at the server tells.
                    parked!(yield_now().await);
                    if !closed && source.buffered() == 0 {
                        let read = parked!(source.fill_before(None, Some(Instant::now())).await);
                        closed = matches!(read, Err(ReadError::Closed | ReadError::Failed));
                    }
                    progress.closed_with_interim.set(closed);
                }
                stream.sent.res_out += log::payload(&interim);
                parked!(client.send(&mut interim, 0, client_timeout).await)?;
                progress.client_took.set(Some(Instant::now()));
                continue;
            }
            if status == 101 && !(progress.upgrade_asked && flags.has(LineFlags::CONN_UPG)) {
                return Err(ResponseError::Invalid);
            }
            // An HTTP/1 server may switch only once it has the whole request:
            // what follows would pass for the tunnel's (C: h1_process_demux).
            if status == 101
                && matches!(source, Source::H1 { .. })
                && !(progress.request_sent.get() || progress.request_done.get())
            {
                return Err(ResponseError::Invalid);
            }
            if progress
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
            stream.publish(None);
            debug::response(stream);
            stream.cache.response_status(status);
            back.server_response(status, source.flags(), shared.closes(stream.backend));
            stream.record.data = stream.elapsed();
            stream.enter_response_scope();
            if log::captures_headers(stream) {
                stream.captured.headers(
                    &shared.proxies[stream.session.frontend],
                    Direction::Response,
                    &stream.response,
                );
            }
            facts.status = status;
            if let Some(filters) = &filters {
                facts.body_size = source.body_len();
                filters
                    .response_received(&mut stream.response, facts)
                    .map_err(|failed| ResponseError::Filter(failed, Stage::Headers))?;
                filters.after(ana::RES_INSPECT);
                filters.passes(ana::RES_WAIT_HTTP);
                filters.passes(ana::RES_STORE_RULES);
                filters.before(ana::RES_HTTP_PROCESS);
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
                stream.server_cut |= !source.flags().has(MsgFlags::XFER_LEN);
                closed = true;
                back.want = Want::Close;
                progress.server_closed.set(true);
            }
        }
        // A response the content rules refuse is not one the server is
        // credited with.
        if head_done
            && content.done()
            && !stream.abandoned[1]
            && !std::mem::replace(&mut counted, true)
            && let Some(status) = stream.record.server_status
        {
            stream.count_answer(status);
            stream.count_status(status);
            stick::response_rules(stream);
        }
        // `act.ABORT` of a content rule: no response rule looks at it.
        if stream.abandoned[1] && head_done && !rules.done {
            rules.done = true;
            log::response_read(stream);
        }
        // The head has just come, and filters have something to do before
        // its rules.
        if filters.is_some() && head_done && content.done() && !processed && !rules.done {
            continue;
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
            if closed && !source.is_done() && !source.end_of_input(&mut stream.response) {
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
            let result = phases::response_rules(shared, stream, &mut rules);
            if let Some(delay) = rules.pause.take() {
                parked!(sleep(delay).await);
                continue;
            }
            progress.script_waits.set(rules.lua.is_some());
            if progress.client_left.get().is_some() {
                return Err(ResponseError::Rule(Intercept::Abort(*b"CL")));
            }
            result.map_err(ResponseError::Rule)?;
            if late {
                return Err(ResponseError::Rule(Intercept::Abort(*b"sD")));
            }
            if rules.done {
                if !stream.abandoned[1]
                    && let Err(spoiled) = phases::response_cookies(stream)
                {
                    return Err(ResponseError::Rule(spoiled));
                }
                if !stream.abandoned[1] && !phases::after_response(stream) {
                    let failed = Intercept::Error(500, *b"PH");
                    return Err(ResponseError::Rule(failed));
                }
                if let Some(line) = stream.response.status_line() {
                    stream.status = line.status;
                }
                log::response_read(stream);
                // A rule has made an ordinary response one which switches
                // protocols: C closes the client's side without a word.
                if stream.status == 101 && stream.record.server_status != Some(101) {
                    return Err(ResponseError::Rule(Intercept::Abort(*b"--")));
                }
            }
        }
        // `set-timeout` of a response rule.
        server_timeout = stream.timeouts.server(&backend.timeouts);
        if progress.server_timeout.replace(server_timeout) != server_timeout {
            progress.server_timeout_changed.notify_one();
        }
        client_timeout = stream.timeouts.client();
        // Whether a filter of the response waits, and whether it has let something go.
        let mut filter_waits = false;
        let mut went = false;
        if head_done && content.done() && rules.done {
            // With the whole response read and the whole request passed on the
            // server's slot is free, however slow the client. A tunnel, of an
            // upgrade or of a `CONNECT` agreed to, is not read to its end.
            let tunnel = stream.status == 101
                || facts.method == Method::Connect && (200..300).contains(&stream.status);
            if source.is_done() && progress.request_done.get() && !tunnel {
                stream.release_server();
            }
            if let Some(filters) = &filters
                && !filtered_head
            {
                facts.body_size = source.body_len();
                filters.drops(ana::RES_FLT_XFER_DATA);
                if filters.pending(ana::RES_HTTP_PROCESS) {
                    filters.expects(ana::RES_FLT_HTTP_HDRS | ana::RES_HTTP_XFER_BODY);
                    filters.after(ana::RES_HTTP_PROCESS);
                }
                let had = stream.response.status_line().map(|line| line.status);
                match filters.headers(Direction::Response, facts, stream) {
                    Ok(Step::Done) => filtered_head = true,
                    Ok(Step::Wait) => filter_waits = true,
                    Err(failed) => return Err(ResponseError::Filter(failed, Stage::Headers)),
                }
                // One a filter has changed is the transaction's.
                // C: http_res_set_status
                let has = stream.response.status_line().map(|line| line.status);
                if let Some(status) = has.filter(|_| has != had) {
                    stream.status = status;
                }
            }
            if !filter_waits {
                let data_filters = filters
                    .as_ref()
                    .filter(|f| f.filters_data(Direction::Response));
                let mut filtered = None;
                let nothing_new = std::mem::take(&mut rest_only) && parsed.consumed == 0 && !closed;
                if let Some(filters) = data_filters
                    && !client.complete()
                    && !nothing_new
                {
                    let capacity = shared.message_capacity();
                    let mut taken = std::mem::replace(&mut stream.response, Message::new(0));
                    let given =
                        filters.payload(Direction::Response, &mut taken, Some(stream), closed);
                    stream.response = Message::new(capacity);
                    filtered = given
                        .map_err(|failed| ResponseError::Filter(failed, Stage::Body))?
                        .map(|given| filters.pace(Direction::Response, given));
                }
                let more = match data_filters {
                    Some(_) => 0,
                    None => source.announced(),
                };
                went = data_filters.is_some_and(|f| {
                    f.moved(Direction::Response) && !f.sent_end(Direction::Response)
                });
                let message = filtered.as_mut().unwrap_or(&mut stream.response);
                let torn = !client.multiplexed()
                    && data_filters.is_some_and(|f| f.torn(Direction::Response));
                if torn {
                    let _ = message.push(crate::filters::torn_trailers());
                }
                if data_filters.is_none() || !message.is_empty() || message.eom() {
                    progress.head_sent.set(true);
                    if progress.client_sent.get() {
                        client.early_data();
                    }
                    stream.sent.res_out += log::payload(message);
                    let multiplexed = client.multiplexed();
                    let done = source.is_done();
                    let mut message = std::mem::replace(message, Message::new(0));
                    let sent = parked!(client.send(&mut message, more, client_timeout).await);
                    if filtered.is_none() {
                        stream.response = message;
                    }
                    sent.map_err(|error| match error {
                        SendError::TimedOut => ResponseError::ClientTimeout(done),
                        SendError::Gone if done && multiplexed => ResponseError::ClientGoneLast,
                        error => error.into(),
                    })?;
                    progress.client_took.set(Some(Instant::now()));
                }
                if torn {
                    return Err(ResponseError::Unwritable);
                }
                if client.complete() {
                    if let Some(filters) = data_filters {
                        let step = filters.http_end(Direction::Response, stream);
                        match step.map_err(|failed| ResponseError::Filter(failed, Stage::Body))? {
                            Step::Done => {}
                            Step::Wait => filter_waits = true,
                        }
                    }
                    if !filter_waits {
                        if let Some(filters) = &filters {
                            filters.completed(Direction::Response);
                        }
                        return Ok(());
                    }
                } else if data_filters.is_some() {
                    filter_waits = true;
                }
            }
        }
        // What has gone out makes room, which wakes the filters.
        if went {
            made_room = true;
            parked!(yield_now().await);
            continue;
        }
        if let Some(filters) = filters.as_ref().filter(|_| filter_waits) {
            if (parsed.consumed != 0 || asks_again) && source.has_more() {
                rest_only = asks_again;
                continue;
            }
            let wake = filters.wake(Direction::Response);
            let limit = shared.message_capacity().saturating_sub(max_rewrite);
            let reads = !closed
                && !source.is_done()
                && stream.response.free_data() > max_rewrite
                && filters.held(Direction::Response) + 32 < limit;
            let timeout = server_timeout.filter(|_| progress.request_done.get());
            progress.response_stuck.set(!reads && wake.is_none());
            if progress.response_stuck.get() {
                progress.answered.notify_one();
            }
            let late = parked!(
                filter_wait(
                    source,
                    &mut closed,
                    progress,
                    wake,
                    (reads, progress.server_due(timeout)),
                    Some(filters.poke())
                )
                .await
            );
            if late {
                return Err(ResponseError::ServerTimeout);
            }
            continue;
        }
        if parsed.consumed != 0 && source.has_more()
            || held_back == 0 && stream.response.is_empty() && source.left_over()
        {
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
                    parked!(yield_now().await);
                    woken = true;
                    continue;
                }
                Wake::After(millis) => Some(Instant::now() + Duration::from_millis(millis)),
                Wake::Event | Wake::Sent => None,
            };
            let reads = !closed && !source.is_done() && stream.response.free_data() > max_rewrite;
            let due = progress.server_due(server_timeout.filter(|_| progress.request_done.get()));
            if reads {
                source.read_at_most(usize::MAX);
            }
            let timer = async {
                match until {
                    Some(until) => sleep_until(until).await,
                    None => std::future::pending().await,
                }
            };
            let signal = stream.lua_signal.clone();
            drop(guard);
            tokio::select! {
                () = crate::lua::signalled(signal) => woken = true,
                read = source.fill_before(None, due), if reads => match read {
                    Ok(_) => {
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
                () = crate::filters::poked(filters.as_ref().map(|f| f.poke())) => woken = true,
            }
            guard = cell.borrow_mut();
            stream = &mut guard;
            continue;
        }
        if closed {
            if source.end_of_input(&mut stream.response) {
                continue;
            }
            return Err(ResponseError::ServerClosed);
        }
        // The server's time runs once it has the whole request.
        let timeout =
            server_timeout.filter(|_| progress.request_done.get() || progress.request_held.get());
        let waiting = !progress.request_done.get();
        source.read_at_most(if head_done {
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
            .chain(progress.server_due(timeout))
            .min();
        // One which has expired before the wait (`set-timeout` with a value
        // past 31 bits) does not look for what may still come.
        let expired = timeout == Some(Duration::ZERO);
        // Where the body passes to an HTTP/1 client with nothing to look at it.
        let spliced = (head_done
            && rules.done
            && filters
                .as_ref()
                .is_none_or(|f| filtered_head && !f.filters_data(Direction::Response))
            && !expired
            && lane.wants()
            && stream.response.is_empty())
        .then(|| source.splice_from().zip(client.splice_to()))
        .flatten();
        let mut timed_out = false;
        if let Some(((from, left), (to, room))) = spliced {
            let count = left.min(room);
            let taken = parked!(tokio::select! {
                biased;
                taken = shared.splicing.take_before(&from, count, None, deadline) => Some(taken),
                () = progress.changed.notified(), if waiting => None,
            });
            match taken {
                None => continue,
                Some(Some(Taken::Data(pipe))) => {
                    progress.server_read();
                    let n = pipe.len();
                    source.pass_body(n as u64);
                    client.pass_body(n as u64);
                    stream.record.bytes_out += n as u64;
                    stream.sent.res_out += n as u64;
                    stream.body_sizes[1] = source.body_len();
                    lane.streamer.received(n, size, filled);
                    shared.states[stream.backend].back.lock().spliced[0] += n as u64;
                    shared.states[stream.backend].h1_back.received(n as u64);
                    let client_side = &shared.states[stream.session.frontend];
                    let sent = |n| {
                        client_side.front.lock().spliced[1] += n as u64;
                        client_side.h1_front.sent(n as u64);
                        progress.client_took.set(Some(Instant::now()));
                    };
                    let done = source.is_done();
                    let given = parked!(splicing::give(pipe, &to, || client_timeout, sent).await);
                    given.map_err(|stuck| match stuck {
                        Stuck::TimedOut => ResponseError::ClientTimeout(done),
                        Stuck::Failed => ResponseError::ClientGone,
                    })?;
                    continue;
                }
                // Reading tells what has become of the server.
                Some(Some(Taken::NoPipe | Taken::Unsupported | Taken::Closed)) => {
                    lane.give_up();
                    continue;
                }
                Some(Some(Taken::Failed(error))) => {
                    source.failed(&error);
                    return Err(ResponseError::ServerClosed);
                }
                Some(None) => timed_out = true,
            }
        }
        let signal = stream.lua_signal.clone().filter(|_| !content.done());
        let read = parked!(tokio::select! {
            biased;
            () = std::future::ready(()), if expired || timed_out => Some(Err(ReadError::TimedOut)),
            () = crate::lua::signalled(signal) => {
                content.rouse();
                None
            }
            read = source.fill_before(None, deadline) => Some(read),
            () = progress.changed.notified(), if waiting => None,
            () = crate::filters::poked(filters.as_ref().map(|f| f.poke())) => None,
        });
        match read {
            Some(Ok(n)) => {
                lane.streamer.received(n, size, filled);
            }
            None => {}
            Some(Err(ReadError::TimedOut))
                if content.expired() || content.wake().is_some_and(|at| at <= Instant::now()) => {}
            Some(Err(ReadError::TimedOut)) => match rules.waiting {
                Some(wait) if wait.no_fail => rules.waiting = None,
                Some(wait) => {
                    let own_time = wait.deadline.is_some_and(|at| at <= Instant::now());
                    stream.entities.gave_up(!own_time);
                    let late = Intercept::Error(504, *b"sH");
                    return Err(ResponseError::Rule(late));
                }
                None => return Err(ResponseError::ServerTimeout),
            },
            Some(Err(ReadError::Failed)) => return Err(ResponseError::ServerClosed),
            Some(Err(ReadError::Closed)) => {
                if !head_done {
                    // A head cut short is a bad one.
                    if source.has_more() {
                        return Err(ResponseError::Truncated);
                    }
                    return Err(ResponseError::ServerClosed);
                }
                closed = true;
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
