//! The analysers in order: the request up to the server connection, and what
//! the response rules say.
//! C: http_ana.c: http_wait_for_request, http_process_req_common,
//! http_process_tarpit, http_wait_for_msg_body, http_process_res_common,
//! http_eval_after_res_rules; stream.c: process_switching_rules

use crate::stream::rarely::{Rare, rarely};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::{sleep, sleep_until};
use hap_config::proxy::http_rules::{Action, HttpRule, Reply};
use hap_config::proxy::options::Flags;
use hap_config::proxy::server::Server;
use hap_config::proxy::stats::StatsPage;
use hap_config::proxy::{Balance, Caps, Mode, Proxy, Target};
use hap_http::h1::Violations;
use hap_http::message::{Block, LineFlags, Message, NameMatch};
use hap_http::method::Method;
use hap_sample::{Context, Direction, opt};
use hap_stick::Event;
use tokio::time::Instant;

use super::analyse;
use super::client::{Client, Request, RequestError, Response};
use super::debug;
use super::filtering;
use super::monitor;
use super::options;
use super::transfer::{self, Local};
use super::{Outcome, Stream};
use crate::Owner;
use crate::checks::Observed;
use crate::filters::buffers_requests;
use crate::filters::{self, analysers as ana};
use crate::h1::client_violations;
use crate::http_rules::{self, Phase, Position, Target as _, Verdict, Wait};
use crate::log;
use crate::lua::{Refusal, Wake};
use crate::persistence::stream::{self as persistence, Spoiled};
use crate::runtime::Shared;
use crate::server::millis;
use crate::services::stats;
use crate::stick;
use crate::tcp::content::{self, Decision};
use crate::tcp::handshake;
use hap_sample::Entity;

/// What stands for a timeout which is not set.
const FOREVER: Duration = Duration::from_secs(365 * 24 * 3600);

/// How processing ends other than by forwarding. The two bytes are the
/// termination state.
#[derive(Debug)]
pub(super) enum Intercept<'a> {
    /// The response of a `return` or `deny` rule.
    Reply(&'a Reply, [u8; 2]),
    /// A response a rule has made.
    Made(Box<Message>, [u8; 2]),
    /// A default error message.
    Error(u16, [u8; 2]),
    /// The response of a `tarpit` rule.
    Tarpit(&'a Reply),
    /// Nothing is sent.
    Abort([u8; 2]),
    /// `silent-drop`
    Drop(u8),
}

/// What a verdict that ends the rules of `phase` means.
fn intercept(verdict: Verdict<'_>, phase: Phase) -> Option<Intercept<'_>> {
    let state = if phase == Phase::Request { b'R' } else { b'H' };
    Some(match verdict {
        Verdict::Continue | Verdict::Stop | Verdict::Done | Verdict::Abandon | Verdict::Wait(_) => {
            return None;
        }
        Verdict::Forbid => Intercept::Error(403, [b'P', state]),
        Verdict::Answer(message) => Intercept::Made(message, [b'L', state]),
        Verdict::Quit => Intercept::Abort([b'L', state]),
        Verdict::Deny(reply) => Intercept::Reply(reply, [b'P', state]),
        Verdict::Tarpit(reply) => Intercept::Tarpit(reply),
        Verdict::Return(reply) => Intercept::Reply(reply, [b'L', state]),
        Verdict::Respond(message) => Intercept::Made(message, [b'L', state]),
        Verdict::Reject => Intercept::Abort([b'P', state]),
        Verdict::SilentDrop(ttl) => Intercept::Drop(ttl),
        Verdict::Invalid => Intercept::Error(400, [b'P', state]),
        Verdict::RewriteFailed => Intercept::Error(500, [b'P', state]),
        Verdict::Failed => Intercept::Error(500, [b'I', state]),
    })
}

// Not `async fn`, which would hold the arguments twice.
#[expect(clippy::manual_async_fn)]
pub(super) fn run<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> impl Future<Output = Outcome> {
    async move {
        let shared = stream.shared;
        match analyse_request(stream, client, shared).await {
            Ok(outcome) => outcome,
            Err(intercept) => answer(stream, client, intercept).await,
        }
    }
}

/// The phases of [`run`], which alone answers what one of them ends the request with: a future
/// which did so after each phase would hold a place for every `Intercept`.
#[expect(clippy::manual_async_fn)]
fn analyse_request<'s, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    shared: &'s Shared,
) -> impl Future<Output = Result<Outcome, Intercept<'s>>> {
    async move {
        let frontend = &shared.proxies[stream.session.frontend];

        // filters start (FE): filters
        {
            let (request, _) = client.split();
            stream.body_sizes[0] = request.body_size();
            stream.hardening[0] = Some(request.hardening());
        }
        filtering::start(stream, client).await?;
        if !stream.bad_head {
            debug::request(stream, &stream.request);
        }
        if !stream.upgraded {
            analyse::before(stream, ana::REQ_INSPECT_FE);
            filtering::pre_analyze(stream, client, ana::REQ_INSPECT_FE).await?;
            content_rules(stream, client, frontend, None).await?;
            analyse::after(stream, ana::REQ_INSPECT_FE);
        }
        stream.count_request();
        stream.analysed.set(true);
        stream.keep_request_line();
        analyse::before(stream, ana::REQ_WAIT_HTTP);
        wait_request(stream)?;
        if buffers_requests(frontend)
            && let Some(filters) = &stream.filters
        {
            filters.expects(ana::REQ_HTTP_BODY);
        }
        analyse::after(stream, ana::REQ_WAIT_HTTP);
        stream.cache = filters::cache::transaction(&stream.request);
        // A line of the step `request` comes before the captures.
        log::request_read(stream);
        if log::captures_headers(stream) {
            stream
                .captured
                .headers(frontend, Direction::Request, &stream.request);
        }
        // wait for the body: `option http-buffer-request` of the proxy the stream
        // is on, the frontend unless it was upgraded.
        analyse::before(stream, ana::REQ_HTTP_BODY);
        buffer_request(stream, client).await?;
        analyse::after(stream, ana::REQ_HTTP_BODY);
        if !stream.abandoned[0] {
            analyse::before(stream, ana::REQ_HTTP_PROCESS_FE);
            filtering::pre_analyze(stream, client, ana::REQ_HTTP_PROCESS_FE).await?;
            http_process(stream, client, frontend).await?;
            analyse::after(stream, ana::REQ_HTTP_PROCESS_FE);
        }
        // A service of the frontend's rules: no backend is chosen, and none counts the stream.
        if stream.service.is_some() {
            return Ok(service_ready(stream, client).await);
        }
        // `act.ABORT` alone: not even a backend is chosen.
        if stream.abandoned[0] {
            return Ok(forward_abandoned(stream, client).await);
        }
        analyse::before(stream, ana::REQ_SWITCHING_RULES);
        filtering::pre_analyze(stream, client, ana::REQ_SWITCHING_RULES).await?;
        if !stream.backend_chosen {
            switching(stream, frontend);
        }
        let backend = &shared.proxies[stream.backend];
        // A stream upgraded to HTTP cannot be given to a `mode tcp` proxy
        // (`stream_set_backend`).
        if backend.mode != Mode::Http {
            // C: `sw_failed`: the status is only for the log.
            stream.status = 500;
            stream.assign_backend_for_good();
            return Err(Intercept::Abort(*b"IR"));
        }
        stream.assign_backend();
        // A disabled one, which only `force-be-switch` chooses, has no rules and
        // no server.
        if backend.disabled {
            return Err(Intercept::Error(503, *b"SC"));
        }
        // filters start (BE): filters
        filtering::set_backend(stream, client).await?;
        persistence::rules(stream);
        if stream.backend != stream.session.frontend {
            // A backend which asks for it where the frontend did not gets the body
            // before its rules (`stream_set_backend`).
            if !stream.upgraded && !buffers_requests(frontend) {
                analyse::before(stream, ana::REQ_HTTP_BODY);
                buffer_request(stream, client).await?;
                analyse::after(stream, ana::REQ_HTTP_BODY);
            }
            analyse::before(stream, ana::REQ_INSPECT_BE);
            filtering::pre_analyze(stream, client, ana::REQ_INSPECT_BE).await?;
            content_rules(stream, client, backend, Some(frontend)).await?;
            analyse::after(stream, ana::REQ_INSPECT_BE);
            if !stream.abandoned[0] {
                analyse::before(stream, ana::REQ_HTTP_PROCESS_BE);
                filtering::pre_analyze(stream, client, ana::REQ_HTTP_PROCESS_BE).await?;
                stream.counters.count_backend_request(shared.clock);
                http_process(stream, client, backend).await?;
                analyse::after(stream, ana::REQ_HTTP_PROCESS_BE);
            }
        }
        if stream.service.is_some() {
            return Ok(service_ready(stream, client).await);
        }
        if stream.abandoned[0] {
            return Ok(transfer::run(stream, client).await);
        }
        // tarpit, `use-server`, cookies, RDP cookie, stickiness: their items
        analyse::before(stream, ana::REQ_SRV_RULES);
        persistence::use_server(stream);
        persistence::request_cookies(stream);
        analyse::after(stream, ana::REQ_SRV_RULES);
        stream.record.request = stream.elapsed();
        if !log::request_processed(stream) {
            return Err(Intercept::Error(500, *b"PR"));
        }
        acknowledge_body(stream, client);
        // A form's parameters may choose the server, so its body is waited for
        // (`AN_REQ_HTTP_BODY`).
        if matches!(backend.balance, Balance::UrlParam(_))
            && stream
                .request
                .request_line()
                .is_some_and(|line| line.method == Method::Post)
        {
            let wait = Wait::Body {
                time: backend.timeouts.http_request,
                at_least: 0,
                no_fail: false,
                large_buffer: false,
            };
            body_of_request(stream, client, wait).await?;
        }
        if options::add_addresses(stream).is_err() {
            stream.count_verdict(&Verdict::RewriteFailed, Phase::Request);
            return Err(Intercept::Error(500, *b"PR"));
        }
        analyse::forwarding(stream);
        analyse::passes(stream, ana::REQ_PRST_RDP_COOKIE);
        analyse::before(stream, ana::REQ_STICKING_RULES);
        stick::request_rules(stream);
        analyse::after(stream, ana::REQ_STICKING_RULES);
        filtering::headers(stream, client).await?;
        filtering::body(stream, client).await?;
        Ok(transfer::run(stream, client).await)
    }
}

/// The service takes over once the rules are done (`http_process_req_common`, `back_handle_st_req`).
fn service_ready<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
) -> Rare<'a, Outcome> {
    rarely(async move {
        if stream.backend == stream.session.frontend {
            stream.frontend(|c| c.intercepted += 1);
        }
        let timeout = stream.timeouts.client();
        if let Err(intercept) = expect_continue(stream, client, timeout).await {
            return answer(stream, client, intercept).await;
        }
        // Not an error: the response comes from the proxy.
        stream.end(b"LR");
        // No server is chosen for it.
        stream.persist.assigned = true;
        persistence::request_cookies(stream);
        stick::request_rules(stream);
        stream.count_service();
        stream.record.request = stream.elapsed();
        // A client which has left does not get as far as the service.
        if !stream.client_left {
            stream.record.queue = stream.record.request;
            stream.record.connect = stream.record.request;
        }
        if !log::request_processed(stream) {
            return answer(stream, client, Intercept::Error(500, *b"PR")).await;
        }
        if options::add_addresses(stream).is_err() {
            stream.count_verdict(&Verdict::RewriteFailed, Phase::Request);
            return answer(stream, client, Intercept::Error(500, *b"PR")).await;
        }
        acknowledge_body(stream, client);
        analyse::forwarding(stream);
        if let Err(intercept) = filtering::headers(stream, client).await {
            return answer(stream, client, intercept).await;
        }
        let Some(service) = stream.service.take() else {
            return Outcome::Close;
        };
        stream.publish_service(service.name());
        let outcome = super::service::run(stream, client, service).await;
        answered(stream);
        outcome
    })
}

pub(super) async fn answer<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    intercept: Intercept<'_>,
) -> Outcome {
    // A rule which answers in place of a server ends the request there; one
    // which drops it, or fails, does not (`request_ts`).
    if let Intercept::Reply(_, [_, b'R']) | Intercept::Made(_, [_, b'R']) = intercept {
        stream.record.request = stream.elapsed();
    }
    let (local, termination) = match intercept {
        Intercept::Reply(reply, termination) => (Local::Reply(reply), termination),
        Intercept::Made(message, termination) => (Local::Made(message), termination),
        Intercept::Error(status, termination) => (Local::Error(status), termination),
        Intercept::Tarpit(reply) => {
            // Not before the end of the wait: a stream which is shut down
            // meanwhile ends as any other.
            let held = rarely(tarpit(stream, client)).await;
            stream.end(b"PT");
            stream.record.queue = stream.elapsed();
            if !held {
                stream.status = 500;
                return Outcome::Close;
            }
            (Local::Reply(reply), *b"PT")
        }
        Intercept::Abort(termination) => {
            // A stream of HTTP/2 or HTTP/3 has what came with its head.
            if !client.drains() {
                transfer::count_arrived(stream, client).await;
            }
            stream.end(&termination);
            return Outcome::Close;
        }
        Intercept::Drop(ttl) => {
            stream.end(b"PR");
            // Muted now: the log tells what the close will find.
            let socket = stream.session.probe.as_ref();
            stream.ends.muted = socket.is_some_and(|probe| probe.repair(ttl));
            return Outcome::Drop(ttl);
        }
    };
    stream.end(&termination);
    let outcome = transfer::answer(stream, client, local).await;
    answered(stream);
    outcome
}

/// An answer which the proxy has made itself is an exchange as one which a server has made: beside bulk
/// transfers it is what waits for their turns ([`crate::h1::exchange_passed`]).
fn answered(stream: &Stream<'_>) {
    crate::h1::exchange_passed(stream.record.bytes_in + stream.sent.res_out);
}

/// The request of a stream whose frontend rules ended with `act.ABORT`: nothing chooses a backend, and what
/// the frontend cannot serve itself is refused once the client has waited.
fn forward_abandoned<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
) -> Rare<'a, Outcome> {
    rarely(async move {
        let shared = stream.shared;
        stream.assign_backend();
        if !shared.proxies[stream.backend].servers.is_empty() {
            return transfer::run(stream, client).await;
        }
        let timeout = stream.timeouts.client();
        {
            let (mut request, _) = client.split();
            tokio::select! {
                () = sleep(timeout.unwrap_or(FOREVER)) => {}
                () = request.gone(None) => return Outcome::Close,
            }
        }
        answer(stream, client, Intercept::Error(503, *b"PR")).await
    })
}

/// Holds a request for `timeout tarpit`. False if the client has left.
async fn tarpit<C: Client>(stream: &Stream<'_>, client: &mut C) -> bool {
    let timeouts = &stream.shared.proxies[stream.backend].timeouts;
    let Some(delay) = stream
        .timeouts
        .tarpit(timeouts)
        .or_else(|| millis(timeouts.connect))
    else {
        return true;
    };
    stream.publish_wait(
        crate::stream::registry::Wait::Tarpit,
        Some(delay),
        stream.record.bytes_in,
    );
    let (mut request, _) = client.split();
    tokio::select! {
        () = sleep(delay) => true,
        () = request.gone(None) => false,
    }
}

/// The `tcp-request content` rules of `proxy`.
async fn content_rules<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    proxy: &Proxy,
    ran: Option<&Proxy>,
) -> Result<(), Intercept<'a>> {
    let lists = handshake::content_lists(proxy, ran);
    match content::inspect_request(stream, client, lists, proxy).await {
        Decision::Accept => Ok(()),
        Decision::Reject => {
            client.kill();
            stream.count_content_refusal(false);
            Err(Intercept::Abort(*b"PR"))
        }
        Decision::Drop(ttl) => {
            stream.count_content_refusal(true);
            Err(Intercept::Drop(ttl))
        }
        Decision::ClientGone => Err(Intercept::Abort(*b"CR")),
        Decision::ClientTimeout => Err(Intercept::Abort(*b"cR")),
        Decision::Abandon => {
            stream.count_abandoned(Phase::Request);
            // C: with the analysers gone nothing reads the request: the stream ends without an answer.
            stream.close_without_status();
            Err(Intercept::Abort(*b"PR"))
        }
        Decision::Scripted => {
            if stream.backend == stream.session.frontend {
                stream.frontend(|c| c.intercepted += 1);
            }
            Err(match stream.script_reply.take() {
                Some(message) => Intercept::Made(message, *b"LR"),
                None => {
                    stream.close_without_status();
                    Intercept::Abort(*b"LR")
                }
            })
        }
        Decision::Broken { internal } => {
            Err(Intercept::Abort(if internal { *b"IR" } else { *b"PR" }))
        }
    }
}

/// The cookies of a response whose rules have run, and what that may replace
/// it with.
pub(super) fn response_cookies<'a>(stream: &mut Stream<'_>) -> Result<(), Intercept<'a>> {
    persistence::response_cookies(stream).map_err(|spoiled| match spoiled {
        Spoiled::Rewrite => {
            stream.count_verdict(&Verdict::RewriteFailed, Phase::Response);
            Intercept::Error(500, *b"PH")
        }
        Spoiled::Cacheable => {
            stream.response_refused = true;
            stream.front(|c| c.denied_responses += 1);
            stream.both(|c| c.denied_responses += 1);
            Intercept::Error(502, *b"PH")
        }
    })
}

/// The checks on a complete request head (`http_wait_for_request`).
fn wait_request<'a>(stream: &mut Stream<'_>) -> Result<(), Intercept<'a>> {
    let bad = Intercept::Error(400, *b"PR");
    if stream.bad_head {
        stream.front(|c| c.failed_requests += 1);
    }
    let Some(line) = stream.request.request_line() else {
        return Err(bad);
    };
    let (method, flags) = (line.method, line.flags);
    stream.persist.post = method == Method::Post;
    let absolute = !matches!(line.uri.first(), Some(b'/' | b'*'));
    if method == Method::Trace && !flags.has(LineFlags::BODYLESS) && !trace_with_content(stream) {
        stream.count_tracked(Event::HttpErr);
        // Refused before C keeps the line for the log.
        stream.uri = None;
        stream.front(|c| c.failed_requests += 1);
        return Err(bad);
    }
    if method == Method::Other && line.name.eq_ignore_ascii_case(b"PRI") {
        stream.uri = None;
        stream.front(|c| c.failed_requests += 1);
        return Err(bad);
    }
    let frontend = &stream.shared.proxies[stream.session.frontend];
    stream.to_proxy = absolute && frontend.options.on.contains(Flags::HTTP_USE_PROXY_HEADER);
    // `Expect` does not exist in HTTP/1.0.
    if !flags.has(LineFlags::VER_11) {
        let mut after = None;
        while let Some(mut pos) =
            stream
                .request
                .find_header_matching(NameMatch::Exact(b"expect"), after.as_ref(), true)
        {
            stream.request.remove_header_value(&mut pos);
            after = Some(pos);
        }
    }
    monitor::check(stream)
}

/// Waits for as much of the body as the buffer takes, where the proxy of the
/// stream says so (`http_wait_for_request_body`).
async fn buffer_request<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> Result<(), Intercept<'a>> {
    let backend = &stream.shared.proxies[stream.backend];
    if !buffers_requests(backend) {
        return Ok(());
    }
    let wait = Wait::Body {
        time: backend.timeouts.http_request,
        at_least: 0,
        no_fail: false,
        large_buffer: false,
    };
    rarely(body_of_request(stream, client, wait)).await
}

/// The analyser which waits for the request's body, and is known as that
/// while it does.
async fn body_of_request<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    wait: Wait,
) -> Result<(), Intercept<'a>> {
    stream.entities.waits(Entity::BufferRequest);
    hold_request(stream, client, wait).await?;
    stream.entities.resume();
    // The request's time is up to here, also for what refuses it next
    // (`http_wait_for_request_body`).
    stream.record.request = stream.elapsed();
    Ok(())
}

/// Whether `TRACE` may carry a body: an accepted violation.
fn trace_with_content(stream: &Stream<'_>) -> bool {
    let proxy = &stream.shared.proxies[stream.backend];
    client_violations(proxy, &stream.shared.global).allows(Violations::TRACE_CONTENT)
}

/// What a server with `redir` answers instead of being connected to, which only
/// `GET` and `HEAD` allow.
pub(super) fn server_redirect<'a>(stream: &Stream<'_>, server: &Server) -> Option<Intercept<'a>> {
    let prefix = server.settings.redirect.as_deref()?;
    let method = stream.request.request_line()?.method;
    if !matches!(method, Method::Get | Method::Head) {
        return None;
    }
    let size = stream.shared.global.tune.bufsize as usize;
    let capacity = stream.shared.message_capacity();
    let message = http_rules::server_redirect(prefix, &stream.request, size, capacity)?;
    Some(Intercept::Made(Box::new(message), *b"LC"))
}

/// The rule sets of `proxy`: that of its `defaults` section, unless `shared`
/// with one that has run already, and its own.
fn sets<'a>(
    proxy: &'a Proxy,
    ran: Option<&Proxy>,
    of: fn(&'a Proxy) -> &'a Vec<HttpRule>,
) -> [&'a [HttpRule]; 2] {
    let shared = ran.is_some_and(|other| match (&proxy.rules_from, &other.rules_from) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    });
    let defaults = proxy.rules_from.as_deref().filter(|_| !shared);
    [
        defaults.map_or(&[], |d| of(d).as_slice()),
        of(proxy).as_slice(),
    ]
}

/// Runs `http-request` rules until they let the request pass, which is true,
/// or end what is to be done with it.
async fn request_rules<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    name: &[u8],
    sets: &[&'a [HttpRule]],
) -> Result<bool, Intercept<'a>> {
    let mut at = Position::default();
    // When the client has been silent for `timeout client`, while a function waits for it.
    let mut client_deadline = None;
    loop {
        let verdict = match http_rules::run(sets, name, Phase::Request, stream, &mut at) {
            Verdict::Wait(Wait::Lua(wake)) => {
                match rarely(lua_wait(stream, client, wake, &mut client_deadline)).await? {
                    Woken::Turn => continue,
                    // C cuts the function off and goes on with the rules, which the client
                    // will not see the answer of (`hlua_action`'s `err_yield`). With the
                    // connection in error they no longer name what waits.
                    Woken::Gone => {
                        let complete = client.split().0.complete();
                        stream.abandoned_by_client(complete);
                        at.refuse(Refusal::Unable);
                        let (_, waiting) = stream.entities.save();
                        let verdict =
                            http_rules::run(sets, name, Phase::Request, stream, &mut at);
                        let (last, _) = stream.entities.save();
                        stream.entities.restore((last, waiting));
                        verdict
                    }
                    // The function has one more turn, and may still say what happens.
                    Woken::Late => {
                        // C's function still counts as the one which waits.
                        let entities = stream.entities.save();
                        let verdict =
                            http_rules::run(sets, name, Phase::Request, stream, &mut at);
                        stream.entities.restore(entities);
                        if let Some(end) = intercept(verdict, Phase::Request) {
                            return Err(end);
                        }
                        stream.record.request = stream.elapsed();
                        return Err(Intercept::Abort(*b"cR"));
                    }
                }
            }
            verdict => verdict,
        };
        match verdict {
            Verdict::Wait(Wait::Resolve(wake)) => {
                let (mut request, _) = client.split();
                tokio::select! {
                    () = wake.notified() => {}
                    // C gives the name up with its client and lets the rules
                    // go on; what they answer is lost.
                    () = request.gone(None) => {
                        stream.abandoned_by_client(true);
                        at.refuse(Refusal::Unable);
                    }
                }
                stream.entities.resume();
            }
            Verdict::Wait(wait) => {
                let paused = matches!(wait, Wait::Pause(_));
                rarely(hold_request(stream, client, wait)).await?;
                if paused || !stream.client_left {
                    stream.entities.resume();
                }
            }
            Verdict::Done => return Ok(false),
            Verdict::Abandon => {
                stream.count_abandoned(Phase::Request);
                return Ok(false);
            }
            verdict => {
                if matches!(verdict, Verdict::Reject) {
                    client.kill();
                }
                stream.count_verdict(&verdict, Phase::Request);
                match intercept(verdict, Phase::Request) {
                    Some(end @ (Intercept::Tarpit(_) | Intercept::Reply(_, [b'P', _]))) => {
                        persistence::request_cookies(stream);
                        return Err(end);
                    }
                    Some(end) => return Err(end),
                    None => break,
                }
            }
        }
    }
    Ok(true)
}

/// Tells the server of a request which may be replayed (`Early-Data`): one
/// which is served while the handshake of its early data goes on.
fn early_data_header<'a>(stream: &mut Stream<'_>) -> Result<(), Intercept<'a>> {
    let Some(early) = stream.session.early.clone() else {
        return Ok(());
    };
    // As C, which hears of the end of the handshake when its connection is
    // next handled: a client's Finished which has arrived meanwhile does not
    // count.
    if early.is_complete()
        || stream
            .request
            .find_header(b"early-data", None, false)
            .is_some()
    {
        return Ok(());
    }
    if stream
        .request
        .add_header(b"early-data", b"1", false)
        .is_err()
    {
        stream.count_verdict(&Verdict::RewriteFailed, Phase::Request);
        return Err(Intercept::Error(500, *b"PR"));
    }
    Ok(())
}

/// The statistics page of `proxy` answers, unless its own rules say otherwise
/// (`http_process_req_common`).
async fn stats_page<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    proxy: &'a Proxy,
    page: Arc<StatsPage>,
) -> Result<(), Intercept<'a>> {
    let shared = stream.shared;
    let owner = match std::ptr::eq(proxy, &shared.proxies[stream.session.frontend]) {
        true => stream.session.frontend,
        false => stream.backend,
    };
    let service = stats::service(owner, page.clone(), stream);
    stream.use_service(service);
    if let Some(challenge) = stats::refusal(&page, stream) {
        let verdict = match challenge {
            Ok(message) => Verdict::Respond(Box::new(message)),
            Err(()) => Verdict::Failed,
        };
        stream.count_verdict(&verdict, Phase::Request);
        return match intercept(verdict, Phase::Request) {
            Some(end) => Err(end),
            None => Ok(()),
        };
    }
    // The page outlives this call where its rules do not: they are the
    // proxy's.
    let rules = proxy
        .stats
        .as_deref()
        .map_or(&[][..], |p| p.rules.as_slice());
    if !request_rules(stream, client, &proxy.name, &[rules]).await? {
        stream.service = None;
    }
    Ok(())
}

/// The `http-request` rules of `proxy` and its `redirect` rules
/// (`http_process_req_common`). A `mode tcp` frontend has its own run too, on
/// the streams which were upgraded to HTTP.
async fn http_process<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    proxy: &'a Proxy,
) -> Result<(), Intercept<'a>> {
    let sets = sets(proxy, None, |p| &p.http_request);
    if !request_rules(stream, client, &proxy.name, &sets).await? {
        return Ok(());
    }
    if options::restrict_names(stream, proxy).is_err() {
        stream.count_verdict(&Verdict::Forbid, Phase::Request);
        persistence::request_cookies(stream);
        stream.record.request = stream.elapsed();
        return Err(Intercept::Error(403, *b"PR"));
    }
    // A service answers in place of the redirections.
    if stream.service.is_some() {
        return Ok(());
    }
    early_data_header(stream)?;
    if let Some(page) = &proxy.stats
        && !stream.answered()
        && stats::wants(page, &stream.request)
    {
        return rarely(stats_page(stream, client, proxy, page.clone())).await;
    }
    for rule in &proxy.redirects {
        if let Some(condition) = &rule.condition
            && condition.holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context) != Some(true)
        {
            continue;
        }
        let Action::Redirect(redirect) = &rule.action else {
            continue;
        };
        match http_rules::redirect(redirect, stream) {
            Ok(Some(message)) => {
                if stream.backend == stream.session.frontend {
                    stream.frontend(|c| c.intercepted += 1);
                }
                return Err(Intercept::Made(Box::new(message), *b"LR"));
            }
            Ok(None) => {}
            Err(()) => return Err(Intercept::Error(500, *b"IR")),
        }
    }
    Ok(())
}

/// Has what the client sends acknowledged at once again, where its `bind` line holds that back and
/// the request's body is still to come: the client may wait for it (`http_process_request`).
fn acknowledge_body<C: Client>(stream: &Stream<'_>, client: &mut C) {
    if stream.request.eom() || client.split().0.all_arrived() {
        return;
    }
    let shared = &stream.shared;
    let owner = shared
        .listeners
        .get(stream.session.socket)
        .map(|l| &l.owner);
    if let Some(&Owner::Frontend { proxy, bind }) = owner
        && shared.proxies[proxy].binds[bind].delayed_ack
        && let Some(probe) = &stream.session.probe
    {
        probe.quickack();
    }
}

/// What ended the wait of a suspended function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Woken {
    /// Something the function may look at, or its time.
    Turn,
    /// The client has left.
    Gone,
    /// `timeout client` of an unfinished request.
    Late,
}

/// Holds a request for a Lua function, until what C wakes the stream for: data from the client, its leaving,
/// its timeout, or the time the function asked for.
pub(super) async fn lua_wait<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    wake: Wake,
    client_deadline: &mut Option<Instant>,
) -> Result<Woken, Intercept<'a>> {
    // What a filter waits for may come by itself.
    let poke = stream.filters.as_ref().map(|f| f.poke());
    tokio::select! {
        biased;
        woken = stream_wait(stream, client, wake, client_deadline) => woken,
        () = filters::poked(poke) => Ok(Woken::Turn),
    }
}

/// [`lua_wait`] without the filters.
async fn stream_wait<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    wake: Wake,
    client_deadline: &mut Option<Instant>,
) -> Result<Woken, Intercept<'a>> {
    let shared = stream.shared;
    let timeout = stream.timeouts.client();
    let (mut request, _) = client.split();
    let until = match wake {
        Wake::Now => {
            return Ok(tokio::select! {
                biased;
                () = request.gone(None) => Woken::Gone,
                () = crate::lua::turn() => Woken::Turn,
            });
        }
        Wake::After(millis) => Some(Instant::now() + Duration::from_millis(millis)),
        Wake::Event | Wake::Sent => None,
    };
    let signal = stream.lua_signal.clone();
    // What gives the function a turn without the client: a time, or what it waits for.
    let timer = async {
        let time = async {
            match until {
                Some(until) => sleep_until(until).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = time => {}
            () = crate::lua::signalled(signal) => {}
        }
    };
    if request.complete() || stream.request.free_data() <= max_rewrite(shared) {
        return Ok(tokio::select! {
            () = timer => Woken::Turn,
            () = request.gone(None) => Woken::Gone,
        });
    }
    let deadline =
        client_deadline.get_or_insert_with(|| Instant::now() + timeout.unwrap_or(FOREVER));
    let held = log::payload(&stream.request);
    let received = tokio::select! {
        received = request.receive(&mut stream.request, Some(*deadline - Instant::now())) => received,
        () = timer => return Ok(Woken::Turn),
    };
    stream.body_sizes[0] = request.body_size();
    // What one read brought with a fault behind it is not counted.
    if !matches!(received, Err(RequestError::Invalid(_))) {
        stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
    }
    match received {
        Ok(()) => {
            *client_deadline = None;
            Ok(Woken::Turn)
        }
        Err(RequestError::Closed | RequestError::Reset) => Ok(Woken::Gone),
        Err(RequestError::TimedOut) => Ok(Woken::Late),
        Err(RequestError::Invalid(status)) => Err(Intercept::Error(status, *b"PR")),
    }
}

/// Whether `wait-for-body` has seen enough of `message`. One which is full
/// moves to a larger buffer and goes on, if `large` gives the capacity of one.
fn body_arrived(
    message: &mut Message,
    at_least: u32,
    max_rewrite: usize,
    large: Option<usize>,
) -> bool {
    if message.eom() {
        return true;
    }
    let mut data = 0;
    for block in message.blocks() {
        match block {
            Block::Trailer(_) | Block::EndOfTrailers => return true,
            Block::Data(bytes) => data += bytes.len(),
            _ => {}
        }
    }
    if at_least != 0 && data >= at_least as usize {
        return true;
    }
    // The buffer has no more room than rules need.
    if message.free_data() > max_rewrite {
        return false;
    }
    match large.filter(|&large| large > message.capacity()) {
        Some(large) => {
            message.grow(large);
            false
        }
        None => true,
    }
}

fn max_rewrite(shared: &Shared) -> usize {
    shared.global.tune.max_rewrite.max(0) as usize
}

/// Whether the message has no payload to wait for.
fn bodyless(message: &Message, method_is_connect: bool) -> bool {
    method_is_connect
        || message
            .request_line()
            .map(|line| line.flags)
            .or_else(|| message.status_line().map(|line| line.flags))
            .is_some_and(|flags| flags.has(LineFlags::BODYLESS))
}

/// Waits as a request rule asks. A client that leaves ends the wait, or under
/// `abortonclose` the stream.
async fn hold_request<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    wait: Wait,
) -> Result<(), Intercept<'a>> {
    let shared = stream.shared;
    let timeout = stream.timeouts.client();
    let gone = Intercept::Abort(*b"CR");
    match wait {
        // `http_process` sees to it.
        Wait::Lua(_) => Ok(()),
        // `request_rules` sees to it.
        Wait::Resolve(_) => Ok(()),
        // What ends the connection ends the wait too.
        Wait::Handshake => {
            if let Some(early) = stream.session.early.clone()
                && !client.handshake_done(&early).await
            {
                // C: the rule is run once more, to end it, and still yields.
                let shared = stream.shared;
                crate::log::proxy_event(
                    shared,
                    &shared.proxies[stream.backend],
                    // LOG_WARNING
                    4,
                    "Internal error: action yields while it is  no long allowed for the \
                     http-request actions.",
                );
                return Err(Intercept::Error(500, *b"IR"));
            }
            Ok(())
        }
        // The rules go on, and what they would send is lost; the stream ends
        // once they are done, ahead of the server.
        Wait::Pause(delay) => {
            let (mut request, _) = client.split();
            tokio::select! {
                () = sleep(delay) => {}
                () = request.gone(None) => stream.abandoned_by_client(true),
            }
            Ok(())
        }
        Wait::Interim(mut message) => {
            let (_, mut response) = client.split();
            if response.takes_interim() && response.send(&mut message, 0, timeout).await.is_err() {
                return Err(gone);
            }
            Ok(())
        }
        Wait::Body {
            time,
            at_least,
            no_fail,
            large_buffer,
        } => {
            let large = shared.large_capacity().filter(|_| large_buffer);
            let connect = stream
                .request
                .request_line()
                .is_some_and(|line| line.method == Method::Connect);
            if bodyless(&stream.request, connect) {
                return Ok(());
            }
            expect_continue(stream, client, timeout).await?;
            let deadline = millis(time).map(|t| Instant::now() + t);
            let (mut request, _) = client.split();
            request.keep_free(max_rewrite(shared));
            let mut said = false;
            while !body_arrived(&mut stream.request, at_least, max_rewrite(shared), large)
                && !request.complete()
            {
                if !std::mem::replace(&mut said, true) {
                    stream.publish(None);
                    stream.publish_wait(
                        crate::stream::registry::Wait::Body,
                        None,
                        stream.record.bytes_in,
                    );
                }
                let expired = async {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                };
                let held = log::payload(&stream.request);
                let received = tokio::select! {
                    received = request.receive(&mut stream.request, timeout) => received,
                    () = expired => {
                        if !no_fail {
                            stream.entities.gave_up(false);
                        }
                        Err(RequestError::TimedOut)
                    }
                };
                stream.body_sizes[0] = request.body_size();
                stream.hardening[0] = Some(request.hardening());
                if !matches!(received, Err(RequestError::Invalid(_))) {
                    stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
                }
                match received {
                    Ok(()) => {}
                    Err(RequestError::TimedOut) if no_fail => break,
                    Err(RequestError::TimedOut) => {
                        stream.entities.gave_up(true);
                        stream.ends.wait_expired = true;
                        return Err(Intercept::Error(408, *b"cR"));
                    }
                    // The analysis goes on; what would be sent is lost
                    // and no server is connected to.
                    Err(RequestError::Closed | RequestError::Reset) => {
                        stream.client_left = true;
                        break;
                    }
                    Err(RequestError::Invalid(status)) => {
                        stream.front(|c| c.failed_requests += 1);
                        stream.entities.gave_up(false);
                        stream.ends.request_refused = true;
                        return Err(Intercept::Error(status, *b"PR"));
                    }
                }
            }
            if said {
                stream.publish_wait(
                    crate::stream::registry::Wait::Nothing,
                    None,
                    stream.record.bytes_in,
                );
            }
            Ok(())
        }
    }
}

/// Answers `Expect: 100-continue`, which the server then does not see
/// (`http_handle_expect_hdr`).
async fn expect_continue<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    timeout: Option<Duration>,
) -> Result<(), Intercept<'a>> {
    let applies = stream.request.request_line().is_some_and(|line| {
        line.flags.has(LineFlags::VER_11)
            && (line.flags.has(LineFlags::CLEN) || line.flags.has(LineFlags::CHNK))
    });
    if !applies {
        return Ok(());
    }
    let Some(mut pos) = stream.request.find_header(b"expect", None, false) else {
        return Ok(());
    };
    if !stream
        .request
        .header_value(&pos)
        .eq_ignore_ascii_case(b"100-continue")
    {
        return Ok(());
    }
    let (_, mut response) = client.split();
    let mut message =
        continue_message(stream.shared.message_capacity()).ok_or(Intercept::Error(500, *b"IR"))?;
    if response.send(&mut message, 0, timeout).await.is_err() {
        return Err(Intercept::Abort(*b"CR"));
    }
    stream.request.remove_header_value(&mut pos);
    Ok(())
}

fn continue_message(capacity: usize) -> Option<Message> {
    use hap_http::message::StatusLine;
    let mut message = Message::new(capacity);
    let flags = LineFlags::IS_RESP | LineFlags::VER_11 | LineFlags::XFER_LEN | LineFlags::BODYLESS;
    message
        .push(Block::Response(StatusLine {
            flags: LineFlags(flags),
            status: 100,
            version: b"HTTP/1.1".into(),
            code: b"100".into(),
            reason: b"Continue".into(),
        }))
        .ok()?;
    message.push(Block::EndOfHeaders).ok()?;
    Some(message)
}

/// Where the `http-response` rules of a stream stand. Few rules wait, and
/// where they stand is kept only for those: the future of every response would
/// hold its place.
#[derive(Default)]
pub(super) struct ResponseRules {
    pub done: bool,
    /// [`ResponseRules::refuse`] has been called.
    refused: bool,
    waits: Option<Box<Waits>>,
}

/// Where the rules are: the backend's, then the frontend's.
#[derive(Default)]
struct Waits {
    proxy: usize,
    at: Position,
    /// A Lua function which waits, for the caller to wake.
    lua: Option<Wake>,
    /// The delay of a rule which holds the response, for the caller to sit out.
    pause: Option<Duration>,
    /// A `wait-for-body` the caller has to see through.
    waiting: Option<BodyWait>,
}

/// A wait for the response body.
#[derive(Debug, Clone, Copy)]
pub(super) struct BodyWait {
    pub deadline: Option<Instant>,
    pub no_fail: bool,
    at_least: u32,
    large_buffer: bool,
}

impl BodyWait {
    /// Whether the rules can go on.
    pub fn over(&self, stream: &mut Stream<'_>) -> bool {
        let large = stream.shared.large_capacity();
        let large = large.filter(|_| self.large_buffer);
        let reserve = max_rewrite(stream.shared);
        body_arrived(&mut stream.response, self.at_least, reserve, large)
    }
}

impl ResponseRules {
    /// No Lua function of the response rules may wait from now on.
    pub fn refuse(&mut self) {
        self.refused = true;
        if let Some(waits) = &mut self.waits {
            waits.at.refuse(Refusal::Unable);
        }
    }

    pub fn lua(&self) -> Option<Wake> {
        self.waits.as_ref()?.lua
    }

    pub fn end_lua(&mut self) {
        if let Some(waits) = &mut self.waits {
            waits.lua = None;
        }
    }

    pub fn take_pause(&mut self) -> Option<Duration> {
        self.waits.as_mut()?.pause.take()
    }

    pub fn waiting(&self) -> Option<BodyWait> {
        self.waits.as_ref()?.waiting
    }

    pub fn end_waiting(&mut self) {
        if let Some(waits) = &mut self.waits {
            waits.waiting = None;
        }
    }
}

/// The two proxies whose rules see a response, each with the one before it.
fn response_proxies<'a>(
    shared: &'a Shared,
    stream: &Stream<'_>,
) -> [Option<(&'a Proxy, Option<&'a Proxy>)>; 2] {
    let backend = &shared.proxies[stream.backend];
    let frontend = &shared.proxies[stream.session.frontend];
    [
        Some((backend, None)),
        (stream.backend != stream.session.frontend).then_some((frontend, Some(backend))),
    ]
}

/// Runs the `http-response` rules until they are done or one has to wait.
pub(super) fn response_rules<'r>(
    shared: &'r Shared,
    stream: &mut Stream<'_>,
    rules: &mut ResponseRules,
) -> Result<(), Intercept<'r>> {
    match rules.waits.take() {
        Some(mut at) => {
            if run_response_rules(shared, stream, &mut at)? {
                rules.waits = Some(at);
            } else {
                rules.done = true;
            }
        }
        None => {
            let mut at = Waits::default();
            if rules.refused {
                at.at.refuse(Refusal::Unable);
            }
            if run_response_rules(shared, stream, &mut at)? {
                rules.waits = Some(Box::new(at));
            } else {
                rules.done = true;
            }
        }
    }
    Ok(())
}

/// Runs the rules from where `rules` stands: whether one of them waits.
fn run_response_rules<'r>(
    shared: &'r Shared,
    stream: &mut Stream<'_>,
    rules: &mut Waits,
) -> Result<bool, Intercept<'r>> {
    // What the rules waited for has come.
    stream.entities.resume();
    let proxies = response_proxies(shared, stream);
    while let Some(entry) = proxies.get(rules.proxy) {
        let Some((proxy, ran)) = *entry else {
            break;
        };
        let sets = sets(proxy, ran, |p| &p.http_response);
        match http_rules::run(&sets, &proxy.name, Phase::Response, stream, &mut rules.at) {
            Verdict::Wait(Wait::Pause(delay)) => {
                rules.pause = Some(delay);
                return Ok(true);
            }
            Verdict::Wait(Wait::Body {
                time,
                at_least,
                no_fail,
                large_buffer,
            }) => {
                let request = stream.request.request_line();
                let connect = request.is_some_and(|line| line.method == Method::Connect);
                if !bodyless(&stream.response, connect) {
                    rules.waiting = Some(BodyWait {
                        deadline: millis(time).map(|t| Instant::now() + t),
                        no_fail,
                        at_least,
                        large_buffer,
                    });
                    return Ok(true);
                }
                continue;
            }
            // No response rule sends an interim response.
            Verdict::Wait(Wait::Interim(_)) => continue,
            Verdict::Wait(Wait::Lua(wake)) => {
                rules.lua = Some(wake);
                return Ok(true);
            }
            // C: no body analyser, no cookie and no `http-after-response` rule after it.
            Verdict::Done => {
                stream.left_by_script = true;
                stream.count_abandoned(Phase::Response);
                break;
            }
            Verdict::Abandon => {
                // What happens later is not the first cause.
                stream.end(b"PH");
                stream.count_abandoned(Phase::Response);
                break;
            }
            verdict => {
                // C: `act.DENY` answers with the status the server has sent, and a response a rule
                // finds wrong is a bad gateway.
                let status = match verdict {
                    Verdict::Forbid => stream.response.status_line().map(|line| line.status),
                    Verdict::Invalid => Some(502),
                    _ => None,
                };
                stream.count_verdict(&verdict, Phase::Response);
                // `HTTP_RULE_RES_BADREQ`
                if matches!(verdict, Verdict::Invalid) {
                    stream.observe(Observed::InvalidResponse);
                }
                if let Some(mut end) = intercept(verdict, Phase::Response) {
                    if let (Some(status), Intercept::Error(said, _)) = (status, &mut end) {
                        *said = status;
                    }
                    return Err(end);
                }
            }
        }
        rules.proxy += 1;
        rules.at = rules.at.next_proxy();
    }
    Ok(false)
}

/// The `http-after-response` rules, over `stream.response`. False if they
/// failed (`http_eval_after_res_rules`).
pub(super) fn after_response(stream: &mut Stream<'_>) -> bool {
    stream.enter_response_scope();
    let shared = stream.shared;
    for (proxy, ran) in response_proxies(shared, stream).into_iter().flatten() {
        let sets = sets(proxy, ran, |p| &p.http_after_response);
        let mut at = Position::default();
        at.refuse(Refusal::NotAllowed);
        let verdict = http_rules::run(&sets, &proxy.name, Phase::AfterResponse, stream, &mut at);
        match verdict {
            Verdict::Continue | Verdict::Stop => {}
            Verdict::Done => break,
            Verdict::RewriteFailed => {
                stream.count_failed_rewrite();
                return false;
            }
            _ => return false,
        }
    }
    true
}

/// Picks the backend: the first `use_backend` rule that applies, else
/// `default_backend`, else the frontend itself.
pub(crate) fn switching(stream: &mut Stream<'_>, frontend: &Proxy) {
    if !frontend.caps.contains(Caps::FE) {
        return;
    }
    let shared = stream.shared;
    // A disabled or unpublished backend only takes what `force-be-switch`
    // sends it, which is looked at once.
    let mut forced = None;
    let mut eligible = |stream: &mut Stream<'_>, at: usize| {
        !shared.proxies[at].disabled && !shared.states[at].unpublished.load(Ordering::Relaxed)
            || *forced.get_or_insert_with(|| persistence::forces_backend(stream, frontend))
    };
    let mut chosen = None;
    for rule in &frontend.switching_rules {
        if let Some(condition) = &rule.condition
            && condition.holds(opt::DIR_REQ | opt::FINAL, stream as &mut dyn Context) != Some(true)
        {
            continue;
        }
        chosen = match &rule.target {
            Target::Proxy(at) => Some(*at),
            Target::Dynamic(format) => {
                let size = shared.global.tune.bufsize as usize;
                let name = format.render(stream, size);
                shared
                    .proxies
                    .live()
                    .find(|(_, p)| p.name == name && p.caps.contains(Caps::BE))
                    .map(|(at, _)| at)
            }
            Target::Name(_) => None,
        };
        // A backend which is not eligible does not stop the search.
        if chosen.is_some_and(|at| !eligible(stream, at)) {
            chosen = None;
            continue;
        }
        break;
    }
    let default = match frontend.default_backend {
        Some(Target::Proxy(at)) if eligible(stream, at) => Some(at),
        _ => None,
    };
    if let Some(at) = chosen.or(default) {
        stream.backend = at;
    }
}
