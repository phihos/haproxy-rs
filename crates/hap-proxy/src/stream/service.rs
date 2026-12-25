//! An HTTP stream whose request a service answers: the response goes through the phases of a server's
//! (`http_wait_for_response`, `http_process_res_common`, `http_response_forward_body`), the request is handed
//! over as the service asks for it.

use std::time::Duration;

use hap_http::message::{Block, LineFlags, Message};
use hap_sample::Direction;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep_until};

use super::client::{Client, Request, RequestError, Response};
use super::phases::{self, ResponseRules};
use super::transfer;
use super::{Outcome, Stream};
use crate::filters::{Facts, Filters};
use crate::log;
use crate::lua::Wake;
use crate::server::millis;
use crate::service::{Io, Service, Step};
use crate::tcp::content::{Look, ResponseContent};
use crate::{errors, runtime::Shared};

/// How an exchange with a service ends early.
enum End<'r> {
    /// The client has left.
    Gone,
    /// `timeout client`, or a request which cannot be read: the status of the answer, if none has gone.
    Refused(u16),
    /// A response rule replaces the response.
    Rule(phases::Intercept<'r>),
    /// The response cannot go on.
    Broken,
}

/// Where the response of the service stands on its way to the client.
struct Outgoing<'a> {
    facts: Facts,
    filters: Option<Filters>,
    rules: ResponseRules,
    /// Only the `http-after-response` rules see the response.
    skips_rules: bool,
    content: ResponseContent<'a>,
    head_done: bool,
    /// A part of the response has been given to the client.
    sent: bool,
    /// The service has no more to add.
    ended: bool,
    /// The service's buffer has been emptied into the response since it last ran.
    took: bool,
}

/// Moves what the service has produced into the response of the stream, as far as there is room.
fn take_response(stream: &mut Stream<'_>, io: &mut Io) -> u64 {
    let held = log::payload(&stream.response);
    let ended = io.response.eom();
    let mut rest = Message::new(io.response.capacity());
    while let Some(block) = io.response.pop_front() {
        if !rest.is_empty() {
            // Nothing passes what has not found room.
            let _ = rest.push(block);
            continue;
        }
        match block {
            Block::Data(data) => {
                // What waits for rules leaves them room, as the service's own buffer does.
                let room = stream.response.free_data().saturating_sub(io.reserve);
                let count = data.len().min(room);
                let stored = match count {
                    0 => 0,
                    _ => stream.response.push_data(&data[..count], false),
                };
                if stored < data.len() {
                    let _ = rest.push_data(&data[stored..], false);
                }
            }
            block => {
                if let Err(_full) = stream.response.push(block) {
                    break;
                }
            }
        }
    }
    if ended && rest.is_empty() {
        stream.response.set_eom();
    } else if ended {
        rest.set_eom();
    }
    io.response = rest;
    log::payload(&stream.response).saturating_sub(held)
}

impl Outgoing<'_> {
    /// Takes the response through its head, its rules and filters and sends what there is. True if something
    /// went to the client.
    async fn deliver<'r>(
        &mut self,
        shared: &'r Shared,
        stream: &mut Stream<'_>,
        client: &mut impl Response,
        io: &mut Io,
        (timeout, early): (Option<Duration>, bool),
    ) -> Result<bool, End<'r>> {
        let took = take_response(stream, io);
        self.took = took != 0;
        stream.record.bytes_out += took;
        if !self.head_done {
            let Some(line) = stream.response.status_line() else {
                return Ok(false);
            };
            let (status, flags) = (line.status, line.flags);
            // No service sends an interim response, and none may switch protocols unasked.
            if status < 200 && !(status == 101 && flags.has(LineFlags::CONN_UPG)) {
                return Err(End::Rule(phases::Intercept::Error(502, *b"PH")));
            }
            self.head_done = true;
            stream.status = status;
            stream.record.server_status = Some(status);
            stream.cache.response_status(status);
            stream.record.data = stream.elapsed();
            stream.enter_response_scope();
            let frontend = &shared.proxies[stream.session.frontend];
            stream
                .captured
                .headers(frontend, Direction::Response, &stream.response);
            self.facts.status = status;
            if let Some(filters) = &self.filters {
                self.facts.body_size = 0;
                filters
                    .borrow_mut()
                    .response_received(&stream.response, self.facts);
            }
        }
        let max_rewrite = shared.global.tune.max_rewrite.max(0) as usize;
        let finished = self.ended || stream.response.free_data() <= max_rewrite;
        match self.content.look(stream, finished) {
            Look::Go | Look::CloseServer => {}
            Look::Reject => {
                stream.count_response_refusal(false);
                return Err(End::Rule(phases::Intercept::Abort(*b"PD")));
            }
            Look::Drop(ttl) => {
                stream.count_response_refusal(true);
                return Err(End::Rule(phases::Intercept::Drop(ttl)));
            }
            Look::Scripted => {
                return Err(End::Rule(match stream.script_reply.take() {
                    Some(message) => phases::Intercept::Made(message, *b"LH"),
                    None => {
                        stream.close_without_status();
                        phases::Intercept::Abort(*b"LH")
                    }
                }));
            }
            Look::Broken { internal } => {
                let cause = if internal { *b"ID" } else { *b"PD" };
                return Err(End::Rule(phases::Intercept::Abort(cause)));
            }
        }
        if !self.content.done() {
            return Ok(false);
        }
        if stream.abandoned[1] && !self.rules.done {
            self.rules.done = true;
            log::response_read(stream);
        }
        if !self.rules.done {
            if let Some(wait) = &self.rules.waiting {
                if !self.ended && !wait.over(stream) {
                    return Ok(false);
                }
                self.rules.waiting = None;
            }
            // A function which waits is asked again whenever anything has happened.
            self.rules.lua = None;
            if self.skips_rules {
                self.rules.done = true;
            } else {
                phases::response_rules(shared, stream, &mut self.rules)
                    .await
                    .map_err(End::Rule)?;
                if !self.rules.done {
                    return Ok(false);
                }
                let frontend = &shared.proxies[stream.session.frontend];
                stream
                    .captured
                    .cookie(frontend, Direction::Response, &stream.response);
            }
            if !stream.abandoned[1] && !phases::after_response(stream) {
                return Err(End::Rule(phases::Intercept::Error(500, *b"PH")));
            }
            if let Some(line) = stream.response.status_line() {
                stream.status = line.status;
            }
            log::response_read(stream);
            if let Some(filters) = &self.filters {
                filters
                    .borrow_mut()
                    .headers(Direction::Response, &mut stream.response, self.facts);
            }
        }
        if stream.response.is_empty() && !stream.response.eom() {
            return Ok(false);
        }
        let mut filtered = match &self.filters {
            Some(filters) => filters
                .borrow_mut()
                .payload(Direction::Response, &mut stream.response)
                .map_err(|_| End::Broken)?,
            None => None,
        };
        let message = filtered.as_mut().unwrap_or(&mut stream.response);
        if message.is_empty() && !message.eom() {
            return Ok(false);
        }
        self.sent = true;
        if early {
            client.early_data();
        }
        stream.sent.res_out += log::payload(message);
        let written = client.send(message, 0, timeout).await;
        // The message goes back to being empty and open.
        stream.response = Message::new(shared.message_capacity());
        written.map_err(|_| End::Broken)?;
        if client.complete()
            && let Some(filters) = &self.filters
        {
            filters.borrow_mut().completed(Direction::Response);
        }
        Ok(true)
    }
}

/// Puts the default `500` in the place of a response which has not begun (`http_err_chunks`).
fn internal_error(shared: &Shared, io: &mut Io) {
    let Some(message) = errors::default_message(500, shared.limits) else {
        return;
    };
    io.response = message;
}

/// The request as the service gets it: its head, and what has come of its body.
fn hand_over(stream: &mut Stream<'_>, filters: &Option<Filters>, io: &mut Io) -> Result<(), ()> {
    let mut request = std::mem::replace(&mut stream.request, Message::new(0));
    let filtered = match filters {
        Some(filters) => filters
            .borrow_mut()
            .payload(Direction::Request, &mut request)
            .map_err(|_| ())?,
        None => None,
    };
    let mut request = filtered.unwrap_or(request);
    stream.sent.req_out += log::payload(&request);
    while let Some(block) = request.pop_front() {
        match block {
            Block::Data(data) => io.receive(&data),
            Block::Trailer(_) | Block::EndOfTrailers => {}
            block => io.head.push(block).map_err(|_| ())?,
        }
    }
    Ok(())
}

/// Serves the stream with `service`, whose rules and those before it are done.
pub(super) async fn run<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    mut service: Box<dyn Service>,
) -> Outcome {
    let shared = stream.shared.clone();
    let timeout = millis(shared.proxies[stream.session.frontend].timeouts.client);
    let capacity = shared.message_capacity();
    let bufsize = shared.global.tune.bufsize as usize;
    let limit = bufsize.saturating_sub(shared.global.tune.max_rewrite.max(0) as usize);
    let filters = stream.filters.clone();
    let request_line = stream.request.request_line();
    let facts = Facts {
        method: request_line.map_or(hap_http::method::Method::Other, |l| l.method),
        request_11: request_line.is_some_and(|l| l.flags.has(LineFlags::VER_11)),
        status: 0,
        body_size: 0,
        compressing: false,
    };
    let mut io = Io::new(true, limit, bufsize);
    if hand_over(stream, &filters, &mut io).is_err() {
        stream.end(b"IC");
        return phases::answer(stream, client, phases::Intercept::Error(500, *b"IC")).await;
    }
    let mut out = Outgoing {
        facts,
        filters: filters.clone(),
        rules: ResponseRules::default(),
        skips_rules: service.skips_response_rules(),
        content: ResponseContent::new(&shared.proxies[stream.backend]),
        head_done: false,
        sent: false,
        ended: false,
        took: false,
    };
    // When the client has been silent for `timeout client`.
    let mut active = Instant::now();
    let mut chunk = Message::new(capacity);
    let end = {
        let (mut request, mut response) = client.split();
        io.input_ended = request.complete();
        loop {
            let mut step = None;
            if !out.ended {
                let mut now = service.run(&mut io, stream);
                let none = !out.head_done && io.response.status_line().is_none();
                if matches!(now, Step::Done | Step::Failed) && none {
                    internal_error(&shared, &mut io);
                    now = Step::Done;
                }
                if now == Step::Done {
                    out.ended = true;
                    io.response.set_eom();
                }
                step = Some(now);
            }
            let early = !io.input_ended && !request.complete();
            let delivered = out
                .deliver(
                    &shared,
                    stream,
                    &mut response,
                    &mut io,
                    (
                        timeout,
                        early && facts.method == hap_http::method::Method::Connect,
                    ),
                )
                .await;
            let delivered = match delivered {
                Ok(delivered) => delivered,
                Err(end) => break Some(end),
            };
            if delivered {
                active = Instant::now();
            }
            if step == Some(Step::Failed) {
                break Some(End::Broken);
            }
            if response.complete() {
                break None;
            }
            if out.ended && response.is_tunnel() {
                break None;
            }
            // What makes it worth another turn at once: room which has just been made, or what is left over.
            let room = delivered || out.took;
            let mut until = match step {
                Some(Step::Wait(at)) if !room => at,
                Some(Step::Wait(_) | Step::Yield | Step::Done | Step::Failed) => {
                    Some(Instant::now())
                }
                None if delivered => Some(Instant::now()),
                None => None,
            };
            match out.rules.lua {
                Some(Wake::Now) => until = Some(Instant::now()),
                Some(Wake::After(millis)) => {
                    let at = Instant::now() + Duration::from_millis(millis);
                    until = Some(until.map_or(at, |u| u.min(at)));
                }
                _ => {}
            }
            let rules_deadline = out.rules.waiting.and_then(|wait| wait.deadline);
            let content_wait = out.content.deadline.filter(|_| !out.content.done());
            let until = until
                .into_iter()
                .chain(rules_deadline)
                .chain(content_wait)
                .chain(out.content.wake())
                .min();
            let reads = !request.complete() && !io.input_full();
            let left = timeout.map(|t| t.saturating_sub(active.elapsed()));
            let held = log::payload(&chunk);
            let turn = async {
                match until {
                    Some(at) if at <= Instant::now() => yield_now().await,
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let came = async {
                if reads {
                    request.receive(&mut chunk, left).await
                } else {
                    request.gone(None).await;
                    Err(RequestError::Closed)
                }
            };
            let received = tokio::select! {
                biased;
                received = came => Some(received),
                () = turn => None,
            };
            match received {
                None => {
                    if out
                        .rules
                        .waiting
                        .is_some_and(|w| w.deadline.is_some_and(|d| d <= Instant::now()))
                    {
                        if out.rules.waiting.is_some_and(|w| w.no_fail) {
                            out.rules.waiting = None;
                        } else {
                            break Some(End::Rule(phases::Intercept::Error(504, *b"sH")));
                        }
                    }
                }
                Some(Ok(())) => {
                    active = Instant::now();
                    let got = log::payload(&chunk).saturating_sub(held);
                    stream.record.bytes_in += got;
                    stream.sent.req_out += got;
                    stream.hardening[0] = Some(request.hardening());
                    stream.body_sizes[0] = request.body_size();
                    let filtered = match &filters {
                        Some(filters) => {
                            filters.borrow_mut().payload(Direction::Request, &mut chunk)
                        }
                        None => Ok(None),
                    };
                    let Ok(filtered) = filtered else {
                        break Some(End::Refused(500));
                    };
                    let mut message = filtered
                        .unwrap_or_else(|| std::mem::replace(&mut chunk, Message::new(capacity)));
                    while let Some(block) = message.pop_front() {
                        if let Block::Data(data) = block {
                            io.receive(&data);
                        }
                    }
                    chunk = Message::new(capacity);
                    io.input_ended = request.complete();
                }
                Some(Err(RequestError::Closed | RequestError::Reset)) => break Some(End::Gone),
                Some(Err(RequestError::TimedOut)) => {
                    break Some(End::Refused(service.silence_status()));
                }
                Some(Err(RequestError::Invalid(status))) => break Some(End::Refused(status)),
            }
        }
    };
    drop(service);
    match end {
        None => {}
        Some(End::Rule(intercept)) => return phases::answer(stream, client, intercept).await,
        Some(End::Broken) => return Outcome::Close,
        Some(End::Gone) => {
            if !out.sent {
                stream.status = 400;
            }
            return Outcome::Close;
        }
        Some(End::Refused(status)) => {
            if out.sent {
                return Outcome::Close;
            }
            stream.status = status;
            return transfer::refuse(stream, client, status).await;
        }
    }
    // The request of a service is read to its end on any client: the stream
    // lives as long as C's does.
    let complete = {
        let (mut request, response) = client.split();
        if response.is_tunnel() {
            return Outcome::Close;
        }
        stream.record.bytes_in += transfer::drain_request(&mut request, &shared, timeout).await;
        // A client which leaves instead of sending the rest has aborted, however complete the answer
        // (`http_request_forward_body`).
        if !request.complete() {
            stream.both(|c| c.client_aborts += 1);
        }
        request.complete()
    };
    if complete && client.keeps_alive() {
        Outcome::KeepAlive
    } else {
        Outcome::Close
    }
}
