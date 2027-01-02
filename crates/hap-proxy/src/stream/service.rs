//! An HTTP stream whose request a service answers: the response goes through the phases of a server's
//! (`http_wait_for_response`, `http_process_res_common`, `http_response_forward_body`), the request is handed
//! over as the service asks for it.

use std::time::Duration;

use crate::runtime::timer::{sleep, sleep_until};
use hap_http::message::{Block, LineFlags, Message};
use hap_sample::Direction;
use tokio::time::Instant;

use super::client::{Client, Request, RequestError, Response, SendError};
use super::phases::{self, ResponseRules};
use super::transfer;
use super::{Outcome, Stream};
use crate::filters::{Facts, Failed, Filters, Step as FilterStep, Which};
use crate::log;
use crate::lua::Wake;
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
    /// A filter of the response ends the stream, at its start or later.
    Filter(Failed),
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
    /// The filters have seen the response's start and its head.
    started: bool,
    filtered_head: bool,
    /// A filter waits, to be asked again.
    waits: bool,
    /// A part of the response has been given to the client.
    sent: bool,
    /// The service has no more to add.
    ended: bool,
    /// The service's buffer has been emptied into the response since it last ran.
    took: bool,
    /// The client had given up when the response was first to be sent: nothing of it goes.
    left: bool,
}

/// The end of the stream, if the `tcp-response content` rules ask for one.
fn refused<'r>(stream: &mut Stream<'_>, look: Look) -> Result<(), End<'r>> {
    let end = match look {
        // What is closed is the service, and the response goes on.
        Look::Go | Look::CloseServer => return Ok(()),
        Look::Reject => {
            stream.count_response_refusal(false);
            phases::Intercept::Abort(*b"PD")
        }
        Look::Drop(ttl) => {
            stream.count_response_refusal(true);
            phases::Intercept::Drop(ttl)
        }
        Look::Scripted => match stream.script_reply.take() {
            Some(message) => phases::Intercept::Made(message, *b"LH"),
            None => {
                stream.close_without_status();
                phases::Intercept::Abort(*b"LH")
            }
        },
        Look::Broken { internal } => {
            phases::Intercept::Abort(if internal { *b"ID" } else { *b"PD" })
        }
    };
    Err(End::Rule(end))
}

/// Makes a message which has been emptied ready for more. Its table of blocks is used again, but not the one
/// which held the head: a client which reads slowly would keep that for as long as the response takes.
fn clear_for_more(message: &mut Message, head: bool, capacity: usize) {
    if head {
        *message = Message::new(capacity);
    } else {
        message.renew(capacity);
    }
}

/// Moves what the service has produced into the response of the stream, as far as there is room.
fn take_response(stream: &mut Stream<'_>, io: &mut Io, reserve: usize) -> u64 {
    let held = log::payload(&stream.response);
    let ended = io.response.eom();
    let capacity = io.response.capacity();
    // All of it changes hands where nothing waits before it and the rules keep their room: C swaps
    // the buffers (`htx_xfer`).
    if stream.response.is_empty()
        && !stream.response.eom()
        && !io.response.is_empty()
        && (stream.response.capacity() == capacity || io.past_stream)
        && io.response.free_data() >= reserve
    {
        stream.response = std::mem::replace(&mut io.response, Message::new(capacity));
        return log::payload(&stream.response);
    }
    // Made only for what finds no room: most turns leave nothing behind.
    let mut rest: Option<Message> = None;
    while let Some(block) = io.response.pop_front() {
        if let Some(rest) = &mut rest {
            // Nothing passes what has not found room.
            let _ = rest.push(block);
            continue;
        }
        match block {
            Block::Data(data) => {
                // What waits for rules leaves them room, as the service's own buffer does.
                let room = stream.response.free_data().saturating_sub(reserve);
                // All of it changes hands, as C swaps buffers (`htx_xfer`).
                let data = if data.len() <= room {
                    match stream.response.push_owned(data, false) {
                        Ok(()) => continue,
                        Err(data) => data,
                    }
                } else {
                    data
                };
                let count = data.len().min(room);
                let stored = match count {
                    0 => 0,
                    _ => stream.response.push_data(&data[..count], false),
                };
                if stored < data.len() {
                    let rest = rest.get_or_insert_with(|| Message::new(capacity));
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
    match rest {
        Some(mut rest) => {
            if ended {
                rest.set_eom();
            }
            io.response = rest;
        }
        None => {
            if ended {
                stream.response.set_eom();
            }
            // The service's own buffer keeps nothing while a client is waited for.
            io.response = Message::new(capacity);
        }
    }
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
        follows: u64,
    ) -> Result<bool, End<'r>> {
        self.waits = false;
        if let Some(filters) = &self.filters
            && !self.started
        {
            match filters
                .start(Which::Response, stream)
                .map_err(End::Filter)?
            {
                FilterStep::Done => self.started = true,
                FilterStep::Wait => {
                    self.waits = true;
                    return Ok(false);
                }
            }
        }
        // Once something has been sent, C's channel forwards and keeps nothing free for rules,
        // unless a filter looks at the data (the cache's does not look at what it delivers).
        let looked_at = |f: &Filters| f.filters_data(Direction::Response);
        let forwards = self.sent
            && shared.global.tune.fast_forward
            && !self.filters.as_ref().is_some_and(looked_at);
        let took = take_response(stream, io, if forwards { 0 } else { io.reserve });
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
            // A service is the server side: its status counts.
            stream.count_status(status);
            stream.record.data = stream.elapsed();
            stream.enter_response_scope();
            let frontend = &shared.proxies[stream.session.frontend];
            if log::captures_headers(stream) {
                stream
                    .captured
                    .headers(frontend, Direction::Response, &stream.response);
            }
            self.facts.status = status;
            if let Some(filters) = &self.filters {
                self.facts.body_size = 0;
                filters
                    .response_received(&mut stream.response, self.facts)
                    .map_err(End::Filter)?;
            }
        }
        let max_rewrite = shared.global.tune.max_rewrite.max(0) as usize;
        let finished = self.ended || stream.response.free_data() <= max_rewrite;
        let look = self.content.look(stream, finished);
        refused(stream, look)?;
        if !self.content.done() {
            return Ok(false);
        }
        if stream.abandoned[1] && !self.rules.done {
            self.rules.done = true;
            log::response_read(stream);
        }
        if !self.rules.done {
            if let Some(wait) = self.rules.waiting() {
                if !self.ended && !wait.over(stream) {
                    return Ok(false);
                }
                self.rules.end_waiting();
            }
            // A function which waits is asked again whenever anything has happened.
            self.rules.end_lua();
            if self.skips_rules {
                self.rules.done = true;
            } else {
                phases::response_rules(shared, stream, &mut self.rules).map_err(End::Rule)?;
                if let Some(delay) = self.rules.take_pause() {
                    sleep(delay).await;
                    return Ok(false);
                }
                if !self.rules.done {
                    return Ok(false);
                }
                if !stream.abandoned[1] {
                    phases::response_cookies(stream).map_err(End::Rule)?;
                }
            }
            if !stream.abandoned[1] && !phases::after_response(stream) {
                stream.count_response_error();
                return Err(End::Rule(phases::Intercept::Error(500, *b"PH")));
            }
            if let Some(line) = stream.response.status_line() {
                stream.status = line.status;
            }
            log::response_read(stream);
        }
        if let Some(filters) = &self.filters
            && !self.filtered_head
        {
            let step = filters.headers(Direction::Response, self.facts, stream);
            match step.map_err(End::Filter)? {
                FilterStep::Done => self.filtered_head = true,
                FilterStep::Wait => {
                    self.waits = true;
                    return Ok(false);
                }
            }
        }
        let data_filters = self
            .filters
            .as_ref()
            .filter(|f| f.filters_data(Direction::Response));
        if stream.response.is_empty() && !stream.response.eom() && data_filters.is_none() {
            return Ok(false);
        }
        let mut filtered = None;
        if let Some(filters) = data_filters
            && !client.complete()
        {
            let mut taken = std::mem::replace(&mut stream.response, Message::new(0));
            let given = filters.payload(Direction::Response, &mut taken, Some(stream), false);
            stream.response = Message::new(shared.message_capacity());
            filtered = given.map_err(End::Filter)?;
        }
        let message = filtered.as_mut().unwrap_or(&mut stream.response);
        if message.is_empty() && !message.eom() {
            self.waits = data_filters.is_some();
            if client.complete() {
                self.finish(stream)?;
            }
            return Ok(false);
        }
        // C has read the end of a client which closed behind its request before its applet has
        // run: nothing leaves, and what the stream has taken is logged as sent.
        if self.left {
            self.sent = true;
            return Err(End::Gone);
        }
        // The head goes with what is sent first.
        let head = !self.sent;
        self.sent = true;
        if early {
            client.early_data();
        }
        stream.sent.res_out += log::payload(message);
        let announced = if forwards { follows } else { 0 };
        let written = client.send(message, announced, timeout).await;
        // The message goes back to being empty and open.
        clear_for_more(&mut stream.response, head, shared.message_capacity());
        written.map_err(|_| End::Broken)?;
        if client.complete() {
            self.finish(stream)?;
        } else {
            self.waits = self
                .filters
                .as_ref()
                .is_some_and(|f| f.filters_data(Direction::Response));
        }
        Ok(true)
    }

    /// Whether nothing is left of the response which the stream or a filter has to see before what
    /// the service has still to write of its body.
    fn passes(&self, stream: &Stream<'_>, io: &Io) -> bool {
        self.sent
            && self.head_done
            && !self.ended
            && !self.waits
            && self.rules.done
            && self.content.done()
            && (self.filtered_head || self.filters.is_none())
            && io.response.is_empty()
            && stream.response.is_empty()
            && !stream.response.eom()
            && !self
                .filters
                .as_ref()
                .is_some_and(|f| f.filters_data(Direction::Response))
    }

    /// The whole response has gone to the client.
    fn finish<'r>(&mut self, stream: &mut Stream<'_>) -> Result<(), End<'r>> {
        let Some(filters) = &self.filters else {
            return Ok(());
        };
        if filters.filters_data(Direction::Response)
            && filters
                .http_end(Direction::Response, stream)
                .map_err(End::Filter)?
                == FilterStep::Wait
        {
            self.waits = true;
            return Ok(());
        }
        filters.completed(Direction::Response, stream.assigned);
        Ok(())
    }
}

/// Writes the next of the service's body past the stream, where the client's side takes it and more
/// is left behind it: the end of a response goes through the stream. How many bytes went, and how.
async fn pass_body(
    service: &mut dyn Service,
    client: &mut impl Response,
    most: usize,
    timeout: Option<Duration>,
) -> Option<(u64, Result<(), SendError>)> {
    let left = usize::try_from(service.to_forward()).unwrap_or(usize::MAX);
    if left == 0 || service.body().is_empty() {
        return None;
    }
    let mut room = usize::try_from(client.body_room()?).unwrap_or(usize::MAX);
    // A multiplexed client's side says how much of it one frame takes now, once it takes any: what
    // the windows leave of a frame is not made up by a second one. C: h2_nego_ff
    let multiplexed = client.multiplexed();
    if multiplexed {
        match client.body_frame(left as u64, timeout).await {
            Ok(Some(free)) => room = room.min(free),
            Ok(None) => return None,
            Err(error) => return Some((0, Err(error))),
        }
    }
    let piece = service.body();
    let mut count = left.min(most).min(room);
    // A stored block which is nearly what is to go is sent as it lies, without a copy, and what is
    // left of one brings the next back to its start. Only a short one is filled up. A frame is as
    // long as was said, so that one which does not hold all of it is always filled up.
    if !multiplexed && piece.len() >= count - count / 8 {
        count = count.min(piece.len());
    }
    if count == 0 || count >= left {
        return None;
    }
    let written = match piece.get(..count) {
        Some(piece) => client.send_body(piece, timeout).await,
        // C fills its buffer from as many stored blocks as it takes: no short TLS record and no
        // further send where one ends.
        None => {
            let mut together = Vec::with_capacity(count);
            service.gather(count, &mut together);
            client.send_body(&together, timeout).await
        }
    };
    service.passed(count);
    Some((count as u64, written))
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
        Some(filters) => {
            let filtered = filters.payload(Direction::Request, &mut request, Some(stream), false);
            let filtered = filtered.map_err(|_| ())?;
            if filters.sent_end(Direction::Request) {
                filters
                    .http_end(Direction::Request, stream)
                    .map_err(|_| ())?;
            }
            filtered
        }
        None => None,
    };
    let mut request = filtered.unwrap_or(request);
    stream.sent.req_out += log::payload(&request);
    // The head changes hands as it is, once what follows it is taken off.
    if request.capacity() == io.head.capacity() {
        for block in request.take_body() {
            if let Block::Data(data) = block {
                io.receive(&data);
            }
        }
        io.head = request;
        return Ok(());
    }
    while let Some(block) = request.pop_front() {
        match block {
            Block::Data(data) => io.receive(&data),
            Block::Trailer(_) | Block::EndOfTrailers => {}
            block => io.head.push(block).map_err(|_| ())?,
        }
    }
    Ok(())
}

/// What the log counts of a piece of the request's body: an end which comes by itself takes a byte
/// of it (C: htx_set_eom).
fn body_bytes(piece: &Message, multiplexed: bool) -> u64 {
    let bare_end = piece.is_empty() && piece.eom() && multiplexed;
    log::payload(piece) + u64::from(bare_end)
}

/// Serves the stream with `service`, whose rules and those before it are done.
pub(super) async fn run<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    mut service: Box<dyn Service>,
) -> Outcome {
    // A service stands where a server does: it sees the `res` variables.
    stream.enter_response_scope();
    // The client left before the service was reached: it is chosen but says nothing. A request
    // which is whole keeps no status.
    if stream.client_left {
        if !client.split().0.complete() {
            stream.status = 400;
        }
        stream.back(|c| c.client_aborts += 1);
        return Outcome::Close;
    }
    let shared = stream.shared;
    let timeout = stream.timeouts.client();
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
    let mut io = Io::new(true, limit, capacity);
    io.reserve = bufsize.saturating_sub(limit);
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
        started: false,
        filtered_head: false,
        waits: false,
        sent: false,
        ended: false,
        took: false,
        left: false,
    };
    // Whether C hands the body of what the service says to the client's multiplexer without the stream,
    // once the first buffer has gone (`sc_is_fastfwd_supported`).
    let global = &shared.global;
    let takes = {
        let (_, response) = client.split();
        if response.over_quic() {
            global.tune.quic_zero_copy_send
        } else if response.multiplexed() {
            global.tune.h2_zero_copy_send
        } else {
            global.tune.h1_zero_copy_send
        }
    };
    let fast_forwards = service.forwards()
        && global.tune.zero_copy_forwarding
        && global.tune.applet_zero_copy
        && takes;
    // C hands on what its applet writes the third time and later without the stream: the first
    // attempt finds the second's output still there. Behind a body which ended so, the end of the
    // response comes by itself, takes a block of one byte of the message and is counted (C:
    // htx_set_eom). Where the stream could not take all of the first output, C's applet has run
    // twice by the time any of it leaves.
    let mut runs = 0u32;
    let mut bare_end = false;
    // What of the body C hands to an HTTP/1 client's multiplexer without the stream, which
    // counts it a second time in `h1_bytes_out` (C: h1_done_ff).
    let mut past_bytes = 0u64;
    // How much goes past the stream at a time: what C's buffer of the client's side takes.
    let passes = fast_forwards.then_some(bufsize);
    // When the client has been silent for `timeout client`.
    let mut active = Instant::now();
    let mut chunk = Message::new(capacity);
    // Also what a filter has not handed out yet.
    let held_back = |filters: &Option<Filters>| {
        filters.as_ref().map_or(0, |f| {
            f.held(Direction::Request) + usize::from(f.holds_end(Direction::Request))
        })
    };
    let end = {
        let (mut request, mut response) = client.split();
        io.input_ended = request.complete() && held_back(&filters) == 0;
        // C runs the content rules of the response before the service has run.
        let look = out.content.look(stream, false);
        let mut first = match look {
            Look::CloseServer => {
                stream.back(|c| c.failed_responses += 1);
                Some(End::Rule(phases::Intercept::Error(502, *b"PH")))
            }
            look => refused(stream, look).err(),
        };
        loop {
            if let Some(end) = first.take() {
                break Some(end);
            }
            // What the filters held back goes to the service as it takes what it has.
            if let Some(filters) = &filters
                && (filters.held(Direction::Request) > 0 || filters.holds_end(Direction::Request))
                && !io.input_full()
            {
                let mut empty = Message::new(0);
                let given = filters.payload(Direction::Request, &mut empty, Some(stream), false);
                let Ok(given) = given else {
                    break Some(End::Refused(400));
                };
                if let Some(mut given) = given {
                    while let Some(block) = given.pop_front() {
                        if let Block::Data(data) = block {
                            io.receive(&data);
                        }
                    }
                }
                io.input_ended = request.complete()
                    && filters.held(Direction::Request) == 0
                    && !filters.holds_end(Direction::Request);
                if filters.sent_end(Direction::Request) {
                    let step = filters.http_end(Direction::Request, stream);
                    if step.is_err() {
                        break Some(End::Refused(400));
                    }
                }
            }
            let mut step = None;
            // Whether what the service writes now goes past the stream in C, its length not told.
            let mut unsized_output = false;
            // Past the first buffer, the body goes from where it lies to the client's socket.
            let passed = match passes {
                Some(most) if out.passes(stream, &io) => {
                    pass_body(&mut *service, &mut response, most, timeout).await
                }
                _ => None,
            };
            let delivered = if let Some((count, written)) = passed {
                // The request's body is of no interest to it.
                let unread = io.input().len();
                io.consume(unread);
                stream.record.bytes_out += count;
                stream.sent.res_out += count;
                if !response.multiplexed() {
                    past_bytes += count;
                }
                if written.is_err() {
                    break Some(End::Broken);
                }
                step = Some(Step::Wait(None));
                runs += 1;
                true
            } else {
                // C wakes an applet once all of what it wrote has left its buffer.
                if !out.ended && (!out.sent || io.response.is_empty()) {
                    io.taken_whole = filters
                        .as_ref()
                        .is_none_or(|f| !f.filters_data(Direction::Response));
                    // C hands on what its applet writes the third time and later without the stream.
                    let past = fast_forwards
                        && global.tune.fast_forward
                        && runs >= 2
                        && !filters
                            .as_ref()
                            .is_some_and(|f| f.filters_data(Direction::Response));
                    io.past_stream = past && !response.multiplexed();
                    // Behind data which C's HTTP/2 multiplexer took from the applet itself the
                    // end of the response is a frame of its own. Only that client notes it.
                    if past && response.multiplexed() {
                        let _ = response.body_room();
                    }
                    let mut now = {
                        let _pieces = service
                            .made_in_pieces()
                            .then(crate::watchdog::InPieces::new);
                        service.run(&mut io, stream)
                    };
                    if io.past_stream {
                        past_bytes += log::payload(&io.response);
                    }
                    let none = !out.head_done && io.response.status_line().is_none();
                    if matches!(now, Step::Done | Step::Failed) && none {
                        internal_error(shared, &mut io);
                        now = Step::Done;
                    }
                    if now == Step::Done {
                        out.ended = true;
                        bare_end = fast_forwards
                            && global.tune.fast_forward
                            && runs >= 2
                            && !filters
                                .as_ref()
                                .is_some_and(|f| f.filters_data(Direction::Response))
                            && !io.response.blocks().any(|block| {
                                matches!(block, Block::Trailer(_) | Block::EndOfTrailers)
                            });
                        io.response.set_eom();
                        // Those of C's own applets.
                        if service.name().starts_with(b"<") {
                            let how = crate::trace::applet::End::Taken;
                            crate::trace::applet::ended(shared, service.name(), true, how);
                        }
                    }
                    unsized_output = past && !service.knows_length();
                    runs += u32::from(now != Step::Yield);
                    step = Some(now);
                }
                // Looked for once, without waiting: a client of HTTP/1 which has closed under
                // `abortonclose` behind its first request. What has arrived of a new connection's
                // is heard of with its first turn, for which the response would wait anyway. A
                // later request whose end comes with it is found before the service is reached.
                let first_response = !out.sent && stream.first;
                if first_response && request.complete() && !response.multiplexed() {
                    tokio::task::yield_now().await;
                    out.left = tokio::select! {
                        biased;
                        () = request.gone(None) => true,
                        () = std::future::ready(()) => false,
                    };
                }
                let early = !io.input_ended && !request.complete();
                // What a buffer the service has just filled leaves unwritten. What was left over in its own
                // buffer goes through C's stream and is announced to nobody.
                let follows = match fast_forwards && step.is_some() {
                    true => service.to_forward(),
                    false => 0,
                };
                response.forwards_unsized(unsized_output);
                let delivered = out
                    .deliver(
                        shared,
                        stream,
                        &mut response,
                        &mut io,
                        (
                            timeout,
                            early && facts.method == hap_http::method::Method::Connect,
                        ),
                        follows,
                    )
                    .await;
                match delivered {
                    Ok(delivered) => delivered,
                    Err(end) => break Some(end),
                }
            };
            if runs == 1 && !out.ended && !io.response.is_empty() {
                runs += 1;
            }
            // One look at the clock for all that follows.
            let now = Instant::now();
            if delivered {
                active = now;
            }
            if step == Some(Step::Failed) {
                break Some(End::Broken);
            }
            if response.complete() && !out.waits {
                break None;
            }
            if out.ended && response.is_tunnel() {
                break None;
            }
            // What makes it worth another turn at once: room which has just been made, or what is left over.
            let drains = held_back(&filters) > 0
                && !io.input_full()
                && filters
                    .as_ref()
                    .is_some_and(|f| f.moved(Direction::Request));
            let room = delivered || out.took || drains;
            let mut until = match step {
                Some(Step::Wait(at)) if !room => at,
                Some(Step::Wait(_) | Step::Yield | Step::Done | Step::Failed) => Some(now),
                None if delivered => Some(now),
                None => None,
            };
            if let Some(at) = filters
                .as_ref()
                .filter(|_| out.waits)
                .and_then(|f| f.wake(Direction::Response))
            {
                until = Some(until.map_or(at, |u| u.min(at)));
            }
            match out.rules.lua() {
                Some(Wake::Now) => until = Some(Instant::now()),
                Some(Wake::After(millis)) => {
                    let at = Instant::now() + Duration::from_millis(millis);
                    until = Some(until.map_or(at, |u| u.min(at)));
                }
                _ => {}
            }
            let rules_deadline = out.rules.waiting().and_then(|wait| wait.deadline);
            let content_wait = out.content.deadline.filter(|_| !out.content.done());
            let until = until
                .into_iter()
                .chain(rules_deadline)
                .chain(content_wait)
                .chain(out.content.wake())
                .min();
            let reads = !request.complete() && !io.input_full();
            let held = log::payload(&chunk);
            let signal = stream.lua_signal.clone();
            let turn = async {
                let time = async {
                    match until {
                        Some(at) if crate::runtime::timer::is_over(at) => crate::lua::turn().await,
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    () = time => {}
                    // What the service waits for, or a function of the response rules.
                    () = crate::lua::signalled(signal) => {}
                }
            };
            let came = async {
                if reads {
                    let left =
                        timeout.map(|t| t.saturating_sub(now.saturating_duration_since(active)));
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
                        .waiting()
                        .is_some_and(|w| w.deadline.is_some_and(crate::runtime::timer::is_over))
                    {
                        if out.rules.waiting().is_some_and(|w| w.no_fail) {
                            out.rules.end_waiting();
                        } else {
                            break Some(End::Rule(phases::Intercept::Error(504, *b"sH")));
                        }
                    }
                }
                Some(Ok(())) => {
                    active = Instant::now();
                    // An end which comes by itself takes a byte (C: htx_set_eom).
                    let got = match chunk.is_empty() {
                        true => body_bytes(&chunk, response.multiplexed()),
                        false => log::payload(&chunk).saturating_sub(held),
                    };
                    stream.record.bytes_in += got;
                    stream.sent.req_out += got;
                    stream.hardening[0] = Some(request.hardening());
                    stream.body_sizes[0] = request.body_size();
                    let filtered = match &filters {
                        Some(filters) => {
                            filters.payload(Direction::Request, &mut chunk, Some(stream), false)
                        }
                        None => Ok(None),
                    };
                    let Ok(filtered) = filtered else {
                        break Some(End::Refused(400));
                    };
                    let mut message = filtered
                        .unwrap_or_else(|| std::mem::replace(&mut chunk, Message::new(capacity)));
                    while let Some(block) = message.pop_front() {
                        if let Block::Data(data) = block {
                            io.receive(&data);
                        }
                    }
                    chunk = Message::new(capacity);
                    io.input_ended = request.complete() && held_back(&filters) == 0;
                }
                Some(Err(RequestError::Closed | RequestError::Reset)) => break Some(End::Gone),
                Some(Err(RequestError::TimedOut)) => {
                    break Some(End::Refused(service.silence_status()));
                }
                Some(Err(RequestError::Invalid(status))) => break Some(End::Refused(status)),
            }
        }
    };
    stream.count_applet_forwarding(past_bytes);
    if bare_end && end.is_none() {
        stream.record.bytes_out += 1;
        stream.sent.res_out += 1;
    }
    drop(service);
    match end {
        None => {}
        Some(End::Rule(intercept)) => return phases::answer(stream, client, intercept).await,
        Some(End::Broken) => return Outcome::Close,
        Some(End::Filter(failed)) => {
            stream.end(if out.sent { b"PD" } else { b"PH" });
            if let (Failed::Reply(message), false) = (failed, out.sent) {
                let reply = transfer::Local::Made(message);
                return transfer::answer(stream, client, reply).await;
            }
            return Outcome::Close;
        }
        Some(End::Gone) => {
            // A whole request keeps no status.
            if !out.sent && !client.split().0.complete() {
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
    // A service which is done with a request that is not all here leaves the
    // stream until more of it comes, which the service no longer takes: that
    // ends the stream as a server which closed does
    // (`http_request_forward_body`).
    let drains = client.drains();
    {
        let (mut request, response) = client.split();
        if response.is_tunnel() {
            return Outcome::Close;
        }
        // What a multiplexer holds of the body was in C's request buffer before the service ran:
        // only what comes after it ends the wait. One buffer of it is counted.
        if response.multiplexed() {
            // No more than that, so that a client which goes on sending does not extend this.
            let (mut taken, most) = (0, 4 * shared.message_capacity() as u64);
            while !request.complete() && taken < most {
                let mut sink = Message::new(shared.message_capacity());
                let received = tokio::select! {
                    biased;
                    received = request.receive(&mut sink, None) => received,
                    // One turn for what the stream keeps of a frame (C: h2_rcv_buf).
                    () = tokio::task::yield_now() => break,
                };
                if received.is_err() || sink.is_empty() && !sink.eom() {
                    break;
                }
                if taken == 0 {
                    stream.record.bytes_in += body_bytes(&sink, response.multiplexed());
                }
                taken += body_bytes(&sink, response.multiplexed());
            }
        }
        if !request.complete() {
            let mut sink = Message::new(shared.message_capacity());
            match request.receive(&mut sink, timeout).await {
                Ok(()) => {
                    stream.record.bytes_in += body_bytes(&sink, response.multiplexed());
                    stream.both(|c| c.failed_responses += 1);
                    stream.server_abort();
                }
                // What cannot be read is the client's error, not its leaving.
                Err(RequestError::Invalid(_)) => stream.front(|c| c.failed_requests += 1),
                // A client which leaves instead of sending the rest has aborted, however complete the
                // answer.
                Err(error) => {
                    stream.both(|c| c.client_aborts += 1);
                    // A client which has left has nothing more to send. One which was
                    // waited for in vain has ended the stream only: what is left
                    // of the request is the connection's to read.
                    if matches!(error, RequestError::Closed | RequestError::Reset)
                        || matches!(error, RequestError::TimedOut) && !drains
                    {
                        return Outcome::Close;
                    }
                }
            }
            stream.unread = drains && !request.complete();
        }
    }
    if client.keeps_alive() {
        Outcome::KeepAlive
    } else {
        Outcome::Close
    }
}
