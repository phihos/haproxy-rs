//! Receiving the response and passing it on.

use super::Signal;
use crate::checks::Observed;
use crate::cli::errors as show_errors;
use crate::filters::{Facts, Filters, Step, Which, analysers as ana};
use crate::h1::{BUFFER_HEADER, streams_events};
use crate::h1::{Exchange, ReadError, Want};
use crate::h1::{GlitchLimit, Glitched};
use crate::log;
use crate::lua::Wake;
use crate::runtime::Shared;
use crate::runtime::timer::{sleep, sleep_until};
use crate::server::handle::Handle;
use crate::splicing::{self, Lane, Stuck, Taken};
use crate::stick;
use crate::stream::Stream;
use crate::stream::client::{APPLICATION_KEEPS, Response, SendError};
use crate::stream::count::Mux;
use crate::stream::debug;
use crate::stream::filtering;
use crate::stream::phases::{self, Intercept, ResponseRules};
use crate::stream::rarely::{Rare, rarely};
use crate::stream::turns;
use crate::stream::upstream::{Captured, Source};
use crate::tcp::content::{Look, ResponseContent};
use hap_config::proxy::Proxy;
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::options::Flags;
use hap_http::h1::{MsgFlags, Violations};
use hap_http::message::{BLOCK_OVERHEAD, Block, LineFlags, Message};
use hap_http::method::Method;
use hap_sample::Direction;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::hint::cold_path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::Instant;

use super::failure::retried_status;
use super::request::max_rewrite;
use super::{Progress, ResponseError, Stage, rest_of_chunk};

// The sizes of the settings are asked for where they are used: a local would have its place in the
// future of every response.

/// `tune.bufsize`
fn buffer_size(shared: &Shared) -> usize {
    shared.global.tune.bufsize as usize
}

/// Which of the pieces of a body which C forwards between two HTTP/1 connections is read next.
/// C: h1_fastfwd
#[derive(Clone, Copy)]
enum Piece {
    Message,
    Rest,
    Whole,
}

impl Piece {
    fn room(self, buffer: usize) -> usize {
        match self {
            Piece::Message => buffer.saturating_sub(BUFFER_HEADER),
            Piece::Rest => BUFFER_HEADER,
            Piece::Whole => buffer,
        }
    }

    fn next(self, full: bool) -> Piece {
        match self {
            Piece::Message if full => Piece::Rest,
            _ => Piece::Whole,
        }
    }
}

/// How much of a buffer a read fills which counts as full.
fn filled(shared: &Shared) -> usize {
    buffer_size(shared).saturating_sub(max_rewrite(shared))
}

/// Waits for what a filter of the response may be asked again for: the server's bytes or end, the request
/// being through, or its time. True if the server's time has run out.
fn filter_wait<'a>(
    source: &'a mut Source<'_>,
    closed: &'a mut bool,
    progress: &'a Progress,
    wake: Option<Instant>,
    (reads, due): (bool, Option<Instant>),
    poke: Option<Rc<Notify>>,
) -> Rare<'a, bool> {
    rarely(async move {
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
            () = progress.signals.notified(Signal::Changed) => {}
            () = turn => {}
            () = crate::filters::poked(poke) => {}
        }
        false
    })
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

/// The `tcp-response content` rules, in a box for who has them: the future of
/// every response would hold their place.
struct Content<'a>(Option<Box<ResponseContent<'a>>>);

impl<'a> Content<'a> {
    fn new(backend: &'a Proxy) -> Content<'a> {
        let rules = ResponseContent::new(backend);
        Content((!rules.done()).then(|| Box::new(rules)))
    }

    fn done(&self) -> bool {
        self.0.as_ref().is_none_or(|rules| rules.done())
    }

    fn look(&mut self, stream: &mut Stream<'_>, finished: bool) -> Look {
        match &mut self.0 {
            Some(rules) => rules.look(stream, finished),
            None => Look::Go,
        }
    }

    fn refuse(&mut self) {
        if let Some(rules) = &mut self.0 {
            rules.refuse();
        }
    }

    fn rouse(&mut self) {
        if let Some(rules) = &mut self.0 {
            rules.rouse();
        }
    }

    fn wake(&self) -> Option<Instant> {
        self.0.as_ref()?.wake()
    }

    fn expired(&self) -> bool {
        self.0.as_ref().is_some_and(|rules| rules.expired())
    }

    /// `inspect-delay`, while the rules are not through.
    fn deadline(&self) -> Option<Instant> {
        let rules = self.0.as_ref().filter(|rules| !rules.done())?;
        rules.deadline
    }
}

/// What records, for `show errors`, what is wrong with the server's response.
/// It borrows what it can of the stream: it is made before every parse, and a
/// count taken or given back is a locked instruction.
fn errors_of_response<'a>(
    shared: &'a Arc<Shared>,
    counter: Option<&'a Arc<AtomicU32>>,
    stream: &Stream<'_>,
    progress: &Progress,
    back: &Exchange,
) -> impl FnOnce(&Captured<'_>) -> Glitched + use<'a> {
    use show_errors::stream_flags as flag;
    let (backend, frontend) = (stream.backend, stream.session.frontend);
    let server = stream.server;
    let source = stream.session.connection().source;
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
    let limit = GlitchLimit {
        threshold: shared.global.h1.be_glitches_threshold,
        max_idle: shared.global.tune.glitch_kill_max_idle,
    };
    move |captured: &Captured<'_>| {
        let mut verdict = Glitched::Tolerated;
        if let Some(counter) = counter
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
            shared,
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

/// What becomes of the bytes which follow the head of a response a rule has
/// given a `1xx` status, where the server's close ends its body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behind {
    /// After a `101` they pass as they come, past the writer (C: the
    /// multiplexers forward them from socket to socket).
    Passed,
    /// C's `h1_snd_buf` refuses them, and the client's side fails.
    Refused,
    /// A multiplexed client gets them as they come. The response is over with
    /// the server's, and its stream is reset if nothing has ended it.
    Ended,
}

/// What becomes of a `101` which a rule has made something else: the server's side stays a tunnel,
/// while the client's has its whole response with the head. The first bytes of the tunnel fail the
/// client; returns how many came, none if the server had closed with its head. The wait is that of
/// a tunnel: it ends with the client's time, and the server is blamed if its own is shorter.
fn behind_switch<'a>(
    source: &'a mut Source<'_>,
    (client, server): (Option<Duration>, Option<Duration>),
) -> Rare<'a, Result<usize, ResponseError<'static>>> {
    rarely(async move {
        let blamed = server.filter(|server| client.is_none_or(|client| *server < client));
        let due = client.or(server).map(|limit| crate::clock::now() + limit);
        let mut first = true;
        loop {
            if source.buffered() > 0 {
                return Ok(source.buffered());
            }
            let deadline = if first {
                Some(crate::clock::now())
            } else {
                due
            };
            match source.fill_before(None, deadline).await {
                Ok(_) => {}
                Err(ReadError::TimedOut) if first => {}
                Err(ReadError::TimedOut) if blamed.is_some() || client.is_none() => {
                    return Err(ResponseError::ServerTimeout);
                }
                Err(ReadError::TimedOut) => return Err(ResponseError::ClientTimeout(false)),
                Err(_) if first => return Ok(0),
                // One which closes later is left to the client's side.
                Err(_) => std::future::pending().await,
            }
            first = false;
        }
    })
}

/// One more look at the server, behind a turn of the others: what has arrived by now, `most` bytes
/// of it at most.
async fn look_again(source: &mut Source<'_>, most: Option<usize>) -> Result<usize, ReadError> {
    yield_now().await;
    if let Some(most) = most {
        source.read_at_most(most);
    }
    source.fill_before(None, Some(Instant::now())).await
}

/// [`look_again`] of a response which has something to pass on: the message goes into the box with
/// the wait and comes back, so that the wait of every response keeps no place for it.
fn look_with<'a>(
    source: &'a mut Source<'_>,
    message: Message,
) -> Rare<'a, (Result<usize, ReadError>, Message)> {
    rarely(async move { (look_again(source, None).await, message) })
}

/// Hands `message` to the client's side, behind the turn of the others where the head asks for one.
/// `leaves`: what the client has no room for stays.
// Not `async fn`, which would hold the arguments twice in the future of every response.
#[allow(clippy::manual_async_fn)]
fn pass_on(
    client: &mut impl Response,
    message: &mut Message,
    (more, timeout): (u64, Option<Duration>),
    turn: Option<&Cell<bool>>,
    leaves: bool,
) -> impl Future<Output = Result<(), SendError>> {
    async move {
        if let Some(waits) = turn {
            turns::after_the_requests(waits).await;
        }
        if leaves {
            client.send_available(message, more, timeout).await
        } else {
            client.send(message, more, timeout).await
        }
    }
}

/// Passes on an interim response, `100` or one from `102`, or drops it with the response which is to
/// send the request again.
async fn pass_interim(
    (shared, cell, progress): (&Shared, &RefCell<&mut Stream<'_>>, &Progress),
    source: &mut Source<'_>,
    client: &mut impl Response,
    filters: &Option<Filters>,
    (status, client_timeout): (u16, Option<Duration>),
    closed: &mut bool,
) -> Result<(), ResponseError<'static>> {
    let mut interim = Message::new(shared.message_capacity());
    {
        let mut guard = cell.borrow_mut();
        let stream: &mut Stream<'_> = &mut guard;
        if let Some(filters) = filters {
            filters.reset(Direction::Response);
        }
        while let Some(block) = stream.response.pop_front() {
            let end = block == Block::EndOfHeaders;
            interim.push(block).map_err(|_| ResponseError::Invalid)?;
            if end {
                break;
            }
        }
        stream.count_answer(status);
    }
    // A multiplexed server's next head has waited for this one to be taken: C's multiplexer
    // decodes it before the stream has sent what it took.
    if progress.retry_on.is_some()
        && matches!(
            source,
            Source::H2 {
                stream: Handle::H2(_),
                ..
            }
        )
        && cell.borrow().response.status_line().is_none()
    {
        yield_now().await;
        let mut guard = cell.borrow_mut();
        let stream: &mut Stream<'_> = &mut guard;
        let (room, held) = (stream.response.capacity(), log::payload(&stream.response));
        // What is wrong with it is met again by the next look.
        let _ = source.parse(&mut stream.response, room, |_| Glitched::Tolerated);
        stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
    }
    {
        let guard = cell.borrow();
        let stream: &Stream<'_> = &guard;
        // One which came with a status to send the request again for goes with that response.
        if stream.response.status_line().is_some_and(|next| {
            progress
                .retry_on
                .is_some_and(|on| retried_status(on, next.status))
                && stream.record.retries < stream.max_retries()
        }) {
            return Ok(());
        }
    }
    let disconnected = progress
        .retry_on
        .is_some_and(|on| on.contains(RetryOn::DISCONNECTED))
        && cell.borrow().response.status_line().is_none();
    if disconnected {
        // Whether the close is there already, as far as one more look at the server tells.
        yield_now().await;
        if !*closed && source.buffered() == 0 {
            let read = source.fill_before(None, Some(Instant::now())).await;
            *closed = matches!(read, Err(ReadError::Closed | ReadError::Failed));
        }
        progress
            .closed_with_interim
            .set(*closed || source.in_error());
    }
    cell.borrow_mut().sent.res_out += log::payload(&interim);
    client.send(&mut interim, 0, client_timeout).await?;
    progress.client_took.set(Some(crate::clock::now()));
    Ok(())
}

/// The head alone out of `message`, which keeps what came behind it.
fn take_head(message: &mut Message) -> Message {
    let mut head = Message::new(message.capacity());
    while let Some(block) = message.pop_front() {
        let end = block == Block::EndOfHeaders;
        // What has fitted before fits again.
        let _ = head.push(block);
        if end {
            break;
        }
    }
    head
}

/// The data of `message` as bytes of a tunnel, which the writer copies.
fn as_tunnel(message: &mut Message) {
    let mut raw = Message::new(message.capacity().saturating_mul(2));
    let ended = message.eom();
    while let Some(block) = message.pop_front() {
        let block = match block {
            Block::Data(data) => Block::Tunnel(data),
            block => block,
        };
        // Twice the room takes all of it.
        let _ = raw.push(block);
    }
    if ended {
        raw.set_eom();
    }
    *message = raw;
}

// Every wait is `parked!`, which drops the borrow of the stream the request's side takes meanwhile.
#[allow(clippy::await_holding_refcell_ref)]
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
pub(super) fn receive_response<'r>(
    shared: &'r Shared,
    cell: &RefCell<&mut Stream<'_>>,
    source: &mut Source<'_>,
    back: &mut Exchange,
    client: &mut impl Response,
    (progress, mut facts): (&Progress, Facts),
) -> impl Future<Output = Result<(), ResponseError<'r>>> {
    async move {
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
        // The last wait was ended by what was read from the server.
        let mut from_read = false;
        let mut reads_on = false;
        // The next round is for a rest only: the filters are not called if it gives nothing.
        let mut rest_only = false;
        let mut head_done = false;
        let mut counted = false;
        // The room the client's multiplexer had when a read into it was asked for, and whether that
        // read came short, so that nothing more is to be had for now.
        let (mut asked, mut came_short) = (0, false);
        // Of the pieces read into an HTTP/1 client's buffer, the first is what C's buffer of a
        // message holds and the second what that left of a buffer's worth.
        let mut piece = Piece::Message;
        // Nothing of the body has been looked at for that since the head.
        let mut behind_head = true;
        let mut narrowed = false;
        // The client has taken only part of what there is.
        let mut left_behind = false;
        // A read has been made since something was left.
        let mut read_behind = false;
        let mut rules = ResponseRules::default();
        let mut behind = None;
        // Only the head of the response is to reach the client, which is then closed.
        let mut head_alone = false;
        // A rule has made a `101` something else.
        let mut switched_away = false;
        let mut passed_on = false;
        // Portions of a body which the server's close ends, taken behind the head without fast
        // forwarding.
        let mut portions = 0u32;
        // Whether what a waiting function waits for has happened, and whether it was the server's time running
        // out.
        let mut woken = false;
        let (mut inspected, mut processed) = (false, false);
        let mut late = false;
        let mut content = Content::new(backend);
        let mut lane = Lane::new(shared.splicing.when(
            &shared.proxies[stream.session.frontend],
            backend,
            Direction::Response,
            true,
        ));
        // Of the body of an HTTP/1 server (C: h1_fastfwd).
        let mux = Some(Mux::of_client(client));
        let mut forwarding = stream.forwarding(shared, Direction::Response, mux);
        if !content.done() {
            stream.enter_response_scope();
            // The request goes out before the rules look at the server.
            parked!({
                yield_now().await;
                while progress.request_waits.get() {
                    yield_now().await;
                }
            });
        } else if progress.look_due {
            // The request is looked at again first (`process_stream`).
            parked!(yield_now().await);
        }
        loop {
            if let Some(filters) = &filters
                && !started
            {
                cold_path();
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
                        if late && !progress.server_has_time(server_timeout) {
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
                cold_path();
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
            // Likewise into an HTTP/1 client's, once the stream has nothing of it in hand.
            let passed_h1 = head_done
                && rules.done
                && filters.is_none()
                && !client.multiplexed()
                && stream.response.is_empty()
                && !closed
                && !source.is_done()
                && !lane.wants()
                && shared.global.tune.fast_forward
                && forwarding.is_some();
            // There the body is read into the client's buffer, as much as that takes in one piece.
            // Without a copy of its own, where both sides can.
            // A length which a rule has made up is found out on the way through the message.
            let size = piece.room(buffer_size(shared)) as u64;
            // What is left of a chunk which came with the head C forwards by itself.
            let chunk_rest = passed_h1
                && std::mem::take(&mut behind_head)
                && source.chunked()
                && source.body_left().is_some_and(|left| left < size);
            let lends_h1 = passed_h1
                && client.body_room() == source.body_left()
                // Until a whole piece of the data is to come, C reads and parses what follows with it.
                && (chunk_rest
                    || !matches!(piece, Piece::Message)
                    || source.body_left().is_some_and(|left| left >= size));
            let lends = (forwarded || lends_h1) && source.lends() && client.lends();
            if lends && source.owes_turn() {
                parked!(yield_now().await);
                source.turn_had();
            }
            let mut reserved = None;
            if forwarded && let Some(left) = source.body_left() {
                reserved = parked!(client.reserve(left, client_timeout).await)?;
            } else if lends && let Some(left) = source.body_left() {
                let size = piece.room(buffer_size(shared)) as u64;
                reserved = Some(size.min(left) as usize);
            }
            let lends = lends && reserved.is_some_and(|room| room != 0);
            if let Some(room) = reserved {
                if !lends && !(came_short && asked >= room) && !source.top_up_for(room).await {
                    closed = true;
                }
            } else if (forwarded || passed_h1 && matches!(piece, Piece::Message))
                && !source.top_up(stream.response.free_data()).await
            {
                closed = true;
            }
            // Between two connections of HTTP/1 nothing of the buffer is kept free
            // for rules either, so that what one read gives goes out whole.
            let passed = head_done
                && rules.done
                && filters.is_none()
                && shared.global.tune.fast_forward
                && matches!(source, Source::H1 { .. })
                && !client.multiplexed()
                && stream.response.is_empty();
            // Behind a rest which filters have left no room for, C reads on before it parses.
            // Where room has just been made, C reads on behind the rest before it parses it. The server's end is
            // only taken once the rest is parsed.
            if std::mem::take(&mut reads_on) && !closed && !source.is_done() {
                source.top_up(shared.global.tune.bufsize as usize).await;
            }
            // Without fast forwarding, C has no analyser left for such a body and marks what it has
            // received as output only as long as the server's side is open: what one read brings
            // together with the close is counted and never sent. The head's read is the exception.
            let lossy = !shared.global.tune.fast_forward
                && !client.multiplexed()
                && head_done
                && stream.until_close
                && stream.status != 101
                && progress.head_sent.get()
                && matches!(source, Source::H1 { .. })
                && !source.is_application()
                && filters
                    .as_ref()
                    .is_none_or(|f| !f.filters_data(Direction::Response));
            // What C takes in one read: a block's header less once the buffer has been used.
            let portion = shared
                .payload_limit()
                .saturating_sub(if portions == 0 { 0 } else { 8 });
            // C takes it whole, so what has arrived is gathered here.
            while lossy && !closed && !source.is_done() && (1..portion).contains(&source.buffered())
            {
                cold_path();
                drop(guard);
                let most = portion - source.buffered();
                let read = rarely(look_again(source, Some(most))).await;
                guard = cell.borrow_mut();
                stream = &mut guard;
                match read {
                    Ok(_) => {}
                    Err(ReadError::TimedOut) => break,
                    Err(_) => closed = true,
                }
            }
            // Behind a frame's message the whole of one is there again. One which only has the end
            // left to say is kept: that is nowhere else.
            if reserved.is_none()
                && stream.response.is_empty()
                && !stream.response.eom()
                && stream.response.free() < shared.message_capacity()
                && stream.response.status_line().is_none()
                && std::mem::take(&mut narrowed)
            {
                stream.response = Message::new(shared.message_capacity());
            }
            let held_back = filters.as_ref().map_or(0, |f| f.held(Direction::Response));
            let used = stream.response.used() + held_back;
            let held = log::payload(&stream.response);
            source.set_held(held_back > 0);
            // Once a response of a FastCGI application is on its way nothing is
            // kept free for rules any more.
            let room = if source.is_application() && source.body_len() > 0 && used == 0 {
                (shared.message_capacity() + stream.response.grown())
                    .saturating_sub(APPLICATION_KEEPS)
            } else if let Some(room) = reserved {
                // The message is no more than the frame to be.
                let room = room + BLOCK_OVERHEAD;
                narrowed = true;
                stream.response = Message::new(room + BLOCK_OVERHEAD);
                room
            } else if forwarded || passed {
                stream.response.free_data()
            } else if head_done && rules.done && filters.is_none() && client.multiplexed() {
                // C keeps nothing free for rules in front of a body which it forwards: what the client has
                // left grows by all there is room for, behind its last block.
                stream.response.free()
            } else if lossy {
                portion.saturating_sub(used)
            } else {
                (shared.payload_limit() + stream.response.grown()).saturating_sub(used)
            };
            let (before, was_done) = (stream.response.used(), source.is_done());
            // The filters are asked again for the room they have made before any more is taken in.
            let asks_again = std::mem::take(&mut made_room) && !closed && !source.is_done();
            reads_on = asks_again;
            // Once a wake, what has been written has made room which is filled first.
            let tops_up = asks_again
                && filters
                    .as_ref()
                    .is_some_and(|f| f.wake_over(Direction::Response));
            let room = match (asks_again, tops_up) {
                (true, false) => 0,
                // Beside the entry of what is held, to which the data goes.
                (true, true)
                    if !filters
                        .as_ref()
                        .is_some_and(|f| f.apart(Direction::Response)) =>
                {
                    room.saturating_sub(BLOCK_OVERHEAD)
                }
                _ => room,
            };
            // What of the chunk under way C passes on without parsing it, once
            // part of it has gone from one connection of HTTP/1 to the other.
            let unparsed = if progress.head_sent.get()
                && shared.global.tune.fast_forward
                && filters.is_none()
                && !client.multiplexed()
            {
                source.announced()
            } else {
                0
            };
            let used_before = stream.response.used();
            let mut lent = 0;
            let mut parsed = if lends {
                let room = reserved.unwrap_or_default();
                // C reads behind a rest in its buffer whatever the read before brought.
                let behind = lends_h1 || !(came_short && asked >= room);
                let left = forwarding
                    .as_ref()
                    .and_then(|_| source.unbuffered_body_left());
                let mut read = Poll::Pending;
                parked!(
                    poll_fn(|context| {
                        let sent = client.forward(room, |out| {
                            let at = out.len();
                            read = source.lend(context, out, room, behind);
                            lent = out.len() - at;
                            // C's multiplexer ends a response without a length where the server's
                            // end is read behind the last of it: one frame says both.
                            // Not where zero-copy is off: C then gives the end in an empty frame.
                            let tune = &shared.global.tune;
                            if forwarded
                                && tune.fast_forward
                                && tune.zero_copy_forwarding
                                && tune.h1_zero_copy_recv
                                && tune.h2_zero_copy_send
                                && lent != 0
                                && matches!(read, Poll::Ready(Err(ReadError::Closed)))
                                && source.buffered() == 0
                            {
                                // The stream's message is told below.
                                source.end_of_input(&mut Message::new(0));
                            }
                            source.is_done()
                        });
                        Poll::Ready(sent)
                    })
                    .await
                )
                .map_err(|error| match error {
                    SendError::Gone if source.is_done() => ResponseError::ClientGoneLast,
                    error => error.into(),
                })?;
                // Where nothing had been read this was the read which the wait is for.
                match read {
                    Poll::Ready(Ok(n)) => {
                        came_short = n < room;
                        if let Some(forwarding) = &mut forwarding {
                            forwarding.read(n, left);
                        }
                        lane.streamer
                            .received(n, buffer_size(shared), filled(shared));
                    }
                    Poll::Ready(Err(ReadError::Closed)) => closed = true,
                    Poll::Ready(Err(_)) if lent == 0 => {
                        return Err(ResponseError::ServerClosed);
                    }
                    Poll::Ready(Err(_)) => closed = true,
                    Poll::Pending => {}
                }
                if source.is_done() {
                    stream.response.set_eom();
                }
                if lent != 0 {
                    if lends_h1 && !chunk_rest {
                        piece = piece.next(lent == room);
                    }
                    stream.record.bytes_out += lent as u64;
                    stream.sent.res_out += lent as u64;
                    progress.server_read();
                }
                Ok(crate::stream::upstream::Parsed { consumed: lent })
            } else {
                let record = errors_of_response(
                    stream.shared,
                    stream
                        .server_conn
                        .as_ref()
                        .and_then(|c| c.glitches.as_ref()),
                    stream,
                    progress,
                    back,
                );
                source.parse(&mut stream.response, room, record)
            };
            // C's multiplexer reads again before the stream sends what it was given, and that goes with it.
            // So does HTTP/1's where chunks' framing has left most of the room: filters get both at once.
            let twice = parsed.as_ref().is_ok_and(|p| p.consumed != 0)
                && source.chunked()
                && source.buffered() < 32
                && !source.is_done()
                && room > shared.payload_limit() / 2
                && stream.response.used().saturating_sub(used_before) < room / 4 * 3
                && filters
                    .as_ref()
                    .is_some_and(|f| f.filters_data(Direction::Response));
            if parsed.is_ok() && (source.refills() || twice) {
                parked!(yield_now().await);
                if twice {
                    parked!(rarely(source.read_now()).await);
                }
                let left = room.saturating_sub(stream.response.used().saturating_sub(used_before));
                let record = errors_of_response(
                    stream.shared,
                    stream
                        .server_conn
                        .as_ref()
                        .and_then(|c| c.glitches.as_ref()),
                    stream,
                    progress,
                    back,
                );
                let first = parsed.as_ref().map_or(0, |parsed| parsed.consumed);
                parsed = source.parse(&mut stream.response, left, record);
                if let Ok(parsed) = &mut parsed {
                    parsed.consumed += first;
                }
            }
            if stream.response.used() > before || source.is_done() && !was_done {
                progress.server_read();
            }
            // What refused a message is what the log is to name.
            stream.hardening[1] = Some(source.hardening_report());
            if parsed.is_err() && source.counts_refused() {
                stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
            }
            if parsed.is_err() && unparsed != 0 {
                cold_path();
                let mut data = rest_of_chunk(&mut stream.response, unparsed);
                if !data.is_empty() {
                    stream.record.bytes_out += log::payload(&data);
                    stream.sent.res_out += log::payload(&data);
                    let client = &mut *client;
                    parked!(
                        rarely(async move { client.send(&mut data, 0, client_timeout).await })
                            .await
                    )?;
                }
            }
            let parsed = parsed.map_err(|()| ResponseError::Invalid)?;
            stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
            stream.record.bytes_out += source.take_uncounted();
            stream.body_sizes[1] = source.body_len();
            if let Some(report) = progress.client_hardening.get() {
                stream.hardening[0] = Some(report);
            }
            // Behind a head which has a line of the body's framing with it, unfinished, C reads and parses
            // once more before the stream looks at the head: what that refuses is a response without one.
            if !head_done
                && !closed
                && stream
                    .response
                    .status_line()
                    .is_some_and(|line| line.status >= 200)
                && source.flags().has(MsgFlags::CHNK)
                && source.buffered() > 0
                && source.announced() == 0
                && !source.is_done()
            {
                source.top_up(buffer_size(shared)).await;
                let held = log::payload(&stream.response);
                let room = (shared.payload_limit() + stream.response.grown())
                    .saturating_sub(stream.response.used());
                let record = errors_of_response(
                    stream.shared,
                    stream
                        .server_conn
                        .as_ref()
                        .and_then(|c| c.glitches.as_ref()),
                    stream,
                    progress,
                    back,
                );
                source
                    .parse(&mut stream.response, room, record)
                    .map_err(|()| ResponseError::Invalid)?;
                stream.record.bytes_out += log::payload(&stream.response).saturating_sub(held);
                stream.body_sizes[1] = source.body_len();
            }
            // Content rules which wait see the close first, and what has come is passed on after them.
            if closed
                && parsed.consumed == 0
                && content.done()
                && (!head_done || rules.done)
                && rules.waiting().is_none()
                && rules.lua().is_none()
                && !source.end_of_input(&mut stream.response)
            {
                cold_path();
                return Err(ResponseError::ServerClosed);
            }
            while !head_done {
                let Some(line) = stream.response.status_line() else {
                    break;
                };
                let (status, flags) = (line.status, line.flags);
                stream.until_close = !flags.has(LineFlags::XFER_LEN);
                stream.low_status_framed = status < 100
                    && facts.method != Method::Head
                    && (flags.has(LineFlags::CHNK)
                        || flags.has(LineFlags::CLEN) && !flags.has(LineFlags::BODYLESS));
                stream.ends.response_apart =
                    Some(!source.is_done() && !stream.until_close || !progress.request_done.get());
                // `observe` sees every status, before anything is made of it. A stream of HTTP/2 which has
                // had its whole response is off its server by then, once the request has gone.
                if matches!(source, Source::H2 { .. })
                    && source.is_done()
                    && progress.request_done.get()
                {
                    stream.count_disconnection();
                }
                stream.observe(Observed::of_status(status));
                // Statuses below 200 need HTTP/1.1 on both sides.
                if status < 200
                    && !(flags.has(LineFlags::VER_11) && client.takes_interim())
                    && !interim_accepted(backend, shared)
                {
                    stream.count_answer(status);
                    progress.head_refused.set(true);
                    return Err(ResponseError::Invalid);
                }
                if status < 200 && (status == 100 || status >= 102) {
                    cold_path();
                    drop(guard);
                    let came = pass_interim(
                        (shared, cell, progress),
                        source,
                        client,
                        &filters,
                        (status, client_timeout),
                        &mut closed,
                    );
                    rarely(came).await?;
                    guard = cell.borrow_mut();
                    stream = &mut guard;
                    continue;
                }
                if status == 101 && !(progress.upgrade_asked && flags.has(LineFlags::CONN_UPG)) {
                    stream.count_answer(status);
                    progress.head_refused.set(true);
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
                progress.head_taken.set(true);
                progress.response_whole.set(source.is_done());
                stream.status = status;
                if ties_connection(status, &stream.response) {
                    stream.server_private = true;
                    stream.session.prefer_last.set(true);
                }
                stream.record.server_status = Some(status);
                stream.note_response_version();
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
            if closed
                && !content.done()
                && !source.is_done()
                && !source.end_of_input(&mut stream.response)
            {
                content.refuse();
            }
            let finished =
                closed || head_done && stream.response.free_data() <= max_rewrite(shared);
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
                if let Some(wait) = rules.waiting() {
                    if !closed && !wait.over(stream) {
                        break;
                    }
                    rules.end_waiting();
                }
                if rules.lua().is_some() {
                    if !std::mem::take(&mut woken) {
                        break;
                    }
                    rules.end_lua();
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
                if let Some(delay) = rules.take_pause() {
                    parked!(sleep(delay).await);
                    continue;
                }
                progress.script_waits.set(rules.lua().is_some());
                if progress.client_left.get().is_some() {
                    // C goes on with the rules behind a function it has cut off: what they
                    // decide is counted and logged, and reaches nobody.
                    if let Err(end) = result {
                        stream.client_left = true;
                        return Err(ResponseError::Rule(end));
                    }
                    if let Some(line) = stream.response.status_line().filter(|_| rules.done) {
                        stream.status = line.status;
                    }
                    return Err(ResponseError::Rule(Intercept::Abort(*b"CL")));
                }
                // What came behind the head of a tunnel is in the same message
                // for C, and counts as received when a rule ends the stream.
                let switched = stream.status == 101
                    || facts.method == Method::Connect && (200..300).contains(&stream.status);
                if result.is_err() && switched {
                    stream.record.bytes_out += source.buffered() as u64;
                }
                result.map_err(|end| {
                    progress.ruled_out.set(true);
                    ResponseError::Rule(end)
                })?;
                if late {
                    return Err(ResponseError::Rule(Intercept::Abort(*b"sD")));
                }
                if rules.done {
                    stream.left_unfinished = stream.left_by_script && !source.is_done();
                    if !stream.abandoned[1]
                        && let Err(spoiled) = phases::response_cookies(stream)
                    {
                        return Err(ResponseError::Rule(spoiled));
                    }
                    if !stream.abandoned[1] && !phases::after_response(stream) {
                        // The server has answered well.
                        stream.count_internal_error();
                        stream.response_refused = true;
                        let failed = Intercept::Error(500, *b"PH");
                        return Err(ResponseError::Rule(failed));
                    }
                    if let Some(line) = stream.response.status_line() {
                        stream.status = line.status;
                    }
                    log::response_read(stream);
                    switched_away = stream.status != 101
                        && stream.record.server_status == Some(101)
                        && !client.multiplexed();
                    // A rule has made an ordinary response a `1xx`. One which
                    // switches protocols and says where it ends closes the
                    // client's side without a word.
                    if stream.status < 200 && stream.record.server_status != Some(101) {
                        if client.multiplexed() {
                            // HTTP/2 cannot say `101`: where the length is known
                            // the stream is reset unanswered, else the head fails
                            // as it goes out.
                            if stream.status == 101 && !stream.until_close {
                                return Err(ResponseError::Rule(Intercept::Abort(*b"--")));
                            }
                            if stream.status != 101 {
                                behind = Some(Behind::Ended);
                            }
                        } else if !stream.until_close {
                            if stream.status == 101 {
                                // With a filter on its data the head has left C before the client's
                                // side gives up.
                                head_alone = filters
                                    .as_ref()
                                    .is_some_and(|f| f.filters_data(Direction::Response));
                                if !head_alone {
                                    return Err(ResponseError::Rule(Intercept::Abort(*b"--")));
                                }
                            }
                        } else if stream.status == 101
                            && shared.global.tune.fast_forward
                            && shared.global.tune.zero_copy_forwarding
                            && filters
                                .as_ref()
                                .is_none_or(|f| !f.filters_data(Direction::Response))
                        {
                            behind = Some(Behind::Passed);
                            // In its tunnel mode the end of the client's side
                            // does not end C's stream.
                            progress.client_unheard.set(true);
                        } else {
                            behind = Some(Behind::Refused);
                            progress.client_unheard.set(stream.status == 101);
                            lane.give_up();
                        }
                    }
                }
            }
            // `set-timeout` of a response rule.
            server_timeout = stream.timeouts.server(&backend.timeouts);
            if progress.server_timeout.replace(server_timeout) != server_timeout {
                progress.signals.notify_one(Signal::ServerTimeoutChanged);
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
                    if client.multiplexed() {
                        filters.multiplexed(Direction::Response);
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
                    let mut nothing_new =
                        std::mem::take(&mut rest_only) && parsed.consumed == 0 && !closed;
                    // Bytes of the framing alone, a part of a chunk's size or of the trailers, wake no stream in C.
                    nothing_new |= from_read
                        && stream.response.is_empty()
                        && !stream.response.eom()
                        && !closed;
                    // What the filters give is bound to `message` alone, and in the match which
                    // makes it: a local which holds it first would have a place of its own in
                    // every response's future.
                    let (passed_through, mut message) = match match data_filters {
                        Some(filters) if !client.complete() && !nothing_new => {
                            let capacity = shared.message_capacity();
                            let mut taken =
                                std::mem::replace(&mut stream.response, Message::new(0));
                            let given = filters.payload(
                                Direction::Response,
                                &mut taken,
                                Some(stream),
                                closed,
                            );
                            stream.response = Message::new(capacity);
                            given
                                .map_err(|failed| ResponseError::Filter(failed, Stage::Body))?
                                .map(|given| filters.pace(Direction::Response, given))
                        }
                        _ => None,
                    } {
                        Some(filtered) => (false, filtered),
                        None => (
                            true,
                            std::mem::replace(&mut stream.response, Message::new(0)),
                        ),
                    };
                    // Without fast-forwarding C announces no more of a chunk than
                    // it has in hand.
                    let more = match data_filters {
                        None if shared.global.tune.fast_forward => source.announced(),
                        _ => 0,
                    };
                    went = data_filters.is_some_and(|f| {
                        f.moved(Direction::Response) && !f.sent_end(Direction::Response)
                    });
                    let torn = !client.multiplexed()
                        && data_filters.is_some_and(|f| f.torn(Direction::Response));
                    // C sends nothing of a write which fails before it has taken anything.
                    if torn && !message.is_empty() {
                        let _ = message.push(crate::filters::torn_trailers());
                    }
                    if data_filters.is_none() || !message.is_empty() || message.eom() {
                        let head_before = progress.head_sent.replace(true);
                        if progress.client_sent.get() {
                            client.early_data();
                        }
                        stream.sent.res_out += log::payload(&message)
                            + data_filters.map_or(0, |f| f.take_bare(Direction::Response));
                        let multiplexed = client.multiplexed();
                        // With filters on the stream, what `act.ABORT` left of `http-response` is never passed on,
                        // and what it left of `tcp-response content` only if the server goes on with it. Without
                        // filters, a response which only the server's close could end is dropped once that has
                        // come. `unlogged` tells the content rules apart.
                        let unsent = stream.abandoned[1]
                            && !multiplexed
                            && match &filters {
                                Some(_) if stream.unlogged => closed || source.is_done(),
                                Some(_) => !stream.left_by_script,
                                None => {
                                    !stream.unlogged && !head_before && closed && stream.until_close
                                }
                            };
                        if unsent {
                            if passed_through {
                                stream.response = message;
                            }
                            return Ok(());
                        }
                        let switched = stream.status == 101
                            || facts.method == Method::Connect
                                && (200..300).contains(&stream.status);
                        let done = source.is_done();
                        if lossy && parsed.consumed != 0 {
                            portions += 1;
                            // All that has arrived: is the close there too?
                            if !closed && source.buffered() == 0 {
                                drop(guard);
                                let read;
                                (read, message) = look_with(source, message).await;
                                guard = cell.borrow_mut();
                                closed = matches!(read, Err(ReadError::Closed | ReadError::Failed));
                            }
                            if closed && source.buffered() == 0 {
                                while message.pop_front().is_some() {}
                            }
                        }
                        if head_alone && message.status_line().is_some() {
                            cold_path();
                            let mut head = take_head(&mut message);
                            drop((message, guard));
                            return rarely(async move {
                                client.send(&mut head, 0, client_timeout).await?;
                                Err(ResponseError::Rule(Intercept::Abort(*b"--")))
                            })
                            .await;
                        }
                        if behind == Some(Behind::Ended) {
                        } else if behind.is_some() && message.status_line().is_some() {
                            let mut head = take_head(&mut message);
                            if message.is_empty() {
                                message = head;
                            } else {
                                // What came with the head is refused.
                                drop((message, guard));
                                return rarely(async move {
                                    let _ = client.send(&mut head, 0, client_timeout).await;
                                    Err(ResponseError::ClientGone)
                                })
                                .await;
                            }
                        } else if let Some(behind) = behind
                            && !message.is_empty()
                        {
                            // So is, in C, mostly what comes first together with
                            // the server's close: one more look at the server
                            // tells whether that is there.
                            let passed_before = std::mem::replace(&mut passed_on, true);
                            if !passed_before
                                && behind == Behind::Passed
                                && !closed
                                && source.buffered() == 0
                            {
                                // Nothing looks at the stream before the send
                                // below has taken it again.
                                drop(guard);
                                let read;
                                (read, message) = look_with(source, message).await;
                                guard = cell.borrow_mut();
                                closed = matches!(read, Err(ReadError::Closed | ReadError::Failed));
                            }
                            if behind == Behind::Refused || closed && !passed_before {
                                return Err(ResponseError::ClientGone);
                            }
                            as_tunnel(&mut message);
                        }
                        if passed_through
                            && behind.is_none()
                            && source.buffered() != 0
                            && message.status_line().is_some()
                            && switched
                        {
                            client.more_follows();
                        }
                        if !progress.request_done.get()
                            && message.status_line().is_some()
                            && streams_events(&message)
                        {
                            progress.no_delay.set(true);
                        }
                        // What no filter stands before may stay for as long as the client is full.
                        let leaves = multiplexed && data_filters.is_none() && !head_alone;
                        // The heads of the answers go out in a run, as the requests do.
                        let turn = (!head_before && !multiplexed).then_some(&progress.head_waits);
                        let sent = parked!(
                            pass_on(client, &mut message, (more, client_timeout), turn, leaves)
                                .await
                        );
                        left_behind = leaves && !message.is_empty() && sent.is_ok();
                        read_behind &= left_behind;
                        narrowed |= left_behind;
                        if passed_through {
                            stream.response = message;
                        }
                        let unsendable = multiplexed && stream.status == 101 && stream.until_close;
                        // One which early data had overtaken: C is then still
                        // sending the last of the response.
                        let handshake_failed = stream
                            .session
                            .early
                            .as_ref()
                            .is_some_and(|e| e.has_failed());
                        // C sees the server's error ahead of what the client's
                        // side cannot write, when both come with the head.
                        let server_first = !head_before && source.cut_short() && sent.is_err();
                        stream.short_of_length |= server_first
                            && !multiplexed
                            && matches!(sent, Err(SendError::Unwritable));
                        sent.map_err(|error| match error {
                            SendError::Unwritable if server_first => ResponseError::ServerClosed,
                            // C logs the head which HTTP/2 cannot encode so.
                            SendError::Unwritable if unsendable => ResponseError::ClientGone,
                            SendError::TimedOut => ResponseError::ClientTimeout(done),
                            SendError::Gone if done && (multiplexed || handshake_failed) => {
                                ResponseError::ClientGoneLast
                            }
                            error => error.into(),
                        })?;
                        progress.client_took.set(Some(crate::clock::now()));
                    } else if passed_through {
                        stream.response = message;
                    }
                    if torn {
                        // C shuts the client's side. The request's analyser, which runs first, finds
                        // that where the request still has its body to pass on.
                        return Err(match progress.request_done.get() {
                            true => ResponseError::Unwritable,
                            false => ResponseError::ClientGone,
                        });
                    }
                    if data_filters.is_some_and(|f| f.unending(Direction::Response)) {
                        drop(guard);
                        let shut = closed
                            || matches!(
                                look_again(source, None).await,
                                Err(ReadError::Closed | ReadError::Failed)
                            );
                        let unheard = (&progress.client_unheard, &progress.end_lost);
                        rarely(filtering::end_unseen(cell, unheard, shut, client_timeout)).await;
                        return Ok(());
                    }
                    // Behind a made-up `1xx` only the server's close ends the
                    // response.
                    if behind.map_or_else(|| client.complete(), |_| source.is_done()) {
                        if let Some(filters) = data_filters {
                            let step = filters.http_end(Direction::Response, stream);
                            match step
                                .map_err(|failed| ResponseError::Filter(failed, Stage::Body))?
                            {
                                Step::Done => {}
                                Step::Wait => filter_waits = true,
                            }
                        }
                        if !filter_waits {
                            if let Some(filters) = &filters {
                                filters.completed(Direction::Response, stream.assigned);
                            }
                            if switched_away {
                                let limits = (client_timeout, server_timeout);
                                // A final status has its whole response with the head.
                                progress.client_over.set(stream.status >= 200);
                                let behind = parked!(tokio::select! {
                                    behind = behind_switch(source, limits) => behind,
                                    () = progress.signals.notified(Signal::ClientGone) => Ok(0),
                                })?;
                                stream.record.bytes_out += behind as u64;
                                if behind > 0 && stream.status < 200 {
                                    return Err(ResponseError::ClientGone);
                                }
                                // A client which has had a whole response keeps its connection.
                                if behind > 0 {
                                    stream.end(b"CD");
                                }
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
                from_read = false;
                made_room = true;
                // Where nothing would come of that call no turn of the others is waited out before it:
                // the reads take their own turns.
                if filters
                    .as_ref()
                    .is_some_and(|f| !f.idle_behind_write(Direction::Response))
                {
                    parked!(yield_now().await);
                }
                continue;
            }
            if let Some(filters) = filters.as_ref().filter(|_| filter_waits) {
                cold_path();
                if (parsed.consumed != 0 || asks_again) && source.has_more() {
                    rest_only = asks_again;
                    continue;
                }
                let wake = filters.wake(Direction::Response);
                let limit = shared
                    .message_capacity()
                    .saturating_sub(max_rewrite(shared));
                let reads = !closed
                    && !source.is_done()
                    && stream.response.free_data() > max_rewrite(shared)
                    && filters.held(Direction::Response) + 32 < limit;
                let timeout = server_timeout.filter(|_| progress.server_waited_for());
                progress.response_stuck.set(!reads && wake.is_none());
                if progress.response_stuck.get() {
                    progress.signals.notify_one(Signal::Answered);
                }
                let had = source.buffered();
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
                from_read = source.buffered() > had;
                if late && !progress.server_has_time(timeout) {
                    return Err(ResponseError::ServerTimeout);
                }
                continue;
            }
            // A message which was full of what the client had not taken has had no room for what the
            // server's bytes hold: that is parsed before more is waited for.
            // A turn which only asked the filters has parsed nothing, so no read is waited for either.
            if (parsed.consumed != 0 || asks_again) && source.has_more()
                || narrowed && before != 0 && stream.response.is_empty() && source.buffered() > 0
                || held_back == 0 && stream.response.is_empty() && source.left_over()
            {
                continue;
            }
            // A function waits: for the server's data or end, the client's end, its time or `timeout server`.
            if let Some(wake) = rules.lua().filter(|_| !rules.done) {
                cold_path();
                if progress.client_left.get().is_some() {
                    woken = true;
                    continue;
                }
                let until = match wake {
                    Wake::Now => {
                        parked!(crate::lua::turn().await);
                        woken = true;
                        continue;
                    }
                    Wake::After(millis) => Some(Instant::now() + Duration::from_millis(millis)),
                    Wake::Event | Wake::Sent => None,
                };
                let reads = !closed
                    && !source.is_done()
                    && stream.response.free_data() > max_rewrite(shared);
                let due =
                    progress.server_due(server_timeout.filter(|_| progress.server_waited_for()));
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
                rarely(async {
                    tokio::select! {
                        () = crate::lua::signalled(signal) => woken = true,
                        read = source.fill_before(None, due), if reads => match read {
                            Ok(_) => {
                                woken = true;
                            }
                            Err(ReadError::TimedOut) => {
                                woken = true;
                                late = !progress.server_has_time(server_timeout);
                            }
                            Err(_) => {
                                closed = true;
                                woken = true;
                            }
                        },
                        () = progress.signals.notified(Signal::Changed) => {}
                        () = timer => woken = true,
                        () = crate::filters::poked(filters.as_ref().map(|f| f.poke())) => woken = true,
                    }
                })
                .await;
                guard = cell.borrow_mut();
                stream = &mut guard;
                continue;
            }
            // What the client has not taken stays here, and behind it what else there is room for.
            if std::mem::take(&mut left_behind) {
                cold_path();
                // Where an HTTP/1 server's data is under way, its multiplexer reads once more, and
                // then only flushes what it holds until the client has it all (C: CO_RFL_BUF_FLUSH).
                let flushes =
                    read_behind && shared.global.tune.fast_forward && source.body_left().is_some();
                let reads = !closed
                    && !source.is_done()
                    && !flushes
                    // C keeps nothing free for rules in front of a body which it forwards.
                    && stream.response.free_data()
                        > if rules.done && filters.is_none() { 0 } else { max_rewrite(shared) };
                let due =
                    progress.server_due(server_timeout.filter(|_| progress.server_waited_for()));
                source.read_at_most(usize::MAX);
                let waiting = !progress.request_done.get();
                drop(guard);
                let done = source.is_done();
                let read = rarely(async {
                    Ok::<_, ResponseError>(tokio::select! {
                        biased;
                        writable = client.writable(client_timeout) => {
                            writable.map_err(|error| match error {
                                SendError::TimedOut => ResponseError::ClientTimeout(done),
                                SendError::Gone if done => ResponseError::ClientGoneLast,
                                error => error.into(),
                            })?;
                            None
                        }
                        read = source.fill_before(None, due), if reads => Some(read),
                        () = progress.signals.notified(Signal::Changed), if waiting => None,
                    })
                })
                .await?;
                guard = cell.borrow_mut();
                stream = &mut guard;
                match read {
                    Some(Err(ReadError::TimedOut)) if progress.server_has_time(server_timeout) => {}
                    Some(Err(ReadError::TimedOut)) => return Err(ResponseError::ServerTimeout),
                    Some(Err(ReadError::Failed)) => closed = true,
                    // The server's close is taken once the data is out, as the socket then says
                    // again: it neither goes along with the last frame of a body which it ends nor
                    // cuts one short before what there is has been sent.
                    Some(Err(_) | Ok(_)) => read_behind = true,
                    None => {}
                }
                continue;
            }
            if closed {
                if source.end_of_input(&mut stream.response) {
                    continue;
                }
                return Err(ResponseError::ServerClosed);
            }
            // The server's time runs once it has the whole request.
            let timeout = server_timeout
                .filter(|_| progress.server_waited_for() || progress.request_held.get());
            let waiting = !progress.request_done.get();
            match reserved {
                Some(room) => {
                    asked = room;
                    source.read_for(room);
                    if room != 0 && source.body_left().is_some() && client.lends() && source.lends()
                    {
                        source.await_only();
                    }
                }
                None if head_done => source.read_at_most(usize::MAX),
                None => source.read_at_most(shared.head_read_limit()),
            }
            let waits = rules.waiting().and_then(|wait| wait.deadline);
            let content_waits = content.deadline();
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
                cold_path();
                let count = left.min(room);
                let taken = parked!(
                    rarely(async {
                        tokio::select! {
                            biased;
                            taken = shared.splicing.take_before(&from, count, None, deadline) => Some(taken),
                            () = progress.signals.notified(Signal::Changed), if waiting => None,
                        }
                    })
                    .await
                );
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
                        lane.streamer
                            .received(n, buffer_size(shared), filled(shared));
                        shared.states[stream.backend].back.lock().spliced[0] += n as u64;
                        shared.states[stream.backend].h1_back.received(n as u64);
                        let client_side = &shared.states[stream.session.frontend];
                        let sent = |n| {
                            client_side.front.lock().spliced[1] += n as u64;
                            client_side.h1_front.sent(n as u64);
                            progress.client_took.set(Some(crate::clock::now()));
                        };
                        let done = source.is_done();
                        let given = parked!(
                            rarely(splicing::give(pipe, &to, || client_timeout, sent)).await
                        );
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
            let left = forwarding
                .as_ref()
                .and_then(|_| source.unbuffered_body_left());
            let signal = stream.lua_signal.clone().filter(|_| !content.done());
            // Only a filter which can be told something is listened for: the others of a response,
            // as the one of `fcgi-app`, would cost every wait a box.
            let poke = filters.as_ref().and_then(|f| f.poke_asked_for());
            let at_once = (expired || timed_out).then_some(ReadError::TimedOut);
            let read = if signal.is_none() && poke.is_none() {
                parked!(tokio::select! {
                    biased;
                    () = std::future::ready(()), if at_once.is_some() => at_once.map(Err),
                    read = source.fill_before(None, deadline) => Some(read),
                    () = progress.signals.notified(Signal::Changed), if waiting => None,
                })
            } else {
                // Content rules with a function, and filters, have more to wait for.
                parked!(
                    rarely(async {
                        tokio::select! {
                            biased;
                            () = std::future::ready(()), if at_once.is_some() => at_once.map(Err),
                            () = crate::lua::signalled(signal) => {
                                content.rouse();
                                None
                            }
                            read = source.fill_before(None, deadline) => Some(read),
                            () = progress.signals.notified(Signal::Changed), if waiting => None,
                            () = crate::filters::poked(poke) => None,
                        }
                    })
                    .await
                )
            };
            from_read = matches!(read, Some(Ok(_)));
            match read {
                // Nothing but that there is something to read.
                Some(Ok(0)) => {}
                Some(Ok(n)) => {
                    came_short = reserved.is_some_and(|room| n < room);
                    if let Some(forwarding) = &mut forwarding
                        && progress.head_sent.get()
                    {
                        forwarding.read(n, left);
                    }
                    lane.streamer
                        .received(n, buffer_size(shared), filled(shared));
                }
                None => {}
                Some(Err(ReadError::TimedOut))
                    if content.expired()
                        || content.wake().is_some_and(crate::runtime::timer::is_over) => {}
                Some(Err(ReadError::TimedOut))
                    if progress.server_has_time(timeout)
                        && !rules
                            .waiting()
                            .and_then(|wait| wait.deadline)
                            .is_some_and(crate::runtime::timer::is_over) => {}
                Some(Err(ReadError::TimedOut)) => match rules.waiting() {
                    Some(wait) if wait.no_fail => rules.end_waiting(),
                    Some(wait) => {
                        let own_time = wait.deadline.is_some_and(crate::runtime::timer::is_over);
                        stream.entities.gave_up(!own_time);
                        stream.ends.own_wait_expired = own_time;
                        // Not a response the server has failed to give.
                        stream.response_refused = true;
                        let late = Intercept::Error(504, *b"sH");
                        return Err(ResponseError::Rule(late));
                    }
                    None => return Err(ResponseError::ServerTimeout),
                },
                // A rule which waits for the body goes on with what there is.
                Some(Err(ReadError::Failed))
                    if head_done && (rules.waiting().is_some() || !content.done()) =>
                {
                    closed = true;
                }
                Some(Err(ReadError::Failed)) => return Err(ResponseError::ServerClosed),
                Some(Err(ReadError::Closed)) => {
                    cold_path();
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_came_behind_a_head_stays_and_becomes_tunnel_bytes() {
        let mut message = Message::new(1024);
        for block in [Block::EndOfHeaders, Block::Data(b"abc".to_vec())] {
            message.push(block).unwrap();
        }
        message.set_eom();
        let mut head = take_head(&mut message);
        assert!(matches!(head.pop_front(), Some(Block::EndOfHeaders)));
        assert!(head.is_empty());
        as_tunnel(&mut message);
        assert!(message.eom());
        assert!(matches!(message.pop_front(), Some(Block::Tunnel(d)) if d == b"abc"));
        assert!(message.is_empty());
    }
}
