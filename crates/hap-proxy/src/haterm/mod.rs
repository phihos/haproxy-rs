//! `mode haterm`: a frontend which answers every request itself, as the
//! request's URI asks (`process_hstream()`). No analyser sees the request: no
//! content rules, no log line, and only the frontend and the listener count
//! it.

mod content;
mod params;

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;
use std::time::Duration;

use crate::runtime::timer::sleep;
use hap_http::message::{Block, Field, LineFlags, Message, StatusLine};
use hap_http::method::Method;
use tokio::task::yield_now;
use tokio::time::Instant;

use crate::errors;
use crate::log;
use crate::runtime::{counters::Bytes, random};
use crate::server::millis;
use crate::session::ClientMux;
use crate::stream::client::{Client, Request, RequestError, Response, SendError};
use crate::stream::{Outcome, Stream, class};
use crate::trace::haterm::{Hs, Received, flag};

use content::Content;
use params::Params;

/// Pieces of a response sent in a row before others get their turn.
const PIECES_IN_A_ROW: u32 = 8;

/// The streams of haterm in progress, all threads together (`?l=`).
static ACTIVE: AtomicU32 = AtomicU32::new(0);

/// One stream in [`ACTIVE`].
struct Counted;

impl Counted {
    fn new() -> Counted {
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Counted
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How the exchange ended.
enum End {
    /// Both halves are through.
    Done,
    /// The connection goes without another word.
    Close,
    /// With this status in answer, if no response has started.
    Fail(u16),
    /// The response is cut off here (`?a=`), with the connection (`?G=1`).
    Abort(bool),
}

/// What the stream knows of its request and response.
struct Exchange {
    /// When the stream was made, which `X-req` counts from.
    begun: Instant,
    /// The last time the client was heard or took something (`lra`), which
    /// `timeout client` counts from.
    heard: Instant,
    timeout: Option<Duration>,
    /// When the whole request was in.
    ended: Option<Instant>,
    /// Request body bytes so far.
    body: u64,
    /// The response line has been given to the client.
    started: bool,
    /// The request cannot be read further and never ends.
    lost: bool,
    /// Whether the client's leaving is noticed while nothing is read from
    /// it. C's HTTP/1 mux reads on only for the first request of a
    /// connection, or once the stream has asked for more of a request.
    watches: bool,
    /// The client's side had ended when the stream was made, which C's mux
    /// reports before a delayed response is due.
    left: bool,
    /// C's stream would now wait to be told of more of the request, which
    /// only its trace lines show.
    subscribed: bool,
    /// The client has reset the connection while more was read.
    reset: bool,
    /// More of the request was waited for before the response.
    drained: bool,
}

impl Exchange {
    /// What is left of `timeout client`.
    fn left(&self) -> Option<Duration> {
        self.timeout.map(|t| t.saturating_sub(self.heard.elapsed()))
    }
}

/// `hstream_new()` to the end of the stream.
pub(crate) async fn serve<C: Client>(mut stream: Stream<'_>, client: &mut C) -> Outcome {
    // A request of HTTP/2 which cannot be is refused before there is a stream.
    if stream.is_bad_head() {
        return Outcome::Close;
    }
    let shared = stream.shared;
    let frontend = &shared.proxies[stream.session.frontend];
    let _counted = Counted::new();
    let mut exchange = Exchange {
        begun: Instant::now(),
        heard: Instant::now(),
        timeout: millis(frontend.timeouts.client),
        ended: None,
        body: 0,
        started: false,
        lost: false,
        watches: !matches!(stream.session.mux, ClientMux::H1(before) if before > 0),
        left: stream.has_been_abandoned(),
        subscribed: false,
        reset: false,
        drained: false,
    };
    let Some(line) = stream.request.request_line() else {
        return Outcome::Close;
    };
    let mut hs = Hs::default();
    hs.new_stream(shared);
    hs.enter(shared);
    let version = match line.version.as_slice() {
        [_, _, _, _, _, major @ b'1'..=b'3', _, _] => usize::from(major - b'0'),
        _ => 0,
    };
    let params = params::parse(
        &line.uri,
        line.method == Method::Head,
        line.flags.has(LineFlags::VER_11),
        ACTIVE.load(Ordering::Relaxed).saturating_sub(1),
        &mut random,
    );
    let expects = stream.request.find_header(b"expect", None, true).is_some();
    hs.flags = flags(&params) | if expects { flag::EXPECT } else { 0 };
    (hs.req_size, hs.to_write) = (params.size, params.to_write);
    stream.front(|counters| counters.requests[version] += 1);
    let now = shared.clock.now();
    stream.frontend(|counters| counters.request_rate.count(now));
    received(&stream, log::payload(&stream.request));

    let mut request_message = std::mem::replace(&mut stream.request, Message::new(0));
    let end = {
        let (mut request, mut response) = client.split();
        run(
            &stream,
            &params,
            &mut exchange,
            (&mut request_message, expects),
            &mut hs,
            &mut request,
            &mut response,
        )
        .await
    };
    drop(request_message);
    match end {
        End::Done => hs.over(shared),
        End::Close => return Outcome::Close,
        End::Abort(connection) => {
            hs.over(shared);
            if connection {
                client.kill();
            }
            return Outcome::Close;
        }
        End::Fail(status) => {
            if status == 408 {
                if exchange.subscribed {
                    hs.enter(shared);
                }
                hs.timed_out(shared);
                hs.flags |= flag::CONN_ERROR;
            }
            if !exchange.started {
                hs.sent(shared);
                respond_error(&stream, client, status, exchange.timeout).await;
            }
            if status != 408 {
                hs.waiting(shared);
            }
            hs.over(shared);
            // C's HTTP/1 mux reads what a request which is too slow still sends, for
            // the client's time, before it closes.
            if status == 408 {
                let (mut request, response) = client.split();
                let open = !response.multiplexed() && !request.complete();
                if let Some(timeout) = exchange.timeout.filter(|_| open) {
                    pause(&mut request, timeout).await;
                }
            }
            return Outcome::Close;
        }
    }
    let open = {
        let (_, response) = client.split();
        response.complete() && !response.is_tunnel()
    };
    if open && client.keeps_alive() {
        Outcome::KeepAlive
    } else {
        Outcome::Close
    }
}

/// The options of the request as `HS_ST_*` has them.
fn flags(params: &Params) -> u32 {
    let set = |on, bit| if on { bit } else { 0 };
    flag::GOT_HDRS
        | set(params.help, flag::HELP)
        | set(params.chunked, flag::CHUNKED)
        | set(params.drain_after, flag::REQ_AFTER_RES)
        | set(params.random, flag::RANDOM)
        | set(params.no_cache, flag::NO_CACHE)
        | set(params.no_splicing, flag::NO_SPLICING)
        | set(params.etag.is_some(), flag::ETAG)
        | set(params.quiet, flag::QUIET)
        | set(params.abort, flag::ABORT)
        | set(params.abort_connection, flag::ABORT_CONN)
}

/// Reads more of the request in what would be a turn of C's stream, whose
/// lines it writes.
async fn turn<Q: Request>(
    stream: &Stream<'_>,
    request: &mut Q,
    exchange: &mut Exchange,
    hs: &mut Hs,
) -> Result<(), End> {
    let shared = &stream.shared;
    if !shared.logs.trace.on(crate::trace::haterm::SOURCE) {
        return read(stream, request, exchange).await;
    }
    let subscribed = exchange.subscribed;
    if !subscribed {
        hs.receiving(shared);
    }
    let before = exchange.body;
    let result = {
        let mut reading = pin!(read(stream, request, exchange));
        let now = poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx))).await;
        let (waited, result) = match now {
            Poll::Ready(result) => (false, result),
            Poll::Pending => {
                if !subscribed {
                    hs.received(shared, 0, Received::More);
                    hs.leave(shared);
                }
                (true, reading.await)
            }
        };
        (waited || subscribed, result)
    };
    let (woken, result) = result;
    if exchange.reset {
        hs.reset(shared);
        return result;
    }
    if woken && !matches!(result, Err(End::Fail(408))) {
        hs.io_cb(shared);
        hs.enter(shared);
        hs.must_drain(shared);
        hs.receiving(shared);
    }
    let more = exchange.body - before;
    match &result {
        Ok(()) if exchange.ended.is_some() => {
            hs.received(shared, more, Received::All);
            exchange.subscribed = false;
        }
        Ok(()) => {
            hs.received(shared, more, Received::More);
            hs.leave(shared);
            exchange.subscribed = true;
        }
        // The timer wakes the stream, not the multiplexer.
        Err(End::Fail(408)) => exchange.subscribed = true,
        Err(_) => hs.received(shared, more, Received::Failed),
    }
    result
}

/// Request bytes, which count as received from the client and sent to the
/// server, the frontend being both (`hstream_count_bytes_in()`).
fn received(stream: &Stream<'_>, bytes: u64) {
    stream.front(|counters| {
        counters.bytes += Bytes {
            req_in: bytes,
            req_out: bytes,
            ..Bytes::default()
        }
    });
}

fn count_response(stream: &Stream<'_>, status: i32) {
    let status = u16::try_from(status).unwrap_or(0);
    stream.frontend(|counters| counters.responses[class(status)] += 1);
}

/// Sends `message` and counts its bytes (`hstream_count_bytes_out()`).
async fn send<R: Response>(
    stream: &Stream<'_>,
    response: &mut R,
    message: &mut Message,
    exchange: &mut Exchange,
) -> Result<(), SendError> {
    let bytes = log::payload(message);
    let timeout = exchange.timeout.filter(|_| !response.multiplexed());
    response.send(message, 0, timeout).await?;
    exchange.heard = Instant::now();
    stream.front(|counters| {
        counters.bytes += Bytes {
            res_in: bytes,
            res_out: bytes,
            ..Bytes::default()
        }
    });
    Ok(())
}

/// The proxy's own `400` or `408` (`hstream_send_error()`), not the
/// frontend's `errorfile`.
async fn respond_error<C: Client>(
    stream: &Stream<'_>,
    client: &mut C,
    status: u16,
    timeout: Option<Duration>,
) {
    count_response(stream, i32::from(status));
    let Some(mut message) = errors::default_message(status, stream.shared.limits) else {
        return;
    };
    client.close_after();
    let bytes = log::payload(&message);
    let (_, mut response) = client.split();
    if response.send(&mut message, 0, timeout).await.is_ok() {
        stream.front(|counters| {
            counters.bytes += Bytes {
                res_in: bytes,
                res_out: bytes,
                ..Bytes::default()
            }
        });
    }
}

/// Reads more of the request. False once no more is to be had, which the
/// exchange notes as lost.
async fn read<Q: Request>(
    stream: &Stream<'_>,
    request: &mut Q,
    exchange: &mut Exchange,
) -> Result<(), End> {
    exchange.watches = true;
    let mut more = Message::new(stream.shared.message_capacity());
    match request.receive(&mut more, exchange.left()).await {
        Ok(()) => {
            let bytes = log::payload(&more);
            if bytes != 0 {
                exchange.heard = Instant::now();
                received(stream, bytes);
            }
            exchange.body += data_length(&more);
            if request.complete() {
                exchange.ended = Some(Instant::now());
            }
            Ok(())
        }
        Err(RequestError::Closed) => Err(End::Fail(400)),
        // No answer to who has reset.
        Err(RequestError::Reset) => {
            exchange.reset = true;
            Err(End::Close)
        }
        Err(RequestError::TimedOut) => Err(End::Fail(408)),
        // C's mux keeps such a request open and the stream goes on without
        // the rest of it.
        Err(RequestError::Invalid(_)) => {
            exchange.lost = true;
            Ok(())
        }
    }
}

fn data_length(message: &Message) -> u64 {
    message
        .blocks()
        .map(|block| match block {
            Block::Data(data) => data.len() as u64,
            _ => 0,
        })
        .sum()
}

/// Waits `time`, seeing a client which leaves. False if it did.
async fn pause<Q: Request>(request: &mut Q, time: Duration) -> bool {
    tokio::select! {
        biased;
        () = request.gone(None) => false,
        () = sleep(time) => true,
    }
}

/// A response which can never be written: C leaves the stream where it is
/// until the client goes.
async fn stuck<Q: Request>(request: &mut Q) -> End {
    request.gone(None).await;
    End::Close
}

async fn run<Q: Request, R: Response>(
    stream: &Stream<'_>,
    params: &Params,
    exchange: &mut Exchange,
    (head, expects): (&mut Message, bool),
    hs: &mut Hs,
    request: &mut Q,
    response: &mut R,
) -> End {
    let capacity = stream.shared.message_capacity();
    if expects {
        let mut interim = Message::new(capacity);
        let line = status_line(b"HTTP/1.1", 100, b"100", b"continue", LineFlags::XFER_LEN);
        if interim.push(line).is_ok()
            && interim.push(Block::EndOfHeaders).is_ok()
            && send(stream, response, &mut interim, exchange)
                .await
                .is_err()
        {
            return End::Close;
        }
        hs.continued(stream.shared);
        // C's mux sends it before the stream runs again, which may reset. A whole request
        // is answered in the same run (`process_hstream`).
        if !head.eom() {
            yield_now().await;
        }
    }
    let shared = stream.shared;
    if head.eom() {
        // Within one turn of C's loop its clock stands, and `X-req` says 0.
        exchange.ended = Some(exchange.begun);
        hs.no_more_data(shared);
        hs.flags |= flag::EOM_RCVD;
    } else {
        exchange.body = data_length(head);
    }
    // `?A=1`, or `?B=` once its amount is in: the rest comes after.
    let enough = |exchange: &Exchange| {
        params.drain_after || params.max_body >= 0 && exchange.body >= params.max_body as u64
    };
    // Whether the response is due after the stream's first turn.
    let mut later = params.wait != 0;
    // A request which was given up with its head, on a connection which has
    // served one before, gets no answer.
    if exchange.left && !exchange.watches && exchange.ended.is_none() {
        return End::Close;
    }
    if exchange.ended.is_none() && enough(exchange) {
        hs.flags |= flag::REQ_AFTER_RES;
    }
    hs.must_drain(shared);
    let drains = exchange.ended.is_none() && !exchange.lost && !enough(exchange);
    exchange.drained = drains;
    if drains {
        hs.wake_to_drain(shared);
        hs.leave(shared);
        hs.enter(shared);
        hs.must_drain(shared);
    }
    while exchange.ended.is_none() && !exchange.lost && !enough(exchange) {
        later = true;
        if let Err(end) = turn(stream, request, exchange, hs).await {
            return end;
        }
        if exchange.ended.is_some() {
            hs.flags |= flag::EOM_RCVD;
        } else if enough(exchange) {
            hs.flags |= flag::REQ_AFTER_RES;
        }
    }

    let mut began_waiting = None;
    if params.wait != 0 {
        let began = Instant::now();
        let time = Duration::from_millis(u64::try_from(params.wait).unwrap_or(0));
        if exchange.left {
            return End::Close;
        }
        hs.scheduled(shared, !drains);
        hs.leave(shared);
        // Only once the whole request is in is a client's leaving the end.
        if !exchange.watches || exchange.ended.is_none() {
            sleep(time).await;
        } else if !pause(request, time).await {
            return End::Close;
        }
        // The stream's timer also looks at the client's time when it wakes.
        if exchange
            .timeout
            .is_some_and(|t| crate::runtime::timer::is_over(exchange.heard + t))
        {
            return End::Fail(408);
        }
        began_waiting = Some(began);
        hs.enter(shared);
        hs.must_drain(shared);
    }
    let at_once = match respond(
        stream,
        params,
        exchange,
        hs,
        began_waiting,
        request,
        response,
    )
    .await
    {
        Ok(at_once) => at_once,
        Err(end) => return end,
    };
    // A later turn of C's stream which ends the response at once does not ask
    // for the rest of the request: it comes to it when the timer of its first
    // turn runs out.
    if later && at_once && exchange.ended.is_none() && !exchange.lost {
        let Some(timeout) = exchange.timeout else {
            return stuck(request).await;
        };
        if !exchange.drained {
            hs.leave(shared);
        }
        // Since it has sent, which the client has its time from.
        sleep(timeout).await;
        // It has not listened to the client since, so the stream gives it up
        // there. The multiplexer goes on with the connection.
        if !exchange.drained {
            hs.enter(shared);
            hs.timed_out(shared);
            hs.flags |= flag::CONN_ERROR;
            hs.over(shared);
            hs.released = true;
            // C's HTTP/2 mux forgets the stream with it: what the client
            // still sends of the request finds it closed, and trailers end
            // the connection.
            if matches!(stream.session.mux, ClientMux::H2(..)) {
                return End::Close;
            }
        }
    }

    // What is left of the request is read after the response.
    if exchange.ended.is_none() && !exchange.lost {
        if hs.flags & flag::REQ_AFTER_RES != 0 {
            hs.wake_after_response(shared);
        }
        hs.leave(shared);
        hs.enter(shared);
        hs.must_drain(shared);
        exchange.subscribed = false;
    }
    while exchange.ended.is_none() && !exchange.lost {
        if let Err(end) = turn(stream, request, exchange, hs).await {
            return end;
        }
        if exchange.ended.is_some() {
            hs.flags |= flag::EOM_RCVD;
        }
    }
    if exchange.lost {
        return match exchange.left() {
            Some(left) => {
                pause(request, left).await;
                End::Close
            }
            None => stuck(request).await,
        };
    }
    if params.pause != 0 {
        sleep(Duration::from_millis(params.pause.into())).await;
    }
    End::Done
}

fn status_line(version: &[u8], status: u16, code: &[u8], reason: &[u8], flags: u32) -> Block {
    Block::Response(StatusLine {
        flags: LineFlags(LineFlags::IS_RESP | flags),
        status,
        version: version.into(),
        code: code.into(),
        reason: reason.into(),
    })
}

fn header(name: &str, value: impl Into<Vec<u8>>) -> Block {
    Block::Header(Field {
        name: name.into(),
        value: value.into().into(),
    })
}

/// The head of the answer (`hstream_build_http_resp()`), without its end.
fn head_of(
    stream: &Stream<'_>,
    params: &Params,
    exchange: &Exchange,
    waited: Option<Instant>,
) -> Vec<Block> {
    // `ultoa_o()` takes the `int` as an `unsigned long`.
    let code = (params.status as u64).to_string();
    let with_length = !params.chunked && params.announced != 0;
    let version: &[u8] = if params.keep_alive & 4 == 0 {
        b"HTTP/1.0"
    } else {
        b"HTTP/1.1"
    };
    let flags = LineFlags::XFER_LEN | if with_length { LineFlags::CLEN } else { 0 };
    let status = params.status as u16;
    let mut blocks = vec![status_line(version, status, code.as_bytes(), b"", flags)];
    match params.keep_alive & 5 {
        1 => blocks.push(header("connection", "keep-alive")),
        4 => blocks.push(header("connection", "close")),
        _ => {}
    }
    if with_length {
        let length = if params.announced > 0 {
            params.announced as u64
        } else {
            params.size
        };
        blocks.push(header("content-length", length.to_string()));
    }
    if params.no_cache {
        blocks.push(header("cache-control", "no-cache"));
    }
    if let Some(etag) = params.etag {
        blocks.push(header("etag", format!("\"{etag:x}\"")));
    }
    if params.quiet {
        return blocks;
    }
    let asked = match exchange.ended {
        Some(ended) => (ended - exchange.begun).as_micros().to_string(),
        None => "-1".into(),
    };
    blocks.push(header("x-req", format!("time={asked} us")));
    let shared = &stream.shared;
    let node = shared.global.node.as_deref().unwrap_or(&shared.hostname);
    let cache = u8::from(!params.no_cache);
    let chunked = if params.chunked { " chunked," } else { "" };
    let wanted = (i64::from(params.wait) as u64).wrapping_mul(1000);
    let real = waited.map_or(0, |began| began.elapsed().as_micros());
    let rest = format!(
        ", code={code}, cache={cache},{chunked} size={}, time={wanted} us ({real} real)",
        params.size
    );
    blocks.push(header("x-rsp", [b"id=", node, rest.as_bytes()].concat()));
    blocks
}

/// The response: the help page, or the head and the payload in pieces.
async fn respond<Q: Request, R: Response>(
    stream: &Stream<'_>,
    params: &Params,
    exchange: &mut Exchange,
    hs: &mut Hs,
    waited: Option<Instant>,
    request: &mut Q,
    response: &mut R,
) -> Result<bool, End> {
    let capacity = stream.shared.message_capacity();
    let mut message = Message::new(capacity);
    let blocks = if params.help {
        vec![
            status_line(b"HTTP/1.0", 200, b"200", b"", LineFlags::XFER_LEN),
            header("cache-control", "no-cache"),
            header("connection", "close"),
            header("content-type", "text/plain"),
        ]
    } else {
        head_of(stream, params, exchange, waited)
    };
    let fits = blocks
        .into_iter()
        .chain([Block::EndOfHeaders])
        .all(|block| message.push(block).is_ok());
    if !fits {
        return Err(stuck(request).await);
    }
    exchange.started = true;
    if params.help {
        let page = content::help();
        if message.push_data(&page, false) < page.len() {
            return Err(stuck(request).await);
        }
        message.set_eom();
        count_response(stream, 200);
        hs.help(stream.shared);
        return send(stream, response, &mut message, exchange)
            .await
            .map(|()| true)
            .map_err(|_| End::Close);
    }
    count_response(stream, params.status);

    let content = if params.chunked {
        Content::Ones
    } else if params.random {
        Content::Random
    } else {
        Content::Lines
    };
    let status = params.status as u16;
    // To HTTP/1 a response of this status is interim; the muxes of HTTP/2
    // and 3 send what follows it like any other.
    let interim = (100..200).contains(&status) && status != 101 && !response.multiplexed();
    let mut left = params.to_write;
    let mut added = 0;
    let mut in_a_row = 0;
    let mut first = true;
    // A client which leaves ends the response where it stands.
    let watched = exchange.watches && exchange.ended.is_some() && !exchange.left;
    let shared = &stream.shared;
    // Whether C would hand the later pieces to the multiplexer.
    // Whether the head is built in the stream's first turn, which sends
    // nothing more.
    let first_turn = waited.is_none() && !exchange.drained;
    let mut fast = shared.global.tune.zero_copy_forwarding
        && !params.chunked
        && params.piece == 0
        && params.announced != 0;
    loop {
        // `?p=`: no more than a piece at once.
        let most = match u64::from(params.piece) {
            0 => left,
            piece => left.min(piece),
        };
        let taken = if most > 0 && !interim {
            message.push_data(content.next(added, most), false) as u64
        } else {
            0
        };
        left -= taken;
        added += taken;
        // The mux takes no body and no end after an interim response.
        if interim {
            let _ = send(stream, response, &mut message, exchange).await;
            return Err(End::Close);
        }
        let ended = left == 0 && !params.abort;
        if ended {
            message.set_eom();
        }
        // HTTP/1 takes no later piece which does not fit the announced
        // length.
        let misfit = !first
            && !response.multiplexed()
            && !params.chunked
            && u64::try_from(params.announced)
                .is_ok_and(|length| length > 0 && (added > length || ended && added != length));
        if misfit {
            if !ended {
                return Err(stuck(request).await);
            }
            if let Some(timeout) = exchange.timeout {
                pause(request, timeout).await;
                return Err(End::Close);
            }
            return Err(stuck(request).await);
        }
        if first {
            hs.head(shared, taken, ended);
            if first_turn && left > 0 {
                hs.leave(shared);
            }
        } else if fast && matches!(params.status, 204 | 304) {
            fast = false;
            hs.not_forwarded(shared);
            hs.piece(shared, taken, ended);
            if !ended {
                hs.leave(shared);
            }
        } else if fast {
            hs.forwarded(shared, params.to_write, added, ended);
        } else {
            hs.piece(shared, taken, ended);
            if !ended {
                hs.leave(shared);
            }
        }
        if watched && !first {
            tokio::select! {
                biased;
                () = request.gone(None) => return Err(End::Close),
                sent = send(stream, response, &mut message, exchange) => {
                    sent.map_err(|_| End::Close)?;
                }
            }
        } else {
            send(stream, response, &mut message, exchange)
                .await
                .map_err(|_| End::Close)?;
        }
        if ended {
            return Ok(first);
        }
        // The announced length is reached: HTTP/1 is done with the message.
        if !first
            && !response.multiplexed()
            && !params.chunked
            && u64::try_from(params.announced).is_ok_and(|length| length > 0 && added == length)
        {
            return Err(End::Close);
        }
        first = false;
        // Its leaving was known from the start: one read's worth goes out.
        if exchange.left && exchange.ended.is_some() {
            return Err(End::Close);
        }
        if left == 0 {
            return Err(End::Abort(params.abort_connection));
        }
        // With `?G=1` over HTTP/3 what was added before the last piece is out
        // when the connection goes, and the last piece is not.
        if response.multiplexed() && params.abort_connection {
            yield_now().await;
        }
        // With `?p=` the next piece is 0 to 15 ms later.
        let later = match params.piece {
            0 => 0,
            _ => random() >> 28,
        };
        in_a_row += 1;
        if later != 0 {
            hs.pausing(shared);
            sleep(Duration::from_millis(later.into())).await;
            in_a_row = 0;
        } else if in_a_row == PIECES_IN_A_ROW {
            yield_now().await;
            in_a_row = 0;
        }
        message = Message::new(capacity);
    }
}
