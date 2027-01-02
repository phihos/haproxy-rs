//! The request side of a stream with filters before a server is connected to, and what ends both sides.
//! C: http_ana.c and stream.c: the filter analysers among the others (`AN_REQ_FLT_*`, `AN_RES_FLT_END`)

use crate::runtime::timer::sleep_until;
use crate::stream::rarely::rarely;
use hap_http::message::{Block, Message};
use hap_sample::Direction;
use hap_stick::Event;
use std::cell::{Cell, RefCell};
use std::time::Duration;
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

use super::Stream;
use super::client::{Client, Request, Response as _};
use super::phases::{self, Intercept, Woken};
use crate::filters::{self, Facts, Failed, Step, Which};
use crate::log;
use crate::lua::Wake;

/// Returns once the poller has been asked. `yield_now` alone returns at once where the calling task has been
/// woken meanwhile, so a task which nothing else wakes does it.
async fn poller_asked() {
    // Nothing aborts that task, and it cannot panic.
    let _ = spawn_local(yield_now()).await;
}

/// How a filter which fails ends a stream still in its request's analysis: `state` is the second letter of
/// the termination state.
pub(super) fn request_failure<'a>(
    stream: &mut Stream<'_>,
    failed: Failed,
    state: u8,
) -> Intercept<'a> {
    match failed {
        Failed::Error => Intercept::Error(400, [b'P', state]),
        Failed::Refused => Intercept::Error(400, [b'L', state]),
        Failed::Reply(message) => Intercept::Made(message, *b"LR"),
        Failed::Closed => {
            stream.close_without_status();
            Intercept::Abort(*b"LR")
        }
    }
}

/// When a filter which waits for the request is to be asked again.
fn wake(stream: &Stream<'_>, direction: Direction) -> Wake {
    let at = stream.filters.as_ref().and_then(|f| f.wake(direction));
    match at {
        Some(at) => {
            let left = at.saturating_duration_since(Instant::now());
            Wake::After(left.as_millis() as u64 + 1)
        }
        None => Wake::Event,
    }
}

/// Holds the request for a filter which answered `filter.WAIT`.
async fn wait<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    deadline: &mut Option<Instant>,
) -> Result<(), Intercept<'a>> {
    let wake = wake(stream, Direction::Request);
    let end = match phases::lua_wait(stream, client, wake, deadline).await {
        Ok(Woken::Turn) => return Ok(()),
        Ok(Woken::Gone) => Intercept::Abort(*b"CR"),
        Ok(Woken::Late) => Intercept::Abort(*b"cR"),
        Err(end) => end,
    };
    if let Some(filters) = stream.filters.clone() {
        filters.interrupt(stream);
    }
    Err(end)
}

/// What the filters do before the analyser `bit` (`flt_pre_analyze`).
pub(super) async fn pre_analyze<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    bit: u32,
) -> Result<(), Intercept<'a>> {
    if stream.filters.as_ref().is_none_or(|f| !f.hooked()) {
        return Ok(());
    }
    rarely(async move {
        let mut deadline = None;
        while let Some(filters) = stream.filters.clone() {
            match filters.pre_analyze(bit, stream) {
                Ok(Step::Done) => break,
                Ok(Step::Wait) => wait(stream, client, &mut deadline).await?,
                Err(failed) => return Err(request_failure(stream, failed, b'R')),
            }
        }
        Ok(())
    })
    .await
}

/// The frontend's filters come with the stream, and see the request before anything else does
/// (`flt_stream_init`, `AN_REQ_FLT_START_FE`).
pub(super) async fn start<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> Result<(), Intercept<'a>> {
    let shared = stream.shared;
    let frontend = stream.session.frontend;
    match filters::attach(shared, frontend, stream) {
        Ok(filters) => stream.filters = filters,
        Err(_) => return Err(Intercept::Abort(*b"IC")),
    }
    analyse(stream, client, Which::Frontend).await
}

async fn analyse<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    which: Which,
) -> Result<(), Intercept<'a>> {
    let Some(filters) = stream.filters.clone() else {
        return Ok(());
    };
    // Only one which has to wait costs the room for waiting.
    match filters.start(which, stream) {
        Ok(Step::Done) => return Ok(()),
        Ok(Step::Wait) => {}
        Err(failed) => return Err(request_failure(stream, failed, b'R')),
    }
    rarely(async move {
        let mut deadline = None;
        loop {
            wait(stream, client, &mut deadline).await?;
            let Some(filters) = stream.filters.clone() else {
                return Ok(());
            };
            match filters.start(which, stream) {
                Ok(Step::Done) => return Ok(()),
                Ok(Step::Wait) => {}
                Err(failed) => return Err(request_failure(stream, failed, b'R')),
            }
        }
    })
    .await
}

/// The backend is chosen: its filters join and see the request (`flt_set_stream_backend`,
/// `AN_REQ_FLT_START_BE`).
pub(super) async fn set_backend<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> Result<(), Intercept<'a>> {
    let shared = stream.shared;
    let (frontend, backend) = (stream.session.frontend, stream.backend);
    let mut filters = stream.filters.take();
    let attached = filters::attach_backend(shared, &mut filters, frontend, backend, stream);
    stream.filters = filters;
    if attached.is_err() {
        return Err(Intercept::Abort(*b"IC"));
    }
    if let Some(filters) = &stream.filters {
        filters.switched();
    }
    if backend == frontend {
        return Ok(());
    }
    analyse(stream, client, Which::Backend).await
}

/// The request's head is about to be forwarded: what the filters make of it
/// (`AN_REQ_HTTP_INNER`, `AN_REQ_FLT_HTTP_HDRS`).
pub(super) async fn headers<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> Result<(), Intercept<'a>> {
    let Some(filters) = stream.filters.clone() else {
        return Ok(());
    };
    filters.request_selected(&mut stream.request);
    if ask_headers(stream, &filters)? == Step::Done {
        return Ok(());
    }
    rarely(async move {
        let mut deadline = None;
        loop {
            wait(stream, client, &mut deadline).await?;
            if ask_headers(stream, &filters)? == Step::Done {
                return Ok(());
            }
        }
    })
    .await
}

/// Shows the filters the request's head. One which has none has nothing to show.
fn ask_headers<'a>(
    stream: &mut Stream<'_>,
    filters: &filters::Filters,
) -> Result<Step, Intercept<'a>> {
    let Some(line) = stream.request.request_line() else {
        return Ok(Step::Done);
    };
    let facts = Facts {
        method: line.method,
        request_11: line.flags.has(hap_http::message::LineFlags::VER_11),
        status: 0,
        body_size: stream.body_sizes[0],
        compressing: false,
    };
    filters
        .headers(Direction::Request, facts, stream)
        .map_err(|failed| request_failure(stream, failed, b'R'))
}

/// Takes what the request has of its body through the filters, before a server is connected to
/// (`http_request_forward_body`). The rest follows as it comes.
pub(super) async fn body<'a, C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
) -> Result<(), Intercept<'a>> {
    let Some(filters) = stream.filters.clone() else {
        return Ok(());
    };
    // The frames which the client of a multiplexed connection sent behind its head are read before C's
    // stream first runs. One chance for the connection to take them in: a filter which is asked with
    // nothing may not stand it.
    if client.split().1.multiplexed()
        && !client.split().0.complete()
        && !stream.request.blocks().any(|b| matches!(b, Block::Data(_)))
        && filters.filters_data(Direction::Request)
    {
        rarely(take_behind_head(stream, client)).await;
    }
    let mut message = std::mem::take(&mut stream.request);
    let filtered = filters.payload(Direction::Request, &mut message, Some(stream), false);
    match filtered {
        Ok(Some(filtered)) => stream.request = filtered,
        Ok(None) => stream.request = message,
        Err(failed) => {
            stream.request = message;
            return Err(body_failure(stream, failed, b'R'));
        }
    }
    // What has been passed on makes room, for which the filters are asked again.
    let passed = log::payload(&stream.request) > 0;
    // One which gives more than it takes has filled the room there is.
    if passed
        && filters.filters_data(Direction::Request)
        && !filters.expands(Direction::Request)
        && !client.split().0.complete()
        && !filters.sent_end(Direction::Request)
        // The room for reading is taken only by a request which has more to come.
        && !rarely(look_again(stream, client, &filters)).await
    {
        return Ok(());
    }
    if !filters.sent_end(Direction::Request) {
        return Ok(());
    }
    match filters.http_end(Direction::Request, stream) {
        Ok(Step::Done) => return Ok(()),
        Ok(Step::Wait) => {}
        Err(failed) => return Err(body_failure(stream, failed, b'H')),
    }
    rarely(async move {
        let mut deadline = None;
        loop {
            wait(stream, client, &mut deadline).await?;
            if !filters.sent_end(Direction::Request) {
                return Ok(());
            }
            match filters.http_end(Direction::Request, stream) {
                Ok(Step::Done) => return Ok(()),
                Ok(Step::Wait) => {}
                Err(failed) => return Err(body_failure(stream, failed, b'H')),
            }
        }
    })
    .await
}

/// Adds what has arrived of the request's body to its head, without waiting for it.
async fn take_behind_head<C: Client>(stream: &mut Stream<'_>, client: &mut C) {
    poller_asked().await;
    let had = log::payload(&stream.request);
    let (mut request, _) = client.split();
    request.keep_free(stream.shared.global.tune.max_rewrite.max(0) as usize);
    tokio::select! {
        biased;
        // What is no body is met again by whoever reads on.
        _ = request.receive(&mut stream.request, None) => {}
        () = std::future::ready(()) => {}
    }
    stream.body_sizes[0] = request.body_size();
    // The head has been counted already.
    stream.record.bytes_in += log::payload(&stream.request) - had;
}

/// Reads what has arrived meanwhile and asks the filters about it, for the room which what they passed on has
/// made. False if one failed, which is told later.
async fn look_again<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    filters: &filters::Filters,
) -> bool {
    // What has been forwarded no longer counts against `tune.maxrewrite`, so that much more of what has
    // arrived goes in before they are asked (`channel_recv_limit`).
    // C fills what the message leaves of its buffer (`channel_recv_max`), less what is left of
    // `tune.maxrewrite` once what waits to be written is counted against it.
    let used = stream.request.used();
    let reserve = (stream.shared.global.tune.max_rewrite.max(0) as usize).saturating_sub(used);
    let free = stream
        .shared
        .message_capacity()
        .saturating_sub(used + reserve + filters.held(Direction::Request));
    let mut more = Message::new(free);
    // A socket which was read in full says that there is more only once the poller has been asked.
    if !client.split().0.complete() {
        poller_asked().await;
    }
    let mut asked = false;
    loop {
        let had = more.used();
        let (mut request, _) = client.split();
        if request.complete() {
            break;
        }
        request.keep_free(0);
        tokio::select! {
            biased;
            _ = request.receive(&mut more, None) => {}
            () = std::future::ready(()) => {}
        }
        if more.used() == had {
            // The first read takes what the client's connection has in hand. What is behind it in the socket
            // may take one more turn of the poller.
            if std::mem::replace(&mut asked, true) {
                break;
            }
            poller_asked().await;
        }
    }
    // The filters are not asked about a read with a fault in it (`HTX_FL_PARSING_ERROR`). What
    // ends the stream for it is the connecting, which comes next.
    if client.split().0.found_bad().is_some() {
        return true;
    }
    stream.record.bytes_in += log::payload(&more);
    stream.body_sizes[0] = client.split().0.body_size();
    // C writes to a server which is there at once before it reads this, and keeps for a retry only what
    // is whole by then. What the filters make of both reads still goes out as one.
    // C: sc_conn_send
    if (!more.is_empty() || more.eom()) && !client.split().1.multiplexed() && !stream.no_l7_retry {
        (stream.no_l7_retry, stream.read_late) = (true, true);
    }
    // What came in is followed by one more look, at the wake which the writing of it makes. With
    // nothing read there is no look: nothing has happened to the channel.
    // An end which comes by itself has happened to it too.
    let rounds = if more.is_empty() && !more.eom() { 0 } else { 2 };
    for _ in 0..rounds {
        match filters.payload(Direction::Request, &mut more, Some(stream), false) {
            Ok(Some(mut given)) => {
                let ends = given.eom();
                while let Some(block) = given.pop_front() {
                    // The message has its room: it held this a moment ago. Data joins the block
                    // which is not written yet.
                    match block {
                        Block::Data(data) => {
                            stream.request.push_data(&data, false);
                        }
                        block => {
                            let _ = stream.request.push(block);
                        }
                    }
                }
                // The end which came with it is written with it.
                if ends {
                    stream.request.set_eom();
                }
            }
            // None looks at the body any more: it goes on as it came.
            Ok(None) => {
                let ends = more.eom();
                while let Some(block) = more.pop_front() {
                    let _ = stream.request.push(block);
                }
                if ends {
                    stream.request.set_eom();
                }
                break;
            }
            // C has written what was passed on before this look (see `send_request`).
            Err(failed) => {
                filters.fail_later(failed);
                return false;
            }
        }
    }
    // What this gave is written once the server is there, after which they are asked once more. With no
    // round made they are still to see the request once its head is written.
    if rounds > 0 && !filters.moved(Direction::Request) {
        filters.looked_again();
    }
    // The head is in front of all this until the server is there, so a body which was taken out leaves
    // C's buffer no block of its own to carry the end. The body of an HTTP/2 client comes in frames
    // behind the head, which C has mostly written by then.
    let (_, response) = client.split();
    if !response.multiplexed() || response.over_quic() {
        let _ = filters.take_bare(Direction::Request);
    }
    true
}

/// A filter's failure over the body, which C has as a bad request (`return_bad_req`).
fn body_failure<'a>(stream: &mut Stream<'_>, failed: Failed, state: u8) -> Intercept<'a> {
    if matches!(failed, Failed::Error) {
        stream.front(|c| c.failed_requests += 1);
    }
    request_failure(stream, failed, state)
}

/// Both directions are through, or the stream ends (`AN_REQ_FLT_END`, `AN_RES_FLT_END`): every filter is
/// told. None waits, but one which asks for it: then the direction which is left to [`end`] is given.
pub(crate) fn end_at_once(stream: &mut Stream<'_>) -> Option<Direction> {
    let filters = stream.filters.clone()?;
    filters.last_look(stream);
    for direction in [Direction::Request, Direction::Response] {
        if let Ok(Step::Wait) = filters.end_analyze(direction, stream) {
            return Some(direction);
        }
    }
    filters.release();
    None
}

/// [`end_at_once`] with the waiting.
pub(crate) async fn end(stream: &mut Stream<'_>) {
    if let Some(from) = end_at_once(stream) {
        end_waiting(stream, from).await;
    }
}

/// The rest of [`end_at_once`], from the filter which waits, which is asked again only at the time it has
/// named.
pub(super) async fn end_waiting(stream: &mut Stream<'_>, from: Direction) {
    let Some(filters) = stream.filters.clone() else {
        return;
    };
    let mut waits = true;
    for direction in [Direction::Request, Direction::Response] {
        if direction != from && waits {
            continue;
        }
        // The one which `from` names has been asked already.
        let mut step = match std::mem::take(&mut waits) {
            true => Ok(Step::Wait),
            false => filters.end_analyze(direction, stream),
        };
        while let Ok(Step::Wait) = step {
            let Some(at) = filters.wake(direction) else {
                break;
            };
            sleep_until(at).await;
            step = filters.end_analyze(direction, stream);
        }
    }
    filters.release();
}

/// Ends a stream whose response is all with the client but, its end lost in the filters
/// (`Body::unending`), is never over for C's analyser: at `timeout client`, or at once with `SD`
/// where the server's close has come with the end. A client which closes its side meanwhile changes
/// nothing. Without `timeout client` there is no end to wait for, and the client's leaving, which only
/// the request's side hears of, ends the stream. C: http_ana.c: http_response_forward_body
pub(super) async fn end_unseen(
    stream: &RefCell<&mut Stream<'_>>,
    (client_unheard, end_lost): (&Cell<bool>, &Cell<bool>),
    server_shut: bool,
    client_timeout: Option<Duration>,
) {
    client_unheard.set(client_timeout.is_some());
    end_lost.set(true);
    if !server_shut {
        match client_timeout {
            Some(limit) => sleep_until(Instant::now() + limit).await,
            None => std::future::pending().await,
        }
    }
    let mut stream = stream.borrow_mut();
    if server_shut {
        stream.count_tracked(Event::HttpFail);
        stream.end(b"SD");
    } else {
        stream.end(b"cD");
    }
    if let Some(filters) = &stream.filters {
        filters.completed(Direction::Response, stream.assigned);
    }
}
