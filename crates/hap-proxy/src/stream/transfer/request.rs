//! Sending the request and its body, and reading it from the client.

use super::Signal;
use crate::filters::{Filters, Step};
use crate::h1::spare;
use crate::h1::split::WriteHalf;
use crate::h1::{Passage, WriteError};
use crate::log;
use crate::runtime::Shared;
use crate::runtime::timer::sleep_until;
use crate::server;
use crate::splicing::{self, Lane, Stuck, Taken};
use crate::stream::Stream;
use crate::stream::client::{APPLICATION_KEEPS, Client, Request, RequestError, SendError};
use crate::stream::count::{Forwarding, Mux};
use crate::stream::rarely::rarely;
use crate::stream::turns;
use crate::stream::upstream::Sink;
use hap_http::message::{BLOCK_OVERHEAD, Block, Message};
use hap_net::SpliceHandle;
use hap_net::Transport;
use hap_sample::Direction;
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::task::yield_now;

use super::{Progress, UploadError, rest_of_chunk};

/// Takes what a stream of HTTP/2 has of its request, which the stream has
/// received although nothing was done with it. Returns the bytes, as logs
/// count them.
pub(super) async fn arrived(request: &mut impl Request, shared: &Shared) -> u64 {
    let mut read = 0;
    while !request.complete() {
        let mut sink = Message::new(shared.message_capacity());
        tokio::select! {
            biased;
            received = request.receive(&mut sink, None) => if received.is_err() {
                break;
            },
            // One chance for a connection of several streams to take in
            // what it has read already.
            () = tokio::task::yield_now() => break,
        }
        read += log::payload(&sink);
    }
    read
}

/// Reads and drops what is left of a request whose stream has ended (the mux's
/// `H1_CS_DRAINING`), and says whether all of it came.
pub(in crate::stream) async fn drain_request(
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

/// Takes into `message` what has arrived of the request's body, without
/// waiting, leaving `rewrite` bytes of it free. An error says that what has arrived is no body.
pub(super) async fn receive_arrived<C: Client>(
    client: &mut C,
    message: &mut Message,
    rewrite: usize,
) -> Result<(), RequestError> {
    let (mut request, _) = client.split();
    if request.complete() {
        return Ok(());
    }
    request.keep_free(rewrite);
    tokio::select! {
        biased;
        received = request.receive(message, None) => if let Err(RequestError::Invalid(status)) = received {
            return Err(RequestError::Invalid(status));
        },
        () = std::future::ready(()) => {}
    }
    Ok(())
}

/// Adds to `message` what has arrived of the request's body and there is room for, without
/// waiting. An error says that what has arrived is no body; any other end of the client is met
/// again by whoever waits for the rest.
pub(super) async fn take_in(
    client: &mut impl Request,
    message: &mut Message,
) -> Result<(), RequestError> {
    client.keep_free(0);
    while !client.complete() {
        let (had, room, data) = (message.used(), message.free_data(), message.data_len());
        tokio::select! {
            biased;
            received = client.receive(message, None) => if let Err(RequestError::Invalid(status)) = received {
                return Err(RequestError::Invalid(status));
            },
            () = std::future::ready(()) => {}
        }
        // C: a read which fills all there was room for ends the reading, also where it has
        // left some room by packing the message (`htx_add_data` behind a removed header).
        if message.used() == had || message.data_len() - data >= room {
            break;
        }
    }
    Ok(())
}

/// Takes off `message` the first `passed` bytes of its data, which were forwarded
/// by a read which brought more. The parser has made one block of both.
fn split_forwarded(message: &mut Message, passed: u64) -> Option<Message> {
    let passed = usize::try_from(passed).ok().filter(|&passed| passed != 0)?;
    let more = message.blocks().nth(1).is_some();
    if !matches!(message.blocks().next(), Some(Block::Data(data)) if data.len() > passed || data.len() == passed && more)
    {
        return None;
    }
    let Some(Block::Data(mut data)) = message.pop_front() else {
        return None;
    };
    let behind = data.split_off(passed);
    let mut rest = Message::new(message.capacity());
    let mut first = Message::new(message.capacity());
    // The rooms hold them: they are empty, and no more goes in than came out.
    let _ = first.push(Block::Data(data));
    if !behind.is_empty() {
        let _ = rest.push(Block::Data(behind));
    }
    while let Some(block) = message.pop_front() {
        let _ = rest.push(block);
    }
    *message = rest;
    Some(first)
}

/// Every how many times the filters are asked again it is looked whether the client has given the request up.
const UNWATCHED_ROUNDS: u32 = 16;

/// Takes in all of the request which has arrived and fits a whole buffer.
pub(super) async fn receive_all_arrived<C: Client>(
    client: &mut C,
    message: &mut Message,
) -> Result<(), RequestError> {
    loop {
        let had = message.used();
        let (mut request, _) = client.split();
        let left = request.fill_for_application();
        // C's buffer is filled up only if what is left of the body, or of
        // the chunk, goes into it.
        let room = message.capacity().saturating_sub(had + APPLICATION_KEEPS);
        if left > room as u64 {
            return Ok(());
        }
        drop(request);
        receive_arrived(client, message, APPLICATION_KEEPS).await?;
        if message.used() == had {
            return Ok(());
        }
    }
}

/// Whether the client is by now seen to have closed, without waiting for it. A
/// connection whose stream ended only once that was known keeps nothing, whatever
/// came behind the request (`h1s_must_shut_conn`, `H1C_F_EOS`).
pub(in crate::stream) async fn client_has_left(client: &mut impl Client) -> bool {
    let (mut request, _) = client.split();
    tokio::select! {
        biased;
        () = request.gone(None) => true,
        () = std::future::ready(()) => false,
    }
}

/// Forwards the request, then watches the client until the response is over.
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
pub(super) fn send_request(
    (shared, backend, filters, stream): (
        &Shared,
        usize,
        &Option<Filters>,
        &RefCell<&mut Stream<'_>>,
    ),
    client: &mut impl Request,
    // Borrowed: one taken by value is held twice.
    server: &mut Sink<'_>,
    progress: &Progress,
    client_timeout: Option<Duration>,
) -> impl Future<Output = Result<(), UploadError>> {
    async move {
        let mut server_reads = true;
        let first_chunk = progress.body_follows_head;
        let filtered = filters
            .as_ref()
            .filter(|f| f.filters_data(Direction::Request));
        if matches!(&*server, Sink::H2 { stream, .. } if matches!(**stream, server::handle::Handle::Fcgi(_)))
        {
            let _ = client.fill_for_application();
        }
        let proxied = stream;
        // C writes what has come of the body by the time its server is there
        // together with the head.
        let mut head_waits = Vec::new();
        match &mut *server {
            Sink::H1 {
                server,
                head,
                writer,
                exchange,
                ..
            } => {
                if client.takes_turns() {
                    turns::after_the_others(&progress.request_waits).await;
                }
                let torn = filtered.is_some_and(|f| f.torn(Direction::Request));
                if first_chunk && !torn && !client.complete() && !client.nothing_waits() {
                    head_waits = std::mem::take(head);
                } else {
                    forward_to(server, head, progress, &mut server_reads).await?;
                    progress.server_failed.set(!server_reads);
                    progress.request_sent.set(writer.is_done());
                    spare::give(spare::Use::Head, std::mem::take(head));
                }
                // What the filters passed on before the server was there is one write in C, which may stop
                // within the trailer fields before they are asked again.
                if torn {
                    let server_reads = &mut server_reads;
                    // Made in the box: the message would have its place in every request's wait.
                    rarely(async move {
                        let mut rest = Message::new(shared.message_capacity());
                        // The room holds it: it is empty.
                        let _ = rest.push(crate::filters::torn_trailers());
                        let mut out = Vec::new();
                        // The writer writes the last chunk and fails on the field.
                        let closes = shared.closes(backend);
                        let _ = writer.write(exchange, &mut rest, 0, closes, &mut out);
                        progress.request_cut.set(true);
                        forward_to(server, &out, progress, server_reads).await
                    })
                    .await?;
                    return Err(UploadError::Unwritable { short: false });
                }
            }
            // A multiplexed server's waits are several times as large as HTTP/1's: they have a box.
            Sink::H2 {
                stream,
                first,
                name,
                max_headers,
                drop_trailers,
            } => {
                let (stream, name) = (&**stream, name.as_deref());
                let limits = (*max_headers, *drop_trailers);
                let request = &mut *client;
                let reads = &mut server_reads;
                rarely(async move {
                    let filtered = (filtered, proxied);
                    send_multiplexed(
                        stream, first, name, limits, filtered, request, reads, progress,
                    )
                    .await
                })
                .await?;
            }
        }
        // The head is out: what the second look met before there was a server counts now.
        if let Some(failed) = filtered.and_then(|f| f.take_failed()) {
            return Err(UploadError::Filter(failed));
        }
        // Most requests have no body and no filter: what forwards one is several
        // times as large as all the rest of this, and has a box of its own.
        let mut through = client.complete() && filtered.is_none();
        // So has one whose filters have seen the end already, and of which none can make the end wait.
        if let Some(filters) = filtered
            && client.complete()
            && !filters.scripted()
            && filters.sent_end(Direction::Request)
        {
            let mut stream = stream.borrow_mut();
            let stream: &mut Stream<'_> = &mut stream;
            let step = filters.http_end(Direction::Request, stream);
            through = step.map_err(UploadError::Filter)? == Step::Done;
        }
        if !through {
            let (server, server_reads) = (&mut *server, &mut server_reads);
            let client = &mut *client;
            rarely(async move {
                forward_body(
                    (shared, backend, filtered, stream),
                    client,
                    server,
                    server_reads,
                    progress,
                    client_timeout,
                    (first_chunk, head_waits),
                )
                .await
            })
            .await?;
        }
        progress.request_done.set(true);
        progress.signals.notify_one(Signal::Changed);
        if progress.response_done.get() {
            return Ok(());
        }
        // abortonclose, which HTTP has unless told otherwise
        // C reads a client's end which has come with its request before the
        // server is written to, and passes it on before the connection goes.
        // One await: a wait which spans two would have a place beside all the others of this
        // future, which every request holds while its response is awaited.
        let at_once = {
            let mut left = std::pin::pin!(client.gone(Some(&progress.client_sent)));
            let mut first = true;
            poll_fn(|cx| {
                let first = std::mem::replace(&mut first, false);
                left.as_mut().poll(cx).map(|()| first)
            })
            .await
        };
        if progress.client_unheard.get() || at_once {
            // The server is told all the same, unless the client had sent more
            // which keeps its end from being read, and the response goes on until
            // it ends or `timeout server` does.
            if !progress.client_sent.get()
                && let Sink::H1 { server, .. } = &mut *server
            {
                let _ = server.shutdown().await;
            }
            if progress.client_unheard.get() {
                // Where only the response's end is lost, C still ends the stream at a reset.
                if !progress.end_lost.get() {
                    std::future::pending::<()>().await;
                }
                client.reset().await;
            }
        }
        if progress.client_over.get() {
            progress.signals.notify_one(Signal::ClientGone);
            std::future::pending::<()>().await;
        }
        Err(RequestError::Closed.into())
    }
}

/// The head, and what of the body came with it, to a server whose multiplexer takes messages.
#[allow(clippy::too_many_arguments)]
async fn send_multiplexed(
    stream: &server::handle::Handle,
    first: &mut Message,
    name: Option<&(Vec<u8>, Vec<u8>)>,
    (max_headers, drop_trailers): (usize, bool),
    (filtered, proxied): (Option<&Filters>, &RefCell<&mut Stream<'_>>),
    client: &mut impl Request,
    server_reads: &mut bool,
    progress: &Progress,
) -> Result<(), UploadError> {
    let name = name.map(|(n, v)| (&n[..], &v[..]));
    // C's mux takes the head only once its connection is ready, and what has been read
    // of the body by then goes into the buffer behind it.
    let held = log::payload(first);
    if let server::handle::Handle::Fcgi(request) = stream
        && (request.waited() || client.all_taken().await)
    {
        let waited = request.waited();
        take_in(client, first).await.map_err(|error| match error {
            RequestError::Invalid(status) if waited => UploadError::Refused(status),
            error => error.into(),
        })?;
    }
    if let server::handle::Handle::Fcgi(request) = stream
        && filtered.is_some()
        && client.complete()
    {
        request.request_is_whole();
    }
    let mut result = stream
        .send_head(first, name, max_headers, progress.server_timeout.get())
        .await;
    if let Ok(stream) = proxied.try_borrow() {
        stream.note_carried();
    }
    progress
        .head_unsent
        .set(matches!(result, Err(SendError::TimedOut)));
    if result.is_ok() {
        result = stream
            .send_body(
                first,
                drop_trailers,
                max_headers,
                progress.server_timeout.get(),
            )
            .await;
    }
    *server_reads = written(result)?;
    progress.server_wrote();
    given_up(stream.aborts_request(), *server_reads, progress)?;
    if let server::handle::Handle::Fcgi(request) = stream {
        match request.refusal() {
            Some(crate::fcgi::Refusal::NotWhole) => {
                // C counts what it had taken into the buffer behind the head by then.
                progress
                    .received
                    .set(progress.received.get() + log::payload(first).saturating_sub(held));
                return Err(UploadError::NotWhole);
            }
            Some(crate::fcgi::Refusal::Params) => {
                return Err(UploadError::Unwritable { short: false });
            }
            Some(crate::fcgi::Refusal::Gone) | None => {}
        }
    }
    Ok(())
}

/// The body of the request, or what the filters make of it: from the head
/// having gone to the end of the message.
#[allow(clippy::too_many_arguments)]
async fn forward_body(
    (shared, backend, filtered, stream): (
        &Shared,
        usize,
        Option<&Filters>,
        &RefCell<&mut Stream<'_>>,
    ),
    client: &mut impl Request,
    server: &mut Sink<'_>,
    server_reads: &mut bool,
    progress: &Progress,
    client_timeout: Option<Duration>,
    (mut first_chunk, mut out): (bool, Vec<u8>),
) -> Result<(), UploadError> {
    // The head, which has yet to be sent with what has arrived.
    let mut head_waits = !out.is_empty();
    // How the last read of an HTTP/1 client went on.
    let mut passage = Passage::Stream;
    let mut passed = 0;
    let mut read_yet = false;
    // What has come with the head of a multiplexed client goes out with it in the reference,
    // which does not hold that back.
    let mut with_head = first_chunk && !client.nothing_waits();
    // Of the body of an HTTP/1 client (C: h1_fastfwd).
    let mut forwarding = {
        let server = match &*server {
            Sink::H1 { .. } => None,
            Sink::H2 { stream, .. } => Some(&**stream),
        };
        stream
            .borrow()
            .forwarding(shared, Direction::Request, Mux::of_server(server))
    };
    // As much as a buffer takes may be held back by the filters.
    let limit = shared.message_capacity() - max_rewrite(shared).min(shared.message_capacity());
    // What is held stays in C's buffer, which leaves that much less room for more.
    // A filter's data keeps `tune.maxrewrite` free like any other which has not been passed on.
    let room = || match filtered {
        None => Message::new(shared.message_capacity()),
        Some(f) => Message::new(limit.saturating_sub(f.held(Direction::Request))),
    };
    let mut message = room();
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
    let mut unparsed = 0;
    let mut narrowed = false;
    // When the write went which lost the request's end.
    let mut lost = None;
    loop {
        if std::mem::take(&mut due) {
            // A script sees the response's filters start between this look and what comes of
            // later reads.
            let mut before_response = progress.look_due;
            let more = match filtered {
                None if shared.global.tune.fast_forward && !progress.upgrade_asked => {
                    client.announced()
                }
                _ => 0,
            };
            // Kept over the rounds. Made when needed, as every request would hold its room.
            let space =
                move || limit.saturating_sub(filtered.map_or(0, |f| f.held(Direction::Request)));
            let mut rounds = 0_u32;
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
                        message = room();
                        let given = given.map_err(UploadError::Filter)?;
                        given.map(|given| filters.pace(Direction::Request, given))
                    }
                    None => None,
                };
                // What has gone out makes room: the filters are asked again.
                let again = filtered.is_some_and(|f| f.again(Direction::Request));
                let body = given.as_mut().unwrap_or(&mut message);
                // Filtered, what is written is not what was read. C: stream_process_counters
                if let Some(filters) = filtered {
                    let wrote = log::payload(body) + filters.take_bare(Direction::Request);
                    progress.written.set(progress.written.get() + wrote);
                }
                // Whether these bytes came after the response was through. What
                // came with the head goes out with it in the reference.
                let through = !std::mem::take(&mut first_chunk) && progress.response_done.get();
                match &mut *server {
                    Sink::H1 {
                        server,
                        writer,
                        exchange,
                        ..
                    } => {
                        let with_waiting = std::mem::take(&mut head_waits);
                        if !with_waiting {
                            out.clear();
                        }
                        let torn = filtered.is_some_and(|f| f.torn(Direction::Request));
                        // C sends nothing of a write which fails before it has taken anything.
                        if torn && !body.is_empty() {
                            // The room holds it: it is empty.
                            let _ = body.push(crate::filters::torn_trailers());
                        }
                        let part = match std::mem::take(&mut with_head) {
                            true => Passage::WithHead,
                            false => passage,
                        };
                        // What was forwarded leaves before what the same read brought
                        // behind it through the stream.
                        let mut first = (part == Passage::Forwarded && !body.eom())
                            .then(|| split_forwarded(body, std::mem::take(&mut passed)))
                            .flatten();
                        let mut written = Ok(());
                        let mut part = part;
                        loop {
                            let behind = first.is_none();
                            let now = first.as_mut().unwrap_or(&mut *body);
                            // With more in the same write, the chunk is closed here.
                            let alone = !now.eom() && now.blocks().nth(1).is_none();
                            writer.passes(if alone { part } else { Passage::Stream });
                            written = written.and_then(|()| {
                                writer.write(exchange, now, more, shared.closes(backend), &mut out)
                            });
                            if writer.cut || written.is_err() {
                                progress.request_cut.set(true);
                            }
                            // Part of an unfinished request may wait for more to follow.
                            let wait = !out.is_empty()
                                && writer.holds(exchange, part, progress.no_delay.get());
                            writer.cork(wait);
                            // What could be written before a fault still goes out.
                            let sent = forward_to(server, &out, progress, server_reads).await;
                            writer.cork(false);
                            sent?;
                            if behind {
                                break;
                            }
                            out.clear();
                            first = None;
                            part = Passage::Stream;
                        }
                        if !*server_reads && !progress.response_done.get() {
                            progress.server_failed.set(true);
                        }
                        // With the response through, nothing else would end the stream.
                        if !*server_reads && through {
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
                        if *server_reads {
                            let some = !body.is_empty() || body.eom();
                            let result = stream
                                .send_body(
                                    body,
                                    *drop_trailers,
                                    *max_headers,
                                    progress.server_timeout.get(),
                                )
                                .await;
                            *server_reads = written(result)?;
                            given_up(stream.aborts_request(), *server_reads, progress)?;
                            if some {
                                progress.server_wrote();
                            }
                        }
                        // What the server will not take is read all the same.
                        while body.pop_front().is_some() {}
                    }
                }
                // What has been written out is the room for what is read next, not allocated again.
                if let Some(mut sent) = given.take()
                    && sent.is_empty()
                    && message.is_empty()
                {
                    sent.renew(message.capacity());
                    message = sent;
                }
                if std::mem::take(&mut before_response) {
                    yield_now().await;
                }
                if !again {
                    break;
                }
                // Once a wake, what has been written has made room which what has arrived fills.
                if let Some(filters) = filtered.filter(|f| f.wake_over(Direction::Request))
                    && message.is_empty()
                    && !client.complete()
                {
                    let entry = match filters.apart(Direction::Request) {
                        true => 0,
                        false => BLOCK_OVERHEAD,
                    };
                    let held = filters.held(Direction::Request) + entry;
                    message = Message::new(limit.saturating_sub(held));
                    // A fault is met again by the read which follows. The filters are not asked
                    // about what came with it.
                    if take_in(client, &mut message).await.is_err() {
                        message = Message::new(limit.saturating_sub(held));
                    }
                    progress
                        .received
                        .set(progress.received.get() + log::payload(&message));
                }
                // The filters may move what they hold for long without the client being read, and what
                // they move for one which has given up is dropped. Short drains are not looked at: the
                // read which follows them tells.
                rounds += 1;
                if rounds.is_multiple_of(UNWATCHED_ROUNDS) {
                    // Asked anew each time, as the client is read in between: a turn of the runtime
                    // lets the answer arrive.
                    tokio::select! {
                        biased;
                        () = client.given_up(&space) => return Err(RequestError::Closed.into()),
                        () = yield_now() => {}
                    }
                }
                yield_now().await;
            }
        }
        if lost.is_none() && filtered.is_some_and(|f| f.unending(Direction::Request)) {
            lost = Some(crate::clock::now());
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
            progress.signals.notify_one(Signal::Changed);
        }
        // Where the body passes to an HTTP/1 server with nothing to look at it.
        let spliced = match &*server {
            Sink::H1 {
                writer,
                exchange,
                splice,
                ..
            } if reads && filtered.is_none() && *server_reads && lane.wants() => splice
                .inspect(|_| client.empties(true))
                .zip(writer.body_room(exchange))
                .zip(client.splice_from())
                .map(|((to, room), (from, left))| (to, from, left.min(room))),
            _ => None,
        };
        // Likewise, from one connection of HTTP/1 to the other, once the stream has nothing of the
        // body in hand: it is read straight into what is sent, a buffer of a connection at a time.
        // C: h1_fastfwd
        let lent = match &*server {
            Sink::H1 {
                writer, exchange, ..
            } if reads
                && filtered.is_none()
                && *server_reads
                && !head_waits
                && !lane.wants()
                && forwarding.is_some()
                && message.is_empty()
                && !progress.upgrade_asked
                && !writer.cut
                && writer.trace.is_none() =>
            {
                // Only where the writer has as much to take as the client has to give: a
                // length which a rule has made up is found out on the way through the message.
                writer
                    .body_room(exchange)
                    .zip(client.lendable())
                    .filter(|(room, left)| room == left)
                    .map(|(room, _)| room.min(size as u64) as usize)
            }
            _ => None,
        };
        if spliced.is_none() && !lane.wants() {
            client.empties(false);
        }
        if let Some(filters) = filtered {
            client.filtered(filters.held(Direction::Request));
        }
        let left = forwarding
            .as_ref()
            .and_then(|_| client.unbuffered_body_left());
        // What the chunk under way still takes, buffered or not.
        let under_way = forwarding.as_ref().and_then(|_| client.body_left());
        let received = if head_waits {
            // C's buffer holds the head until then, which leaves that much less room.
            // One look takes all which is there, and leaves the rest of a frame to the next read.
            client.keep_free(progress.head_used);
            tokio::select! {
                biased;
                _ = client.receive(&mut message, None) => {}
                () = std::future::ready(()) => {}
            }
            client.keep_free(0);
            Ok(())
        } else if let Some((to, from, count)) = spliced {
            let taken = take_request(shared, &from, count, client_timeout, progress).await;
            match taken {
                Ok(Taken::Data(pipe)) => {
                    let n = pipe.len();
                    client.pass_body(n as u64);
                    let Sink::H1 { writer, .. } = &mut *server else {
                        unreachable!("only an HTTP/1 server is spliced to");
                    };
                    writer.pass_body(n as u64);
                    progress.received.set(progress.received.get() + n as u64);
                    lane.streamer.received(n, size, filled);
                    let through = progress.response_done.get();
                    let at = stream.borrow().session.frontend;
                    shared.states[at].front.lock().spliced[0] += n as u64;
                    shared.states[at].h1_front.received(n as u64);
                    give_server(shared, backend, pipe, to, progress, server_reads).await?;
                    if !*server_reads && !progress.response_done.get() {
                        progress.server_failed.set(true);
                    }
                    if let Sink::H1 { writer, .. } = &*server
                        && writer.is_done()
                    {
                        progress.request_sent.set(true);
                    }
                    if !*server_reads && through {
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
        } else if let Some(room) = lent {
            out.clear();
            match lend_request(client, &mut out, room, client_timeout, progress).await {
                Ok(n) => {
                    progress.received.set(progress.received.get() + n as u64);
                    if let Some(forwarding) = &mut forwarding
                        && forwarding.read(n, left)
                        && !progress.server_expected.replace(true)
                    {
                        progress.signals.notify_one(Signal::Changed);
                    }
                    lane.streamer.received(n, size, filled);
                    (read_yet, passed, passage) = (true, 0, Passage::Forwarded);
                    let through = progress.response_done.get();
                    let Sink::H1 {
                        server,
                        writer,
                        exchange,
                        ..
                    } = &mut *server
                    else {
                        unreachable!("only for an HTTP/1 server");
                    };
                    writer.pass_body(n as u64);
                    let wait = writer.holds(exchange, passage, progress.no_delay.get());
                    writer.cork(wait);
                    let sent = forward_to(server, &out, progress, server_reads).await;
                    writer.cork(false);
                    sent?;
                    if !*server_reads && !progress.response_done.get() {
                        progress.server_failed.set(true);
                    }
                    if writer.is_done() {
                        progress.request_sent.set(true);
                    }
                    if !*server_reads && through {
                        return Err(UploadError::ServerGone);
                    }
                    continue;
                }
                Err(error) => Err(error),
            }
        } else if reads {
            // An HTTP/2 server's multiplexer has the body read into its own buffer, as much as it
            // takes in one frame.
            let mut framed = false;
            if let Sink::H2 { stream, .. } = &*server
                && filtered.is_none()
                && message.is_empty()
                && *server_reads
                && shared.global.tune.fast_forward
                && let Some(left) = client.body_left()
            {
                let room = stream.reserve(left, progress.server_timeout.get()).await;
                match room {
                    Ok(Some(room)) => {
                        client.receive_for(room);
                        message = Message::new(room + 2 * BLOCK_OVERHEAD);
                        framed = true;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        *server_reads = written(Err(error))?;
                        given_up(stream.aborts_request(), *server_reads, progress)?;
                    }
                }
            }
            narrowed |= framed;
            if !framed && message.is_empty() && std::mem::take(&mut narrowed) {
                message = Message::new(shared.message_capacity());
            }
            unparsed = client.announced();
            tokio::select! {
                biased;
                received = receive(client, &mut message, client_timeout, progress) => received,
                () = turn => Ok(()),
            }
        } else {
            // Only the filter's own time is left to wait for. Where `timeout server` does not end the stream,
            // or no longer can, the client's leaving does, except for an HTTP/1 client with more to send.
            // The response will not wake this side any more.
            let ends_alone = progress.response_done.get() || progress.response_stuck.get();
            // C does not watch such a client while there is no room to read into.
            let unheard = !complete && client.takes_turns();
            let left = async {
                match ends_alone {
                    true if unheard => std::future::pending().await,
                    true => client.gone_unread().await,
                    false => client.gone(None).await,
                }
            };
            // With the response through, `timeout server` ends a request whose end is not told.
            let stalls = progress.response_done.get() && lost.is_some();
            let due = lost
                .zip(progress.server_timeout.get())
                .filter(|_| stalls)
                .map(|(lost, limit)| lost + limit);
            tokio::select! {
                biased;
                () = turn => Ok(()),
                () = async {
                    match due {
                        Some(due) => sleep_until(due).await,
                        None => std::future::pending().await,
                    }
                } => return Err(UploadError::ServerStalled),
                // The response can be through meanwhile, or stuck.
                () = progress.signals.notified(Signal::Answered), if !ends_alone => Ok(()),
                () = left, if ends_alone || progress.server_timeout.get().is_none() => {
                    Err(RequestError::Closed)
                }
            }
        };
        progress.client_hardening.set(Some(client.hardening()));
        // What is left of a chunk, part of which has gone from one connection
        // of HTTP/1 to the other, C passes on without parsing it: what is
        // wrong behind it comes too late.
        if matches!(received, Err(RequestError::Invalid(_)))
            && shared.global.tune.fast_forward
            && filtered.is_none()
            && unparsed != 0
            && let Sink::H1 {
                server,
                writer,
                exchange,
                ..
            } = &mut *server
        {
            let mut rest = rest_of_chunk(&mut message, unparsed);
            progress
                .received
                .set(progress.received.get() + log::payload(&rest));
            out.clear();
            let _ = writer.write(exchange, &mut rest, 0, false, &mut out);
            forward_to(server, &out, progress, server_reads).await?;
        }
        received?;
        let bare_end = message.is_empty() && message.eom() && client.counts_bare_end();
        let got = log::payload(&message).saturating_sub(held) + u64::from(bare_end);
        progress.received.set(progress.received.get() + got);
        let read = client.take_read();
        let ended_data = client.take_ended_data();
        if let Some(forwarding) = &mut forwarding
            && (forwarding.read(read, left) | ended_data)
            && !progress.server_expected.replace(true)
        {
            progress.signals.notify_one(Signal::Changed);
        }
        // What was buffered already goes on as the read which brought it did.
        // Until something more is read, what came with the head is parsed. C has taken
        // no more than it could parse: the rest of data under way it forwards.
        if read == 0 && !read_yet && left.is_some() && !progress.upgrade_asked {
            passage = Passage::Forwarded;
        }
        if read != 0 {
            read_yet = true;
            passed = 0;
            passage = match forwarding.as_ref().map_or(0, Forwarding::passed) {
                0 => Passage::Stream,
                _ if progress.upgrade_asked => Passage::Stream,
                _ => {
                    passed = under_way.unwrap_or(0);
                    Passage::Forwarded
                }
            };
        }
        lane.streamer.received(read, size, filled);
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
    Ok(())
}

pub(super) fn max_rewrite(shared: &Shared) -> usize {
    shared.global.tune.max_rewrite.max(0) as usize
}

/// A QUIC server which has answered and wants no more of the request has
/// ended it, not only stopped reading.
pub(super) fn given_up(aborts: bool, reads: bool, progress: &Progress) -> Result<(), UploadError> {
    if reads || !aborts {
        return Ok(());
    }
    progress.server_failed.set(true);
    // The log then says `SD`, not `SL`.
    progress.request_sent.set(true);
    if progress.response_done.get() {
        return Err(UploadError::ServerGone);
    }
    Ok(())
}

/// Whether a stream of HTTP/2 takes more after what `result` says.
pub(super) fn written(result: Result<(), SendError>) -> Result<bool, UploadError> {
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
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
fn forward_to(
    server: &mut WriteHalf<Transport>,
    mut data: &[u8],
    progress: &Progress,
    reads: &mut bool,
) -> impl Future<Output = Result<(), UploadError>> {
    async move {
        // When the server last took something.
        let mut since = crate::clock::now();
        while *reads && !data.is_empty() {
            let at_once = tokio::select! {
                biased;
                written = server.write(data) => Some(written),
                () = std::future::ready(()) => None,
            };
            // Only a server which is full has the timer set, in a box.
            let written = match at_once {
                Some(written) => written,
                None => match rarely(write_before(server, data, progress, since)).await? {
                    Some(written) => written,
                    None => continue,
                },
            };
            match written {
                Ok(0) | Err(_) => *reads = false,
                Ok(written) => {
                    data = &data[written..];
                    since = crate::clock::now();
                    progress.server_wrote();
                }
            }
        }
        Ok(())
    }
}

/// One write to a server which is full, until `timeout server` from `since`. `None` if that has
/// been changed meanwhile.
async fn write_before(
    server: &mut WriteHalf<Transport>,
    data: &[u8],
    progress: &Progress,
    since: tokio::time::Instant,
) -> Result<Option<std::io::Result<usize>>, UploadError> {
    let limit = progress.server_timeout.get();
    let expired = async {
        match limit {
            Some(limit) => sleep_until(since + limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        written = server.write(data) => Ok(Some(written)),
        () = expired => Err(UploadError::ServerStalled),
        () = progress.signals.notified(Signal::ServerTimeoutChanged) => Ok(None),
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
    let mut since = crate::clock::now();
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

/// [`receive`] of a part of the body which is read straight into `out`.
async fn lend_request(
    client: &mut impl Request,
    out: &mut Vec<u8>,
    room: usize,
    limit: Option<Duration>,
    progress: &Progress,
) -> Result<usize, RequestError> {
    let lent = poll_fn(|context| client.poll_lend(context, out, room));
    let Some(limit) = limit else {
        return lent.await;
    };
    let mut since = crate::clock::now();
    tokio::pin!(lent);
    loop {
        tokio::select! {
            biased;
            result = &mut lent => return result,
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
    let mut since = crate::clock::now();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_forwarded_is_split_from_what_came_behind_it() {
        let data = |bytes: &[u8]| Block::Data(bytes.to_vec());
        let mut message = Message::new(1000);
        message.push(data(b"abcde")).expect("fits");
        let first = split_forwarded(&mut message, 3).expect("split");
        assert_eq!(first.blocks().collect::<Vec<_>>(), [&data(b"abc")]);
        assert_eq!(message.blocks().collect::<Vec<_>>(), [&data(b"de")]);
        // All of it, or none of it, is one write.
        assert!(split_forwarded(&mut message, 2).is_none());
        assert!(split_forwarded(&mut message, 0).is_none());
    }
}
