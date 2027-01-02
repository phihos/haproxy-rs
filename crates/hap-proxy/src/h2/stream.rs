//! A stream of the connection as the stream engine sees it: one more client
//! ([`crate::stream::client`]).
//! C: mux_h2.c: h2_rcv_buf, h2_snd_buf, h2s_snd_fhdrs, h2s_make_data,
//! h2s_make_trailers, h2_shut, h2_detach

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::{timeout, timeout_at};
use hap_http::h1::Hardening;
use hap_http::h2::{
    ResponseState, Room, flag, frame_type, response_frames, response_status, trailer_frames,
};
use hap_http::message::{BLOCK_OVERHEAD, Block, Message};
use hap_http::method::Method;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::Instant;

use super::conn::{Direct, ErrorCode, Link, Phase, State};
use super::demux::{Head, stream_error};
use crate::h1::back_of_queue;
use crate::runtime::Shared;
use crate::session::Session;
use crate::stream::client::{Client, Request, RequestError, Response, SendError};
use crate::stream::{Outcome, Stream};
use crate::trace::h2 as h2t;

/// What the response of a stream takes from the proxies.
#[derive(Debug, Clone, Copy)]
pub struct Sending {
    /// `tune.http.maxhdr`
    pub max_headers: usize,
    /// `option http-drop-response-trailers` of the frontend.
    pub drop_trailers: bool,
    /// `tune.h2.zero-copy-fwd-send` and `tune.disable-fast-forward`: whether the body of a service goes into
    /// frames without its stream.
    pub zero_copy: bool,
}

/// One stream of a connection.
pub struct H2Client {
    link: Link,
    direct: Direct,
    sid: u32,
    sending: Sending,
    /// The whole request has been given out.
    complete: bool,
    tunnel: bool,
    /// A `CONNECT`, whose head is all of its request.
    connect: bool,
    /// How much of the request waited when the client was last heard while
    /// its time was watched, and when that was.
    heard: Option<(usize, Instant)>,
    length: Option<u64>,
    received: u64,
    early: Early,
    /// What the request's buffer takes of a body beside the head.
    room: usize,
    hardening: (Hardening, Hardening),
    response: Sent,
    /// A rule rejected the request: the connection goes with the stream.
    kill: bool,
}

/// What of the body had arrived when the request was taken up. C has it in one
/// buffer of the multiplexer with the head, and moves what fits beside the head
/// first, the rest of one buffer next (`h2_rcv_buf`).
#[derive(Debug, Default, Clone, Copy)]
enum Early {
    /// Beside the head, which takes this much room.
    Head(usize),
    /// At most this many bytes more.
    Rest(usize),
    #[default]
    No,
}

impl Early {
    /// The room of an empty message which the next piece may take.
    fn room(self, message: &Message) -> usize {
        match self {
            // C leaves room for one more block than it needs.
            Early::Head(used) if message.is_empty() => {
                match message.free_data().saturating_sub(used + BLOCK_OVERHEAD) {
                    // Nothing fits beside such a head: the data goes on its own.
                    0 => usize::MAX,
                    room => room,
                }
            }
            Early::Rest(left) => left,
            _ => usize::MAX,
        }
    }

    /// What is left of it once `moved` bytes have gone into `message`.
    fn taken(self, moved: usize, message: &Message) -> Early {
        match self {
            // The multiplexer held one buffer of data.
            Early::Head(_) if moved != 0 => {
                match message.capacity().saturating_sub(BLOCK_OVERHEAD + moved) {
                    0 => Early::No,
                    left => Early::Rest(left),
                }
            }
            Early::Head(used) => Early::Head(used),
            _ => Early::No,
        }
    }
}

/// How far the response is.
#[derive(Debug, Default)]
struct Sent {
    /// Data has been left in the message since it was last empty.
    kept: bool,
    /// Since when data waits for the client.
    waiting: Option<Instant>,
    /// Some of the body has gone out.
    data: bool,
    done: bool,
    tunnel: bool,
    /// Frames the stream has written itself since the others had a turn.
    written: u8,
    /// A service has offered to hand its body past the stream. C then ends the response with a frame
    /// of its own: the data goes by `h2_done_ff`, which sets no END_STREAM.
    forwarded: std::cell::Cell<bool>,
}

/// How many frames of a body a stream writes before the others get a turn. C's `h1_fastfwd`
/// fills two buffers of output in a wake-up, and the next one waits for the output to be sent.
const FRAMES_A_TURN: u8 = 2;

impl H2Client {
    fn new(link: Link, direct: Direct, head: &Head, sending: Sending) -> H2Client {
        let conn = link.borrow();
        let length = conn.streams.get(&head.sid).and_then(|s| {
            // What is still to come and what waits to be taken.
            let declared = s.body_len + s.rx.length as u64;
            s.flags.content_length.then_some(declared)
        });
        drop(conn);
        H2Client {
            link,
            direct,
            sid: head.sid,
            sending,
            complete: head.message.eom(),
            tunnel: false,
            heard: None,
            connect: head
                .message
                .request_line()
                .is_some_and(|line| line.method == Method::Connect),
            length,
            received: 0,
            early: Early::No,
            room: usize::MAX,
            hardening: head.hardening,
            response: Sent::default(),
            kill: false,
        }
    }
}

impl Client for H2Client {
    type Request<'a> = H2Request<'a>;
    type Response<'a> = H2Response<'a>;

    fn split(&mut self) -> (H2Request<'_>, H2Response<'_>) {
        let request = H2Request {
            link: self.link.clone(),
            sid: self.sid,
            complete: &mut self.complete,
            tunnel: &mut self.tunnel,
            connect: self.connect,
            heard: &mut self.heard,
            reserve: 0,
            length: self.length,
            received: &mut self.received,
            early: &mut self.early,
            room: self.room,
            hardening: self.hardening,
        };
        let response = H2Response {
            link: self.link.clone(),
            direct: &self.direct,
            sid: self.sid,
            sending: self.sending,
            sent: &mut self.response,
        };
        (request, response)
    }

    fn keeps_alive(&self) -> bool {
        true
    }

    fn close_after(&mut self) {}

    fn kill(&mut self) {
        self.kill = true;
    }

    fn drains(&self) -> bool {
        false
    }
}

/// A stream's place among those which wait to send.
struct Queued<'a> {
    link: &'a Link,
    sid: u32,
    waiting: bool,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        if self.waiting {
            // It may have been woken by something else than its turn, or
            // given up: the queue moves on.
            let mut conn = self.link.borrow_mut();
            conn.senders.retain(|&s| s != self.sid);
            conn.wake_sender();
        }
    }
}

/// Waits for `notify`, at most `inactivity`. False when that ran out.
async fn wait(notify: &Notify, inactivity: Option<Duration>) -> bool {
    match inactivity {
        Some(limit) => timeout(limit, notify.notified()).await.is_ok(),
        None => {
            notify.notified().await;
            true
        }
    }
}

/// How much of a block which does not fit may be copied off its end, to hand the rest on as
/// it is.
const REST_COPIED: usize = 1024;

/// What [`hand_on`] has moved.
pub(super) enum Handed {
    /// It is left to be copied.
    Nothing,
    /// So much, which leaves the end of the block in its place.
    Part(usize),
    All(usize),
}

/// Moves what was received into `message` without copying it: all of `chunk`, or all but a
/// little of it, where `room` takes as much and it makes a block of its own.
pub(super) fn hand_on(
    message: &mut Message,
    chunk: &mut Vec<u8>,
    room: usize,
    tunnel: bool,
) -> Handed {
    let rest = if chunk.len() <= room {
        Vec::new()
    } else if chunk.len() - room <= REST_COPIED && room >= REST_COPIED {
        chunk.split_off(room)
    } else {
        return Handed::Nothing;
    };
    let length = chunk.len();
    match message.push_owned(std::mem::take(chunk), tunnel) {
        Ok(()) if rest.is_empty() => Handed::All(length),
        Ok(()) => {
            *chunk = rest;
            Handed::Part(length)
        }
        Err(mut back) => {
            back.extend_from_slice(&rest);
            *chunk = back;
            Handed::Nothing
        }
    }
}

pub struct H2Request<'a> {
    link: Link,
    sid: u32,
    complete: &'a mut bool,
    tunnel: &'a mut bool,
    connect: bool,
    heard: &'a mut Option<(usize, Instant)>,
    length: Option<u64>,
    received: &'a mut u64,
    early: &'a mut Early,
    room: usize,
    /// Room which data leaves free in a message.
    reserve: usize,
    hardening: (Hardening, Hardening),
}

/// What one look at the receive queue gave.
enum Taken {
    Something,
    Nothing(std::sync::Arc<Notify>),
    Failed(RequestError),
}

impl H2Request<'_> {
    fn settle(&self) {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        if let Some(stream) = conn.streams.get_mut(&self.sid) {
            stream.settled = true;
            // Trailers may wait for that.
            if stream.rx.length != 0 {
                conn.wake.notify_one();
            }
        }
    }

    /// Whether all there is to take is what the last [`Self::take`] left of a
    /// frame, with more to come. Asked once for each.
    fn only_left_over(&self) -> bool {
        let mut conn = self.link.borrow_mut();
        conn.streams.get_mut(&self.sid).is_some_and(|stream| {
            std::mem::take(&mut stream.left_over)
                && stream.rx.data.len() == 1
                && !stream.flags.end_received
        })
    }

    /// Moves what has arrived into `message`.
    fn take(&mut self, message: &mut Message) -> Taken {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Some(stream) = conn.streams.get_mut(&self.sid) else {
            return Taken::Failed(RequestError::Reset);
        };
        if stream.malformed {
            return Taken::Failed(RequestError::Invalid(400));
        }
        // Either side has reset it: what had arrived is still given out,
        // unless there was more of it than the stream could take.
        let reset =
            stream.flags.reset_received || stream.flags.reset_sent || stream.state == State::Error;
        // An end which leaves `content-length` unmet ends no message (C: h2_frt_transfer_data
        // sets no EOM).
        let short = stream.flags.content_length && stream.body_len != 0;
        let ended = stream.flags.end_received && !short && !*self.complete;
        if reset && (stream.rx.data.is_empty() && !ended && !stream.unparsed || stream.overtaken) {
            return Taken::Failed(RequestError::Reset);
        }
        stream.overtaken = reset && stream.rx.length > self.room;
        let mut moved = 0;
        let limit = self.early.room(message);
        while let Some(chunk) = stream.rx.data.front_mut() {
            let room = message
                .free_data()
                .saturating_sub(self.reserve)
                .min(limit - moved);
            match hand_on(message, chunk, room, *self.tunnel) {
                Handed::Nothing => {}
                Handed::Part(length) => {
                    moved += length;
                    break;
                }
                Handed::All(length) => {
                    moved += length;
                    stream.rx.data.pop_front();
                    continue;
                }
            }
            let offered = &chunk[..chunk.len().min(room)];
            let taken = message.push_data(offered, *self.tunnel);
            moved += taken;
            if taken < chunk.len() {
                chunk.drain(..taken);
                break;
            }
            stream.rx.data.pop_front();
        }
        *self.early = self.early.taken(moved, message);
        if moved != 0 {
            stream.rx.length = stream.rx.length.saturating_sub(moved);
            conn.held = conn.held.saturating_sub(moved);
            *self.received += moved as u64;
            // The demultiplexer may have waited for the room.
            conn.wake.notify_one();
        }
        let rest = !stream.rx.data.is_empty();
        stream.left_over = moved != 0 && rest;
        // The trailers wait in the buffer for the data to be taken.
        if !rest && stream.unparsed && !stream.settled {
            stream.settled = true;
            conn.wake.notify_one();
        }
        if !rest
            && !stream.unparsed
            && ended
            && !*self.tunnel
        {
            if let Some(mut trailers) = stream.rx.trailers.take() {
                while let Some(block) = trailers.pop_front() {
                    // They were read into a message as large.
                    if message.push(block).is_err() {
                        return Taken::Failed(RequestError::Invalid(500));
                    }
                }
            }
            message.set_eom();
            *self.complete = true;
            return Taken::Something;
        }
        if moved != 0 || rest {
            Taken::Something
        } else if *self.tunnel && stream.gone && !stream.unparsed && !stream.flags.end_sent {
            // A connection closed before the response has ended is an abort,
            // whatever had arrived (C: h2s_propagate_term_flags).
            Taken::Failed(RequestError::Reset)
        } else if stream.gone && !stream.unparsed || *self.tunnel && stream.flags.end_received {
            Taken::Failed(RequestError::Closed)
        } else {
            Taken::Nothing(stream.readable.clone())
        }
    }
}

impl Request for H2Request<'_> {
    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError> {
        if *self.complete && !*self.tunnel {
            return Ok(());
        }
        // C: h2_rcv_buf keeps the rest of a frame in the stream's buffer, where
        // the demultiplexer, whose turn comes first, adds what it reads: it
        // goes on with that, in one block.
        if self.only_left_over() {
            yield_now().await;
        }
        loop {
            match self.take(message) {
                Taken::Something => return Ok(()),
                Taken::Failed(error) => return Err(error),
                Taken::Nothing(notify) => {
                    if !wait(&notify, inactivity).await {
                        return Err(RequestError::TimedOut);
                    }
                }
            }
        }
    }

    fn keep_free(&mut self, bytes: usize) {
        self.reserve = bytes;
    }

    fn all_arrived(&self) -> bool {
        let conn = self.link.borrow();
        let stream = conn.streams.get(&self.sid);
        *self.complete || stream.is_some_and(|s| s.flags.end_received && s.rx.length <= self.room)
    }

    fn complete(&self) -> bool {
        *self.complete
    }

    fn announced(&self) -> u64 {
        0
    }

    fn body_size(&self) -> u64 {
        self.length.unwrap_or(*self.received)
    }

    async fn gone(&mut self, sent: Option<&Cell<bool>>) {
        loop {
            let (notify, settled) = {
                let conn = self.link.borrow();
                match conn.streams.get(&self.sid) {
                    Some(stream) if !conn.gone_seen(stream, self.room) => {
                        if let Some(sent) = sent {
                            sent.set(!stream.rx.data.is_empty());
                        }
                        (stream.readable.clone(), stream.settled)
                    }
                    _ => return,
                }
            };
            if settled {
                notify.notified().await;
                continue;
            }
            // Watched for while a connection is opened: that gets one turn
            // of the event loop, which one that is there needs.
            if sent.is_none() {
                yield_now().await;
            }
            self.settle();
        }
    }

    /// C times the client of a stream of HTTP/2 while its request is not
    /// whole and there is room for more of it, from when it was last heard.
    async fn gone_or_idle(
        &mut self,
        limit: Option<Duration>,
        used: usize,
        _attached: bool,
    ) -> bool {
        let whole = *self.complete || self.connect || *self.tunnel;
        let Some(limit) = limit.filter(|_| !whole) else {
            self.gone(None).await;
            return false;
        };
        // The time goes on where an earlier wait left it: a second attempt
        // to connect does not give the client more.
        let (mut seen, mut heard) = self.heard.unwrap_or_else(|| (0, Instant::now()));
        loop {
            let notify = {
                let conn = self.link.borrow();
                match conn.streams.get(&self.sid) {
                    Some(stream) if !conn.gone_seen(stream, self.room) => {
                        if stream.rx.length != seen {
                            (seen, heard) = (stream.rx.length, Instant::now());
                        }
                        *self.heard = Some((seen, heard));
                        let waits = !stream.flags.end_received
                            && stream.rx.length.saturating_add(used) < self.room;
                        (stream.readable.clone(), waits, stream.settled)
                    }
                    _ => return false,
                }
            };
            let (notify, waits, settled) = notify;
            if !settled {
                yield_now().await;
                self.settle();
                continue;
            }
            if !waits {
                notify.notified().await;
            } else if timeout_at(heard + limit, notify.notified()).await.is_err() {
                return true;
            }
        }
    }

    /// Nothing more of the request will be taken, so what is queued of it
    /// hides nothing.
    async fn gone_unread(&mut self) {
        loop {
            let notify = {
                let conn = self.link.borrow();
                match conn.streams.get(&self.sid) {
                    Some(stream) if !stream.gone => stream.readable.clone(),
                    _ => return,
                }
            };
            notify.notified().await;
        }
    }

    fn overtaken(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.sid)
            .is_some_and(|s| s.overtaken || s.gone && s.rx.length > self.room)
    }

    fn nothing_waits(&self) -> bool {
        let conn = self.link.borrow();
        conn.streams
            .get(&self.sid)
            .is_none_or(|stream| stream.rx.data.is_empty())
    }

    fn early(&self) -> usize {
        let conn = self.link.borrow();
        match conn.streams.get(&self.sid) {
            Some(stream) if !*self.tunnel => {
                let waiting: usize = match *self.complete {
                    true => stream.rx.data.iter().map(Vec::len).sum(),
                    false => 0,
                };
                waiting + usize::from(stream.bare_end)
            }
            _ => 0,
        }
    }

    async fn sends_more(&mut self, seen: usize) -> bool {
        loop {
            if self.early() != seen {
                return true;
            }
            let notify = {
                let conn = self.link.borrow();
                match conn.streams.get(&self.sid) {
                    Some(stream) if !stream.gone => stream.readable.clone(),
                    _ => return false,
                }
            };
            notify.notified().await;
        }
    }

    fn tunnel(&mut self) {
        *self.tunnel = true;
    }

    fn hardening(&self) -> (Hardening, Hardening) {
        self.hardening
    }
}

/// Takes the head, which has been sent, off the start of `message`.
pub(super) fn take_head(message: &mut Message) {
    if message.blocks().last() == Some(&Block::EndOfHeaders) {
        // Nothing follows it: all at once.
        message.drain().for_each(drop);
        return;
    }
    while let Some(block) = message.pop_front() {
        if block == Block::EndOfHeaders {
            break;
        }
    }
}

/// Sends `data` of the stream `sid` as DATA frames, as much at a time as the
/// windows allow, and ends the stream with `end`.
pub(super) async fn send_data(
    link: &Link,
    sid: u32,
    data: &[u8],
    end: bool,
    // It is all there is to send, which C hands over with its buffer where that can be done.
    alone: bool,
    // Rather than wait, what the client does not take now is left to the caller.
    leave: bool,
    inactivity: Option<Duration>,
) -> Result<usize, SendError> {
    let mut at = 0;
    loop {
        if data.is_empty() {
            if end {
                turn(link, sid, false, inactivity).await?;
                end_frame(link, sid);
            }
            return Ok(0);
        }
        if leave && link.borrow().would_wait(sid) {
            return Ok(at);
        }
        {
            let conn = link.borrow();
            if conn.traced()
                && let Some(stream) = conn.streams.get(&sid)
            {
                if i64::from(conn.peer_window) + stream.window <= 0 {
                    conn.trace(&h2t::STREAM_WINDOW_0_FLOW_CONTROLLED_8798, Some(sid));
                } else if conn.window <= 0 {
                    conn.trace(
                        &h2t::CONNECTION_WINDOW_0_STREAM_FLOW_CONTROLLED_8804,
                        Some(sid),
                    );
                }
            }
        }
        turn(link, sid, true, inactivity).await?;
        let mut conn = link.borrow_mut();
        let Some(stream) = conn.streams.get(&sid) else {
            return Err(SendError::Gone);
        };
        let window = (i64::from(conn.peer_window) + stream.window).min(conn.window);
        let most = (conn.peer_frame_size as usize)
            .min(conn.config.bufsize - hap_http::h2::FRAME_HEADER_SIZE)
            .min(conn.data_room() - hap_http::h2::FRAME_HEADER_SIZE)
            .min(window.max(0) as usize);
        if most == 0 {
            continue;
        }
        // C: h2s_make_data: a frame is cut where the buffer ends, but for one which would take the
        // buffer of its message along and finds too much in the last one.
        let (header, size) = (hap_http::h2::FRAME_HEADER_SIZE, conn.config.bufsize);
        let whole = alone && at == 0 && data.len() <= most;
        let room = conn.tail_room();
        let waits = conn.pending();
        let too_much = whole
            && waits != 0
            && !(data.len() + header <= size.saturating_sub(waits)
                && (waits <= size / 4 || data.len() <= size / 4 && data.len() + header <= room));
        let room = if too_much || room <= header {
            conn.new_buffer();
            size
        } else {
            room
        };
        let part = &data[at..data.len().min(at + most.min(room - header))];
        // C gives away its buffer where one block is all there is to send,
        // and says so.
        if conn.traced() && at == 0 && part.len() == data.len() {
            let site = if conn.pending() == 0 {
                &h2t::SENT_DATA_FRAME_ZERO_COPY
            } else {
                &h2t::SMALL_DATA_PRESENT_IN_OUTPUT_BUFFER_APPENDING
            };
            conn.trace(site, Some(sid));
        }
        at += part.len();
        let last = at == data.len();
        let flags = if last && end { flag::END_STREAM } else { 0 };
        conn.frame(frame_type::DATA, flags, sid, part);
        conn.stream_output = true;
        conn.window -= part.len() as i64;
        if let Some(stream) = conn.streams.get_mut(&sid) {
            stream.window -= part.len() as i64;
        }
        if last && end {
            conn.end_sent(sid);
            conn.trace(&h2t::ES_FLAG_SET_ON_OUTGOING_FRAME, Some(sid));
        }
        conn.wake.notify_one();
        conn.wake_sender();
        if last {
            return Ok(at);
        }
    }
}

/// Waits until the stream `sid` takes data of a body of which `left` bytes are announced, and says
/// how many of them it takes in one frame now: what the windows allow and the last buffer of output
/// has room for.
/// C: h2_nego_ff
pub(super) async fn frame_room(
    link: &Link,
    sid: u32,
    left: u64,
    inactivity: Option<Duration>,
) -> Result<usize, SendError> {
    // C writes each frame as it is made: the connection does so first. Behind one frame which has
    // filled its buffer the next is the same either way, and the two leave in one write.
    let wait = {
        let conn = link.borrow();
        let pending = conn.pending();
        pending != 0
            && (pending > conn.config.bufsize || conn.tail_room() > hap_http::h2::FRAME_HEADER_SIZE)
    };
    if wait {
        back_of_queue().await;
    }
    turn(link, sid, true, inactivity).await?;
    let mut conn = link.borrow_mut();
    let conn = &mut *conn;
    let Some(stream) = conn.streams.get(&sid) else {
        return Err(SendError::Gone);
    };
    let window = (i64::from(conn.peer_window) + stream.window).min(conn.window);
    let size = usize::try_from(left)
        .unwrap_or(usize::MAX)
        .min(conn.peer_frame_size as usize)
        .min(window.max(0) as usize);
    let header = hap_http::h2::FRAME_HEADER_SIZE;
    let bufsize = conn.config.bufsize;
    // C: a buffer with little room left is not filled up.
    let free = bufsize.saturating_sub(conn.pending());
    let mut room = conn.tail_room();
    // [`turn`] has seen to it that the last buffer has room where there is no other.
    if !conn.buffers_taken() && (free < size && free < bufsize / 4 || room <= header) {
        conn.new_buffer();
        room = bufsize;
    }
    Ok(size.min(room - header))
}

/// Puts what has not been sent of a block back ahead of what `message` holds. Of the room only
/// the `free` bytes are there for more: C does not move what is left in its buffer to the front,
/// so what a head and the data already sent took stays taken until all is gone
/// (`htx_cut_data_blk`).
fn keep_rest(message: &mut Message, data: &[u8], tunnel: bool, ended: bool, free: usize) {
    let mut rest = Message::new(message.capacity());
    rest.push_data(data, tunnel);
    while let Some(block) = message.pop_front() {
        // It has all been in a message of this size.
        let _ = rest.push(block);
    }
    let mut kept = Message::new(rest.used() + free);
    while let Some(block) = rest.pop_front() {
        // They were counted.
        let _ = kept.push(block);
    }
    if ended {
        kept.set_eom();
    }
    *message = kept;
}

/// An empty DATA frame which ends the stream.
fn end_frame(link: &Link, sid: u32) {
    let mut conn = link.borrow_mut();
    if conn
        .streams
        .get(&sid)
        .is_some_and(|s| !s.flags.end_sent && s.state != State::Closed)
    {
        conn.frame(frame_type::DATA, flag::END_STREAM, sid, &[]);
        conn.stream_output = true;
        conn.end_sent(sid);
        conn.trace(&h2t::ES_FLAG_SET_ON_OUTGOING_FRAME, Some(sid));
        conn.wake.notify_one();
        conn.wake_sender();
    }
}

/// Waits until the client can take something of the stream `sid`; `data` is
/// whether the windows have to be open. The stream waits its turn behind those
/// which wait already.
pub(super) async fn turn(
    link: &Link,
    sid: u32,
    data: bool,
    inactivity: Option<Duration>,
) -> Result<(), SendError> {
    // Leaves the queue however the wait ends, so that all in it wait.
    let mut queued = Queued {
        link,
        sid,
        waiting: false,
    };
    loop {
        let notify = {
            let mut conn = link.borrow_mut();
            let conn = &mut *conn;
            let Some(stream) = conn.streams.get(&sid) else {
                return Err(SendError::Gone);
            };
            // C's haterm answers a client which has only closed its side,
            // where a DATA frame had come with that or only empty ones: the
            // error reaches it once it reads, and the answer can still be sent.
            let gone = conn.unsendable(stream) && !(conn.haterm && stream.data_framed);
            if conn.phase >= Phase::Error
                || gone
                || matches!(stream.state, State::Error | State::Closed)
            {
                return Err(SendError::Gone);
            }
            let notify = stream.writable.clone();
            let open = !data || i64::from(conn.peer_window) + stream.window > 0;
            let room = if data {
                conn.window > 0 && conn.data_room() > hap_http::h2::FRAME_HEADER_SIZE
            } else {
                !conn.output_full()
            };
            let first = queued.waiting || conn.senders.is_empty();
            if open && room && first {
                return Ok(());
            }
            if open {
                if !conn.senders.contains(&sid) {
                    conn.senders.push_back(sid);
                }
                queued.waiting = true;
            }
            // The queue moves whenever there is room: a stream behind
            // others does not rely on them to be woken.
            if !open || room {
                conn.wake_sender();
            }
            notify
        };
        if !wait(&notify, inactivity).await {
            return Err(SendError::TimedOut);
        }
    }
}

pub struct H2Response<'a> {
    link: Link,
    direct: &'a Direct,
    sid: u32,
    sending: Sending,
    sent: &'a mut Sent,
}

impl H2Response<'_> {
    /// The largest DATA frame which an empty buffer takes of a service's body.
    fn frame_most(&self) -> usize {
        let conn = self.link.borrow();
        (conn.peer_frame_size as usize).min(conn.config.bufsize - hap_http::h2::FRAME_HEADER_SIZE)
    }

    /// The message cannot be put into HTTP/2: the stream is reset.
    fn unwritable(&self) -> SendError {
        stream_error(
            &mut self.link.borrow_mut(),
            self.sid,
            ErrorCode::InternalError,
        );
        SendError::Unwritable
    }

    /// Writes what `message` holds. With `leave` the data which the client takes no now stays.
    /// C: h2_snd_buf
    async fn send_parts(
        &mut self,
        message: &mut Message,
        leave: bool,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        enum Next {
            Head,
            Data,
            Trailers,
            Other,
        }
        let ended = message.eom();
        let free = message.free();
        loop {
            let next = match message.blocks().next() {
                None => break,
                Some(Block::Response(_)) => Next::Head,
                Some(Block::Data(_) | Block::Tunnel(_)) => Next::Data,
                Some(Block::Trailer(_) | Block::EndOfTrailers) => Next::Trailers,
                Some(_) => Next::Other,
            };
            match next {
                Next::Head => {
                    // What follows the head keeps the end of the message.
                    self.head(message, inactivity).await?;
                    if ended && !message.is_empty() {
                        message.set_eom();
                    }
                }
                Next::Data => {
                    let Some(Block::Data(data) | Block::Tunnel(data)) = message.pop_front() else {
                        break;
                    };
                    let (skip, tunnel) = {
                        let conn = self.link.borrow();
                        let Some(stream) = conn.streams.get(&self.sid) else {
                            return Err(SendError::Gone);
                        };
                        let tunnel = stream.flags.tunnel;
                        (stream.flags.bodyless_response && !tunnel, tunnel)
                    };
                    let end = ended
                        && message.is_empty()
                        && !tunnel
                        && !self.sent.tunnel
                        && !self.sent.forwarded.get();
                    let data: &[u8] = if skip { &[] } else { &data };
                    let alone = message.is_empty();
                    let taken =
                        send_data(&self.link, self.sid, data, end, alone, leave, inactivity)
                            .await?;
                    if taken > 0 {
                        self.sent.waiting = None;
                        self.sent.data = true;
                    }
                    if taken < data.len() {
                        // Bytes added to the data take nothing besides, which a block of ours
                        // is asked room for: given once.
                        let more = if std::mem::replace(&mut self.sent.kept, true) {
                            0
                        } else {
                            BLOCK_OVERHEAD
                        };
                        keep_rest(message, &data[taken..], tunnel, ended, free + more);
                        return Ok(());
                    }
                    self.sent.done |= end;
                    self.sent.kept = false;
                }
                Next::Trailers => {
                    turn(&self.link, self.sid, false, inactivity).await?;
                    let room = self.room(true);
                    let Ok(frames) = trailer_frames(
                        message,
                        self.sending.drop_trailers,
                        self.sending.max_headers,
                        room,
                    ) else {
                        return Err(self.unwritable());
                    };
                    while message.pop_front().is_some() {}
                    // Only a HEADERS frame says the size of the table.
                    let head = frames.get(3) == Some(&frame_type::HEADERS);
                    self.queue(&frames);
                    if head {
                        self.said_table_size();
                    }
                    {
                        let mut conn = self.link.borrow_mut();
                        if head {
                            conn.trace(&h2t::SENT_TRAILERS_HEADERS_FRAME, Some(self.sid));
                        }
                        conn.end_sent(self.sid);
                    }
                    self.sent.done = true;
                }
                Next::Other => {
                    message.pop_front();
                }
            }
        }
        // The end came with nothing to carry it.
        if ended && !self.sent.done && !self.sent.tunnel {
            // Data behind an interim head ends with an empty frame too.
            let sent = self.sent.data
                || self
                    .link
                    .borrow()
                    .streams
                    .get(&self.sid)
                    .is_some_and(|s| s.flags.headers_sent);
            if sent {
                turn(&self.link, self.sid, false, inactivity).await?;
                end_frame(&self.link, self.sid);
                self.sent.done = true;
            }
        }
        if self.sent.done {
            self.link.borrow_mut().write_now(self.direct);
        }
        Ok(())
    }

    fn room(&self, end_stream: bool) -> Room {
        let conn = self.link.borrow();
        Room {
            stream: self.sid,
            end_stream,
            table_size_update: conn.table_size_update && !conn.table_size_said,
            capacity: conn.config.bufsize,
            max_frame_size: conn.peer_frame_size as usize,
        }
    }

    fn queue(&self, frames: &[u8]) {
        let mut conn = self.link.borrow_mut();
        conn.filling(frames.len());
        conn.out.extend_from_slice(frames);
        conn.stream_output = true;
        conn.wake.notify_one();
        conn.wake_sender();
    }

    fn said_table_size(&self) {
        let mut conn = self.link.borrow_mut();
        if conn.table_size_update {
            conn.table_size_said = true;
        }
    }

    /// The head at the start of `message`, which is taken off it
    /// (`h2s_snd_fhdrs`).
    async fn head(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let Some(Block::Response(line)) = message.blocks().next() else {
            return Err(self.unwritable());
        };
        let state = {
            let conn = self.link.borrow();
            let Some(stream) = conn.streams.get(&self.sid) else {
                return Err(SendError::Gone);
            };
            ResponseState {
                extended_connect: stream.flags.extended_connect,
                tunnel: stream.flags.tunnel,
            }
        };
        let Ok(status) = response_status(line, state) else {
            return Err(self.unwritable());
        };
        turn(&self.link, self.sid, false, inactivity).await?;
        let ended = message.eom();
        let last = message
            .blocks()
            .position(|b| *b == Block::EndOfHeaders)
            .is_some_and(|at| at + 1 == message.blocks().count());
        let interim = status.status < 200;
        let tunnel = state.tunnel && !interim && !status.tunnel_aborted;
        let end = ended && last && !interim && !tunnel;
        let Ok(frames) = response_frames(
            message,
            status.status,
            self.sending.max_headers,
            self.room(end),
        ) else {
            let conn = self.link.borrow();
            conn.trace(
                &h2t::HEADERS_TOO_LARGE_TO_FIT_IN_AN_EMPTY_BUFFER,
                Some(self.sid),
            );
            drop(conn);
            return Err(self.unwritable());
        };
        {
            let conn = self.link.borrow();
            if conn.traced() {
                let head = message.blocks().next();
                conn.trace_head(&h2t::SENT_RESPONSE, Some(self.sid), head);
            }
        }
        take_head(message);
        self.queue(&frames);
        self.said_table_size();
        let mut conn = self.link.borrow_mut();
        if let Some(stream) = conn.streams.get_mut(&self.sid) {
            stream.flags.more_data |= status.more_data && !tunnel;
            stream.flags.bodyless_response |= status.bodyless;
            stream.flags.headers_sent |= !interim;
            if status.tunnel_aborted {
                stream.flags.tunnel = false;
                stream.flags.tunnel_aborted = true;
            }
        }
        if tunnel {
            self.sent.tunnel = true;
        }
        if end {
            conn.trace(&h2t::SETTING_ES_ON_HEADERS_FRAME, Some(self.sid));
            conn.end_sent(self.sid);
            self.sent.done = true;
        }
        Ok(())
    }
}

impl Response for H2Response<'_> {
    async fn send(
        &mut self,
        message: &mut Message,
        _announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        self.send_parts(message, false, inactivity).await
    }

    async fn send_available(
        &mut self,
        message: &mut Message,
        _announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        self.send_parts(message, true, inactivity).await
    }

    async fn writable(&mut self, inactivity: Option<Duration>) -> Result<(), SendError> {
        let since = *self.sent.waiting.get_or_insert_with(crate::clock::now);
        let left = inactivity.map(|t| t.saturating_sub(since.elapsed()));
        turn(&self.link, self.sid, true, left).await
    }
    fn complete(&self) -> bool {
        self.sent.done || self.sent.tunnel
    }

    fn is_tunnel(&self) -> bool {
        self.sent.tunnel
    }

    async fn reserve(
        &mut self,
        left: u64,
        inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        if self
            .link
            .borrow()
            .streams
            .get(&self.sid)
            .is_none_or(|s| s.flags.bodyless_response || !s.flags.headers_sent)
        {
            return Ok(None);
        }
        if self.sent.written >= FRAMES_A_TURN {
            self.sent.written = 0;
            back_of_queue().await;
        }
        frame_room(&self.link, self.sid, left, inactivity)
            .await
            .map(Some)
    }

    fn body_room(&self) -> Option<u64> {
        let conn = self.link.borrow();
        let stream = conn.streams.get(&self.sid)?;
        if !self.sending.zero_copy
            || !stream.flags.headers_sent
            || stream.flags.bodyless_response
            || stream.flags.tunnel
        {
            return None;
        }
        drop(conn);
        self.sent.forwarded.set(true);
        Some(self.frame_most() as u64)
    }

    async fn body_frame(
        &mut self,
        left: u64,
        inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        turn(&self.link, self.sid, true, inactivity).await?;
        let mut conn = self.link.borrow_mut();
        let Some(stream) = conn.streams.get(&self.sid) else {
            return Err(SendError::Gone);
        };
        let window = (i64::from(conn.peer_window) + stream.window).min(conn.window);
        let header = hap_http::h2::FRAME_HEADER_SIZE;
        let mut take = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(conn.peer_frame_size as usize)
            .min(conn.config.bufsize - header)
            .min(window.max(0) as usize);
        // Where it gets no further buffer the frame is cut.
        if conn.buffers_taken() {
            take = take.min(conn.data_room().saturating_sub(header));
        }
        // C writes each frame as it is made, so none is cut for what still waits: it begins a
        // buffer of its own, and leaves with the one before.
        if conn.pending() != 0 && (header + 1..take + header).contains(&conn.tail_room()) {
            conn.new_buffer();
        }
        Ok(Some(take))
    }

    async fn send_body(
        &mut self,
        data: &[u8],
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        send_data(&self.link, self.sid, data, false, false, false, inactivity).await?;
        self.sent.waiting = None;
        self.sent.data = true;
        Ok(())
    }

    /// Not where the connection is traced, which says of each frame where it came from.
    fn lends(&self) -> bool {
        !self.link.borrow().traced()
    }

    fn forward(
        &mut self,
        room: usize,
        fill: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> Result<(), SendError> {
        let mut conn = self.link.borrow_mut();
        let Some(stream) = conn.streams.get(&self.sid) else {
            return Err(SendError::Gone);
        };
        let tunnel = stream.flags.tunnel || self.sent.tunnel;
        let mut end = false;
        let sent = conn.data_from(self.sid, room, |out| {
            end = fill(out) && !tunnel;
            end
        });
        if sent == 0 {
            return Ok(());
        }
        conn.stream_output = true;
        conn.window -= sent as i64;
        if let Some(stream) = conn.streams.get_mut(&self.sid) {
            stream.window -= sent as i64;
        }
        if end {
            conn.end_sent(self.sid);
            self.sent.done = true;
        }
        conn.wake_sender();
        self.sent.data = true;
        self.sent.waiting = None;
        self.sent.kept = false;
        // Alone on its connection the stream writes the frame itself: that task is only woken
        // for what is left, so that a frame costs no turn of it.
        // C: h2_done_ff, whose wake-up of the tasklet is all the frame's way out
        conn.write_now(self.direct);
        if !conn.out.is_empty() {
            conn.wake.notify_one();
        } else {
            self.sent.written += 1;
        }
        Ok(())
    }

    fn multiplexed(&self) -> bool {
        true
    }

    fn takes_interim(&self) -> bool {
        true
    }

    fn no_delay(&mut self) {}

    fn early_data(&mut self) {}

    async fn finish(&mut self) {
        end_frame(&self.link, self.sid);
    }
}

/// Serves the request `head` and then lets its stream go.
///
/// Not an `async fn`, whose future would hold what it is given twice.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold its arguments twice"
)]
pub fn serve(
    link: Link,
    direct: Direct,
    head: Head,
    shared: Arc<Shared>,
    mut session: Session,
    sending: Sending,
) -> impl Future<Output = ()> {
    async move {
        let room = shared
            .message_capacity()
            .saturating_sub(shared.global.tune.max_rewrite.max(0) as usize + head.message.used());
        let (gone, malformed) = {
            let mut conn = link.borrow_mut();
            if let Some(stream) = conn.streams.get_mut(&head.sid) {
                stream.started = true;
            }
            conn.streams.get(&head.sid).map_or((true, false), |stream| {
                (conn.gone_seen(stream, room), stream.malformed)
            })
        };
        let mut client = H2Client::new(link.clone(), direct, &head, sending);
        client.room = room;
        let sid = head.sid;
        let mut head = head;
        // What has arrived of a request given up is part of it, as it is of C's
        // buffer.
        if gone && !malformed {
            let mut conn = link.borrow_mut();
            if let Some(stream) = conn.streams.get_mut(&sid) {
                let mut left_over = false;
                // As much as the request's buffer takes (C: h2_rcv_buf).
                let mut space = room.saturating_sub(BLOCK_OVERHEAD);
                while let Some(chunk) = stream.rx.data.pop_front() {
                    let part = &chunk[..chunk.len().min(space)];
                    let taken = head.message.push_data(part, false);
                    space -= taken;
                    left_over |= taken != chunk.len();
                }
                // A body cut short never ends the message.
                let short = left_over || stream.flags.content_length && stream.body_len != 0;
                if stream.flags.end_received && !short {
                    head.message.set_eom();
                }
            }
        }
        let waits = link
            .borrow()
            .streams
            .get(&sid)
            .is_some_and(|s| !s.rx.data.is_empty());
        if waits {
            client.early = Early::Head(head.message.used());
        }
        let complete = head.message.eom();
        // A request which turned out bad before it was looked at is refused as
        // one which could not be read.
        let had = crate::log::payload(&head.message);
        let message = if malformed {
            Message::new(shared.message_capacity())
        } else {
            head.message
        };
        // `mode haterm` never shuts a request's side, which the others do once
        // the response is complete.
        let haterm = shared.proxies[session.frontend].haterm;
        let session = &mut session;
        let lent = &shared;
        let make = move || {
            let mut stream = Stream::new(lent, session, message, false);
            if malformed {
                stream.refuse_head();
                // What was read of it counts all the same.
                stream.record.bytes_in = had;
            }
            // The client has given up before the request was looked at: the rules
            // run but nothing is sent.
            if gone && !malformed {
                stream.abandoned_by_client(complete);
            }
            stream
        };
        let outcome = Stream::run_made(make, &mut client).await;
        detach(&link, sid, client.kill, outcome, haterm);
    }
}

/// The stream of the application is over (`h2_shut`, `h2_detach`): the client
/// is told how, if it does not know.
fn detach(link: &Link, sid: u32, kill: bool, outcome: Outcome, haterm: bool) {
    let mut conn = link.borrow_mut();
    let conn = &mut *conn;
    if let Outcome::Drop(ttl) = outcome {
        conn.silent_drop = Some(ttl);
    }
    let usable = !conn.goaway_failed;
    if let Some(stream) = conn.streams.get(&sid)
        && usable
        && stream.state != State::Closed
        && !stream.flags.reset_sent
    {
        let flags = stream.flags;
        if kill && !conn.goaway_sent && !conn.goaway_failed {
            conn.trace(&h2t::STREAM_WANTS_TO_KILL_THE_CONNECTION, Some(sid));
            conn.fail(ErrorCode::EnhanceYourCalm);
            conn.end_reset(sid, ErrorCode::EnhanceYourCalm);
            conn.close(sid);
        } else if stream.state == State::Error {
            let code = stream.error;
            let site = if flags.more_data {
                &h2t::SHUTW_BEFORE_END_OF_DATA_SENDING_CANCEL
            } else {
                &h2t::NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT_6265
            };
            conn.trace(site, Some(sid));
            conn.end_reset(sid, code);
            conn.close(sid);
        } else if !flags.end_sent {
            if flags.headers_sent && !flags.more_data {
                conn.frame(frame_type::DATA, flag::END_STREAM, sid, &[]);
                conn.end_sent(sid);
            } else {
                let (code, site) = if flags.more_data {
                    let site = &h2t::SHUTW_BEFORE_END_OF_DATA_SENDING_CANCEL;
                    (ErrorCode::Cancel, site)
                } else {
                    let site = &h2t::NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT_6265;
                    (ErrorCode::RefusedStream, site)
                };
                conn.trace(site, Some(sid));
                conn.end_reset(sid, code);
                conn.close(sid);
            }
        }
        // The response is complete and the request is not: it is not wanted.
        if !haterm
            && conn
                .streams
                .get(&sid)
                .is_some_and(|s| s.state == State::HalfClosedLocal)
        {
            conn.end_reset(sid, ErrorCode::NoError);
            conn.close(sid);
        }
    }
    conn.close(sid);
    if let Some(stream) = conn.streams.remove(&sid) {
        conn.held = conn.held.saturating_sub(stream.rx.length);
    }
    conn.attached = conn.attached.saturating_sub(1);
    conn.senders.retain(|&s| s != sid);
    conn.closed_streams = true;
    conn.wake_sender();
    conn.wake.notify_one();
}

#[cfg(test)]
mod early_tests {
    use super::{Early, Handed, hand_on};
    use hap_http::message::{Block, Message};

    #[test]
    fn a_block_which_fills_the_message_is_handed_on() {
        let mut message = Message::new(4000);
        let mut chunk = vec![b'a'; 4000];
        let room = message.free_data();
        let start = chunk.as_ptr();
        let Handed::Part(moved) = hand_on(&mut message, &mut chunk, room, false) else {
            panic!("a part");
        };
        assert_eq!((moved, chunk.len()), (room, 4000 - room));
        let Some(Block::Data(data)) = message.blocks().next() else {
            panic!("data");
        };
        assert_eq!(data.as_ptr(), start);
        // What would extend the block is left to be copied.
        assert!(matches!(
            hand_on(&mut message, &mut chunk, 100, false),
            Handed::Nothing
        ));
        assert_eq!(chunk.len(), 4000 - room);
        // Much more than the room takes is not worth moving.
        let mut chunk = vec![0; 9000];
        let mut empty = Message::new(4000);
        assert!(matches!(
            hand_on(&mut empty, &mut chunk, 2000, false),
            Handed::Nothing
        ));
    }

    #[test]
    fn what_waited_is_moved_as_c_moves_it() {
        let message = Message::new(16344);
        // Beside a head of 71 bytes, then the rest of one buffer of data.
        let early = Early::Head(71);
        assert_eq!(early.room(&message), 16257);
        let early = early.taken(16257, &message);
        assert_eq!(early.room(&message), 79);
        assert_eq!(early.taken(79, &message).room(&message), usize::MAX);
        // A head which leaves no room must not hold the body back.
        assert_eq!(Early::Head(16340).room(&message), usize::MAX);
    }
}
