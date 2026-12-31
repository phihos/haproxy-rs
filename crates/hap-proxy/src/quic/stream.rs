//! A request stream as the stream engine sees it: one more client
//! ([`crate::stream::client`]).
//! C: mux_quic.c: qcm_strm_rcv_buf, qcm_strm_snd_buf, qcm_strm_shut,
//! qcm_strm_detach; h3.c: h3_snd_buf, h3_resp_headers_send,
//! h3_resp_data_send, h3_resp_trailers_send, h3_lclose

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::{timeout, timeout_at};
use hap_http::h1::Hardening;
use hap_http::h3::{self, Code, LocalAction, LocalClose};
use hap_http::message::{Block, LineFlags, Message};
use hap_http::method::Method;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::Instant;

use super::conn::Link;
use super::qmux::Wire;
use super::streams::{App, Head};
use crate::runtime::Shared;
use crate::session::Session;
use crate::session::recycled::recycled;
use crate::stream::client::{Client, Request, RequestError, Response, SendError};
use crate::stream::{Outcome, Stream};
use crate::trace::quic::{h3 as h3trace, qcm};
use hap_quic::recovery::Time;

/// What the response of a stream takes from the proxies and the settings.
#[derive(Debug, Clone, Copy)]
pub(super) struct Sending {
    /// `tune.http.maxhdr`
    pub(super) max_headers: usize,
    /// `option http-drop-response-trailers` of the frontend.
    pub(super) drop_trailers: bool,
    /// The room of one buffer of the stream (`tune.bufsize`).
    pub(super) room: usize,
}

/// How far the response is.
#[derive(Debug, Default, Clone, Copy)]
struct Sent {
    /// Something of it has been given to the mux.
    any: bool,
    /// Its final head has.
    head: bool,
    done: bool,
    tunnel: bool,
    /// Its length is told by its end (`HTX_SL_F_XFER_LEN` unset).
    unknown_length: bool,
    /// The server's mux hands the body on by itself.
    fast_forwards: bool,
    /// Its length is in its head (`Content-Length`).
    sized: bool,
}

struct H3Client {
    link: Link,
    id: u64,
    sending: Sending,
    /// The whole request has been given out.
    complete: bool,
    tunnel: bool,
    method: Method,
    length: Option<u64>,
    received: u64,
    hardening: (Hardening, Hardening),
    /// `tune.maxrewrite`
    rewrite: usize,
    /// What was decoded together with the head, not yet given out.
    early: Message,
    /// Request data which did not fit into the message it was taken for.
    left: Vec<u8>,
    response: Sent,
    /// A rule rejected the request: the connection goes with the stream.
    kill: bool,
    /// What of the request had arrived when the client was last timed, and since when.
    heard: Option<(u64, Instant)>,
}

impl Client for H3Client {
    type Request<'a> = H3Request<'a>;
    type Response<'a> = H3Response<'a>;

    fn split(&mut self) -> (H3Request<'_>, H3Response<'_>) {
        let request = H3Request {
            link: self.link.clone(),
            id: self.id,
            complete: &mut self.complete,
            tunnel: &mut self.tunnel,
            length: self.length,
            received: &mut self.received,
            hardening: self.hardening,
            early: &mut self.early,
            left: &mut self.left,
            // A request which is not yet forwarded keeps room for rules to
            // write into (`channel_recv_max()`).
            reserve: self.rewrite,
            heard: &mut self.heard,
        };
        let response = H3Response {
            link: self.link.clone(),
            id: self.id,
            sending: self.sending,
            method: self.method,
            sent: &mut self.response,
        };
        (request, response)
    }

    /// The connection's task reads for the handshake; what ends the
    /// connection ends the wait.
    async fn handshake_done(&mut self, early: &hap_net::EarlyData) -> bool {
        // C: qcc_wait_for_hs() wakes the streams which wait for more of their
        // request. One which has all of a body it was sent by then is not
        // woken, until something else wakes it.
        let (length, received, complete) = (self.length, self.received, self.complete);
        let (link, id) = (self.link.clone(), self.id);
        let (mut request, _) = self.split();
        tokio::select! {
            biased;
            () = early.completed() => {
                let body = length.map_or(received > 0, |length| length > 0);
                let ended = || {
                    let conn = link.borrow();
                    let stream = conn.app.as_ref().and_then(|app| app.streams.get(&id));
                    stream.is_some_and(|stream| stream.ended)
                };
                if body && (complete || ended()) {
                    request.gone(None).await;
                }
                true
            }
            () = request.gone(None) => false,
        }
    }

    fn keeps_alive(&self) -> bool {
        true
    }

    fn close_after(&mut self) {}

    fn kill(&mut self) {
        self.kill = true;
    }

    fn fail_connection(&mut self) {
        let mut conn = self.link.borrow_mut();
        conn.closing = Some(Code::H3_INTERNAL_ERROR);
        // The CONNECTION_CLOSE says it all, nothing of this stream.
        conn.killed = true;
        conn.wake.notify_one();
    }

    fn drains(&self) -> bool {
        false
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

struct H3Request<'a> {
    link: Link,
    id: u64,
    complete: &'a mut bool,
    tunnel: &'a mut bool,
    length: Option<u64>,
    received: &'a mut u64,
    hardening: (Hardening, Hardening),
    early: &'a mut Message,
    left: &'a mut Vec<u8>,
    /// Room which data leaves free in a message.
    reserve: usize,
    /// [`H3Client::heard`].
    heard: &'a mut Option<(u64, Instant)>,
}

/// What one look at the decoded request gave.
enum Taken {
    Something,
    Nothing(std::rc::Rc<Notify>),
    Failed(RequestError),
}

impl H3Request<'_> {
    /// Moves what has been decoded into `message`.
    fn take(&mut self, message: &mut Message) -> Taken {
        let mut link = self.link.borrow_mut();
        let conn = &mut *link;
        let Some(app) = conn.app.as_mut() else {
            return Taken::Failed(RequestError::Closed);
        };
        let Some(stream) = app.streams.get_mut(&self.id) else {
            return Taken::Failed(RequestError::Reset);
        };
        let mut moved = 0;
        // Whether some of the body was among it.
        let mut data = false;
        loop {
            if !self.left.is_empty() {
                let room = message.free_data().saturating_sub(self.reserve);
                let offered = &self.left[..self.left.len().min(room)];
                let taken = message.push_data(offered, *self.tunnel);
                self.left.drain(..taken);
                moved += taken;
                data |= taken != 0;
                if !self.left.is_empty() {
                    break;
                }
            }
            // Trailers do not come together with the body before them.
            if data && trailers_next(self.early, &stream.message) {
                break;
            }
            let Some(block) = self
                .early
                .pop_front()
                .or_else(|| stream.message.pop_front())
            else {
                break;
            };
            match block {
                Block::Data(data) | Block::Tunnel(data) => *self.left = data,
                // A tunnel has no trailers.
                _ if *self.tunnel => moved += 1,
                // They were decoded into a message as large.
                block => {
                    if message.push(block).is_err() {
                        return Taken::Failed(RequestError::Invalid(500));
                    }
                    moved += 1;
                }
            }
        }
        *self.received += moved as u64;
        stream.late_trailers = data && trailers_next(self.early, &stream.message);
        let rest = !self.left.is_empty() || !self.early.is_empty() || !stream.message.is_empty();
        let ended = stream.message.eom() || stream.ended && !*self.tunnel;
        let reset = stream.reset || stream.stopped || stream.failed;
        let readable = stream.readable.clone();
        if moved != 0 {
            // The decoding may have waited for the room.
            let mux = conn.quic.streams();
            if let Err(code) = app.receive(mux, self.id) {
                conn.closing = Some(code);
            }
            conn.wake.notify_one();
            if data
                && !rest
                && let Some(stream) = app.streams.get_mut(&self.id)
            {
                stream.late_trailers = trailers_next(self.early, &stream.message);
            }
        }
        if !rest && ended && !*self.complete && !*self.tunnel {
            message.set_eom();
            *self.complete = true;
            return Taken::Something;
        }
        if moved != 0 || rest {
            Taken::Something
        } else if reset {
            Taken::Failed(RequestError::Reset)
        } else if conn.gone || *self.tunnel && ended {
            Taken::Failed(RequestError::Closed)
        } else {
            Taken::Nothing(readable)
        }
    }
}

/// Whether trailers are what is taken next.
fn trailers_next(early: &Message, decoded: &Message) -> bool {
    let next = early.blocks().next().or_else(|| decoded.blocks().next());
    matches!(next, Some(Block::Trailer(_) | Block::EndOfTrailers))
}

impl H3Request<'_> {
    /// [`H3Stream::late_trailers`], once.
    fn late_trailers(&self) -> bool {
        let mut link = self.link.borrow_mut();
        let stream = link.app.as_mut().and_then(|a| a.streams.get_mut(&self.id));
        stream.is_some_and(|s| std::mem::take(&mut s.late_trailers))
    }
}

impl Request for H3Request<'_> {
    fn counts_bare_end(&self) -> bool {
        true
    }

    /// C times the client of a stream of HTTP/3 as that of one of HTTP/2: while its request is
    /// not whole and there is room for more of it, from when it was last heard.
    async fn gone_or_idle(
        &mut self,
        limit: Option<Duration>,
        used: usize,
        _attached: bool,
    ) -> bool {
        let Some(limit) = limit.filter(|_| !*self.complete && !*self.tunnel) else {
            self.gone(None).await;
            return false;
        };
        // The time goes on where an earlier wait left it.
        let (mut seen, mut heard) = self.heard.unwrap_or_else(|| (0, Instant::now()));
        loop {
            let (notify, waits) = {
                let conn = self.link.borrow();
                let stream = conn.app.as_ref().and_then(|a| a.streams.get(&self.id));
                let Some(stream) = stream.filter(|s| !s.reset && !s.stopped && !conn.gone) else {
                    return false;
                };
                let held = self.early.data_len() + self.left.len() + stream.message.data_len();
                let arrived = *self.received + held as u64;
                if arrived != seen {
                    (seen, heard) = (arrived, Instant::now());
                }
                *self.heard = Some((seen, heard));
                // What ends the request is what its stream has seen of it.
                let whole = stream.ended || stream.message.eom();
                let waits = !whole && held + used < stream.message.capacity();
                (stream.readable.clone(), waits)
            };
            if !waits {
                notify.notified().await;
            } else if timeout_at(heard + limit, notify.notified()).await.is_err() {
                return true;
            }
        }
    }

    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError> {
        if *self.complete && !*self.tunnel {
            return Ok(());
        }
        if self.late_trailers() {
            // Twice: `arrived` gives up after one.
            yield_now().await;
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
            let notify = {
                let conn = self.link.borrow();
                let stream = conn.app.as_ref().and_then(|a| a.streams.get(&self.id));
                match stream {
                    Some(stream) if !stream.reset && !stream.stopped && !conn.gone => {
                        if let Some(sent) = sent {
                            sent.set(!stream.message.is_empty());
                        }
                        stream.readable.clone()
                    }
                    _ => return,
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

/// Gives `data` of the stream `id` to the mux, and its end if `fin`, waiting
/// for room.
async fn write(
    link: &Link,
    id: u64,
    data: &mut Vec<u8>,
    fin: bool,
    inactivity: Option<Duration>,
) -> Result<(), SendError> {
    write_part(link, id, data, fin, inactivity, Part::Raw).await
}

/// [`write`]; `head` says that `data` is the head of the response.
/// What [`write_part`] is given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Raw,
    /// The `HEADERS` frame of the response.
    Head,
    /// Bytes of the body, which the mux frames.
    Body,
    /// The same, of a body which C fast-forwards.
    Forwarded,
}

async fn write_part(
    link: &Link,
    id: u64,
    data: &mut Vec<u8>,
    fin: bool,
    inactivity: Option<Duration>,
    part: Part,
) -> Result<(), SendError> {
    // A body's block may be taken over by the mux, which empties it.
    let length = data.len();
    let mut at = 0;
    loop {
        let notify = {
            let mut link = link.borrow_mut();
            let conn = &mut *link;
            let stream = conn.app.as_ref().and_then(|a| a.streams.get(&id));
            let Some(stream) = stream.filter(|s| !s.stopped && !conn.gone) else {
                return Err(SendError::Gone);
            };
            let writable = stream.writable.clone();
            let streams = conn.quic.streams();
            let taken = match part {
                Part::Head if at == 0 => streams.write_head_block(id, data, fin),
                Part::Body => streams.write_block(id, data, at, fin, false),
                Part::Forwarded => streams.write_block(id, data, at, fin, true),
                Part::Head | Part::Raw => streams.write(id, &data[at..], fin),
            };
            at += taken;
            conn.wake.notify_one();
            if at == length && (taken != 0 || length == 0) {
                return Ok(());
            }
            writable
        };
        if !wait(&notify, inactivity).await {
            return Err(SendError::TimedOut);
        }
    }
}

struct H3Response<'a> {
    link: Link,
    id: u64,
    sending: Sending,
    method: Method,
    sent: &'a mut Sent,
}

impl H3Response<'_> {
    /// [`Self::unwritable`] with a line saying why.
    #[cold]
    fn unsendable(&self, what: h3trace::Encoding, why: h3::Unsendable) -> SendError {
        if let Some((shared, about)) = self.traced() {
            h3trace::unsendable(&shared, &about, what, why);
        }
        self.unwritable()
    }

    /// The message cannot be put into HTTP/3, which closes the connection.
    fn unwritable(&self) -> SendError {
        let mut conn = self.link.borrow_mut();
        conn.closing = Some(Code::H3_INTERNAL_ERROR);
        conn.wake.notify_one();
        SendError::Unwritable
    }

    async fn head(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let Some(Block::Response(line)) = message.blocks().next() else {
            return Err(self.unwritable());
        };
        let status = line.status;
        let interim = (100..200).contains(&status);
        let unknown_length = !line.flags.has(LineFlags::XFER_LEN);
        let sized = line.flags.has(LineFlags::CLEN) && !line.flags.has(LineFlags::CHNK);
        let ended = message.eom();
        let last = message
            .blocks()
            .position(|b| *b == Block::EndOfHeaders)
            .is_some_and(|at| at + 1 == message.blocks().count());
        // HTTP/0.9 sends the body only.
        let hq = self.hq();
        if !hq && let Some((shared, about)) = self.traced() {
            h3trace::response_head(&shared, &about, message, ended && last);
        }
        let mut frame = if hq {
            Vec::new()
        } else {
            // Behind an interim response which has not left, C writes the
            // length of the frame as four bytes.
            let pending = self.link.borrow_mut().quic.streams().pending(self.id);
            match h3::response_head(
                message,
                self.sending.max_headers,
                self.sending.room,
                pending,
            ) {
                Ok(frame) => frame,
                Err(why) => return Err(self.unsendable(h3trace::Encoding::Response, why)),
            }
        };
        while let Some(block) = message.pop_front() {
            if block == Block::EndOfHeaders {
                break;
            }
        }
        let tunnel = self.method == Method::Connect && (200..300).contains(&status);
        // An interim head which has the end of the message ends the stream.
        let end = ended && last && !tunnel;
        if !frame.is_empty() || end {
            if end && is_traced(&self.link) {
                say_fin(&self.link, self.id);
            }
            write_part(&self.link, self.id, &mut frame, end, inactivity, Part::Head).await?;
        }
        self.sent.any = true;
        if !interim {
            self.sent.head = true;
            self.sent.unknown_length = unknown_length;
            self.sent.sized = sized;
            self.sent.tunnel = tunnel;
            self.sent.done = end;
        }
        self.sent.done |= end;
        Ok(())
    }

    /// What a line of `h3` about this stream needs, while its source is on.
    #[inline]
    fn traced(&self) -> Option<(Arc<Shared>, h3trace::About)> {
        if !is_traced(&self.link) {
            return None;
        }
        traced(&self.link, self.id)
    }

    /// Whether the streams carry HTTP/0.9.
    fn hq(&self) -> bool {
        let conn = self.link.borrow();
        conn.app.as_ref().is_some_and(|app| app.hq)
    }

    /// Whether what is sent after the head is thrown away.
    /// Unlike HTTP/1 and 2, C's `h3_resp_data_send()` sends what there is
    /// behind a 204 or 304.
    fn bodyless(&self) -> bool {
        self.method == Method::Head
    }
}

impl Response for H3Response<'_> {
    fn fast_forwards(&mut self) {
        self.sent.fast_forwards = true;
    }

    async fn send(
        &mut self,
        message: &mut Message,
        _announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let ended = message.eom();
        // Asked once: a look at the connection for every line would cost.
        let traced = is_traced(&self.link);
        if traced
            && !message.is_empty()
            && let Some((shared, about)) = self.traced()
        {
            h3trace::sending(&shared, &about, false);
        }
        let told = !message.is_empty();
        // What comes after the head is fast-forwarded by C, which writes the
        // length of such a `DATA` frame in eight bytes (`h3_done_ff()`).
        let forwarded = self.sent.head && self.sent.sized && self.sent.fast_forwards;
        enum Next {
            Head,
            Data,
            Trailers,
            Other,
        }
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
                    self.head(message, inactivity).await?;
                    // What follows the head keeps the end of the message.
                    if ended && !message.is_empty() {
                        message.set_eom();
                    }
                }
                Next::Data => {
                    let Some(Block::Data(mut body) | Block::Tunnel(mut body)) = message.pop_front()
                    else {
                        break;
                    };
                    let end = ended && message.is_empty() && !self.sent.tunnel;
                    if self.bodyless() {
                        body.clear();
                    }
                    if !body.is_empty() || end {
                        // HTTP/0.9 has no frames, and an end without bytes
                        // gets none.
                        let part = if self.hq() || body.is_empty() {
                            Part::Raw
                        } else if forwarded {
                            Part::Forwarded
                        } else {
                            Part::Body
                        };
                        if traced
                            && matches!(part, Part::Body | Part::Forwarded)
                            && let Some((shared, about)) = self.traced()
                        {
                            h3trace::data(&shared, &about, end);
                        }
                        if traced && end {
                            say_fin(&self.link, self.id);
                        }
                        write_part(&self.link, self.id, &mut body, end, inactivity, part).await?;
                        self.sent.any = true;
                    }
                    self.sent.done |= end;
                }
                Next::Trailers => {
                    let frame = if self.hq() {
                        None
                    } else {
                        match h3::trailers(
                            message,
                            self.sending.drop_trailers,
                            self.sending.max_headers,
                            self.sending.room,
                        ) {
                            Ok(frame) => frame,
                            Err(why) => {
                                return Err(self.unsendable(h3trace::Encoding::Trailers, why));
                            }
                        }
                    };
                    while message.pop_front().is_some() {}
                    if traced && let Some((shared, about)) = self.traced() {
                        h3trace::trailers(&shared, &about, frame.is_some(), true);
                    }
                    let mut frame = frame.unwrap_or_default();
                    write(&self.link, self.id, &mut frame, true, inactivity).await?;
                    self.sent.done = true;
                }
                Next::Other => {
                    message.pop_front();
                }
            }
        }
        // The end came with nothing to carry it.
        if ended && self.sent.head && !self.sent.done && !self.sent.tunnel {
            if traced && let Some((shared, about)) = self.traced() {
                h3trace::ended(&shared, &about);
            }
            write(&self.link, self.id, &mut Vec::new(), true, inactivity).await?;
            self.sent.done = true;
        }
        if traced
            && told
            && let Some((shared, about)) = self.traced()
        {
            h3trace::sending(&shared, &about, true);
        }
        Ok(())
    }

    fn complete(&self) -> bool {
        self.sent.done || self.sent.tunnel
    }

    fn is_tunnel(&self) -> bool {
        self.sent.tunnel
    }

    fn over_quic(&self) -> bool {
        true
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
        if write(
            &self.link,
            self.id,
            &mut Vec::new(),
            true,
            Some(Duration::ZERO),
        )
        .await
        .is_ok()
        {
            self.sent.done = true;
        }
    }
}

/// The lines of `h3_lclose()`.
#[cold]
#[inline(never)]
fn trace_close(app: &App, id: u64, why: LocalClose) {
    if let Some(tracing) = &app.tracing
        && h3trace::on(&tracing.shared)
    {
        let about = h3trace::About::of(tracing.ids, Some(id));
        h3trace::local_close(&tracing.shared, &about, why);
    }
}

/// Whether the connection of `link` has anything for the traces.
#[inline]
fn is_traced(link: &Link) -> bool {
    let conn = link.borrow();
    conn.app.as_ref().is_some_and(|app| app.tracing.is_some())
}

/// What a line of `h3` about the stream `id` of `link` needs, while the source
/// is on.
#[cold]
#[inline(never)]
fn traced(link: &Link, id: u64) -> Option<(Arc<Shared>, h3trace::About)> {
    let conn = link.borrow();
    let tracing = conn.app.as_ref()?.tracing.as_ref()?;
    h3trace::on(&tracing.shared).then(|| {
        let about = h3trace::About::of(tracing.ids, Some(id));
        (tracing.shared.clone(), about)
    })
}

/// `qcm_strm_snd_buf()`: the message of the stream `id` ends.
#[cold]
#[inline(never)]
fn say_fin(link: &Link, id: u64) {
    let mut conn = link.borrow_mut();
    let conn = &mut *conn;
    if let Some(tracing) = conn.app.as_ref().and_then(|app| app.tracing.as_ref()) {
        tracing.say(conn.quic.streams(), qcm::FIN, Some(id));
    }
}

/// Parts `message` behind its head.
fn split(mut message: Message, capacity: usize) -> (Message, Message) {
    // Nothing behind it, as for most requests: the message is its head.
    if matches!(message.blocks().next_back(), Some(Block::EndOfHeaders)) {
        return (message, Message::new(capacity));
    }
    let mut head = Message::new(capacity.max(message.used()));
    // Taking out its last block makes a message forget its end.
    let ends = message.eom();
    while let Some(block) = message.pop_front() {
        let last = block == Block::EndOfHeaders;
        // They are taken from a message which held them.
        let pushed = head.push(block);
        debug_assert!(pushed.is_ok());
        if last {
            break;
        }
    }
    if ends && message.is_empty() {
        head.set_eom();
    }
    (head, message)
}

/// Serves the request `head` and then lets its stream go.
pub(super) async fn serve(
    link: Link,
    head: Head,
    shared: Arc<Shared>,
    session: Session,
    sending: Sending,
) {
    // The future of a stream is some 9 kB. The task is made with a small one,
    // and the large one is made in a box of the thread, which the next takes.
    recycled(|| run(link, head, shared, session, sending)).await;
}

/// An `async fn` would hold the session twice: what it takes and the local it
/// moves that into.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold the session twice"
)]
fn run(
    link: Link,
    head: Head,
    shared: Arc<Shared>,
    mut session: Session,
    sending: Sending,
) -> impl Future<Output = ()> {
    async move {
        let Head {
            id,
            message,
            hardening,
            length,
        } = head;
        let gone = {
            let conn = link.borrow();
            let stream = conn.app.as_ref().and_then(|a| a.streams.get(&id));
            stream.is_none_or(|s| s.reset || s.stopped)
        };
        let method = message
            .request_line()
            .map_or(Method::Other, |line| line.method);
        // The stream starts with the head; what was decoded behind it comes as
        // the body does, which leaves rules their room.
        let (message, early) = split(message, shared.message_capacity());
        let complete = message.eom();
        let rewrite = shared.global.tune.max_rewrite.max(0) as usize;
        let mut client = H3Client {
            rewrite,
            link: link.clone(),
            id,
            sending,
            complete,
            tunnel: false,
            method,
            length,
            received: 0,
            early,
            hardening,
            left: Vec::new(),
            response: Sent::default(),
            kill: false,
            heard: None,
        };
        let clock = shared.clone();
        let session = &mut session;
        let lent = &shared;
        let make = move || {
            let mut stream = Stream::new(lent, session, message, false);
            // The client has given up before the request was looked at: the rules
            // run but nothing is sent.
            if gone {
                stream.abandoned_by_client(complete);
            }
            stream
        };
        // [`Stream::run`] would hold the stream twice.
        let outcome = Stream::run_made(make, &mut client).await;
        let time = super::conn::now(&clock);
        detach(&link, &client, outcome, time);
    }
}

/// The stream of the application is over (`h3_lclose()`,
/// `qcm_strm_detach()`): the client is told how, if it does not know.
fn detach(link: &Link, client: &H3Client, outcome: Outcome, time: Time) {
    let mut link = link.borrow_mut();
    let conn = &mut *link;
    conn.wake.notify_one();
    // QUIC has no socket to go quiet on: the stream is aborted like any other
    // (`tcp_exec_action_silent_drop()`, `CO_FL_FDLESS`).
    if let Outcome::Drop(ttl) = outcome
        && matches!(conn.quic, Wire::Qmux(_))
    {
        conn.silent = true;
        conn.drop_ttl = ttl;
    }
    let Some(app) = conn.app.as_mut() else {
        return;
    };
    let id = client.id;
    let sent = client.response;
    let ended = app.streams.get(&id).is_none_or(|s| s.ended);
    let local_close = if app.hq {
        super::hq::local_close
    } else {
        h3::local_close
    };
    if !sent.done && !conn.silent {
        let why = if client.kill {
            LocalClose::KillConnection
        } else if sent.head && sent.unknown_length {
            LocalClose::Normal { sent: sent.any }
        } else {
            LocalClose::Abort
        };
        // C's mux shuts nothing of a stream the client has stopped.
        if app.tracing.is_some() && !app.hq && app.streams.get(&id).is_some_and(|s| !s.stopped) {
            trace_close(app, id, why);
        }
        match local_close(why) {
            LocalAction::Finish => {
                conn.quic.streams().write(id, &[], true);
            }
            // A connection which is closing for an error says no more of its
            // streams.
            LocalAction::Reset(code) if conn.closing.is_none() => {
                // A reset takes back what is in no packet yet
                // (`qcc_reset_stream()`). Behind a head which has left, C has
                // sent the body too before the stream learns how it ends; a
                // head which has not left goes with the body.
                let streams = conn.quic.streams();
                if streams.has_left(id) && streams.pending(id) {
                    conn.flush_detaching(time);
                }
                conn.quic.streams().reset(id, code.0);
            }
            LocalAction::Reset(_) => {}
            // The CONNECTION_CLOSE says it all: C sends no RESET_STREAM
            // ahead of it.
            LocalAction::ResetAndClose(code) => {
                conn.closing = Some(code);
                conn.killed = true;
            }
            LocalAction::StopReading(code) => conn.quic.streams().stop_sending(id, code.0),
        }
    }
    // What is left of the request is not wanted.
    if !ended
        && !conn.silent
        && !conn.killed
        && let LocalAction::StopReading(code) = local_close(LocalClose::Read)
    {
        if let Some(app) = conn.app.as_mut()
            && app.tracing.is_some()
            && !app.hq
        {
            trace_close(app, id, LocalClose::Read);
        }
        // What the response ended with leaves first: a client which is told to
        // stop sending may look at nothing that comes later.
        conn.flush_detaching(time);
        conn.quic.streams().stop_sending(id, code.0);
    }
    if let Some(app) = conn.app.as_mut() {
        app.detach(conn.quic.streams(), id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_keeps_the_end_which_came_with_it() {
        let whole = |body: bool| {
            let mut message = Message::new(1024);
            message.push(Block::EndOfHeaders).unwrap();
            if body {
                message.push(Block::Data(b"x".to_vec())).unwrap();
            }
            message.set_eom();
            split(message, 1024)
        };
        let (head, rest) = whole(false);
        assert!(head.eom() && rest.is_empty());
        let (head, rest) = whole(true);
        assert!(!head.eom() && rest.eom());
    }
}
