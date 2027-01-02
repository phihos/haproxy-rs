//! The client side of HTTP/1: a connection, and for each request a parser and
//! the connection mode.

use crate::h1::split::{ReadHalf, WriteHalf};
use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::runtime::timer::timeout_at;
use hap_http::h1::serialize::CaseMap;
use hap_http::h1::{Hardening, MsgFlags, Options, ParseError, Parser};
use hap_http::message::BLOCK_OVERHEAD;
use hap_http::message::Message;
use hap_net::{HangUp, SpliceHandle, Transport};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{
    Exchange, GlitchLimit, Glitched, H1s, ReadError, Reader, Want, WriteError, Writer, announced,
    spare, write_all,
};
use crate::log::payload;
use crate::runtime::Shared;
use crate::stream::client::{
    APPLICATION_KEEPS, Client, Kept, Request, RequestError, Response, SendError,
};
use crate::stream::rarely::rarely;

/// The handles of a client's socket. One struct, so that what is made of the [`Front`] for each request stays
/// small.
#[derive(Debug, Default)]
pub struct Sockets {
    /// Where it can be spliced.
    pub splice: Option<SpliceHandle>,
    /// What tells that the client has closed, also with TLS.
    pub hang_up: Option<HangUp>,
}

/// The client connection, as sessions and streams use it.
pub struct Front {
    more: Option<Arc<AtomicBool>>,
    pub reader: Reader<ReadHalf<Transport>>,
    pub writer: WriteHalf<Transport>,
    /// What is at hand of the socket of both.
    pub socket: Sockets,
    /// Of the request under way, from its first byte to the end of its response.
    pub(crate) h1s: Option<Box<H1s>>,
    /// The glitches of the connection and what they may come to.
    glitches: Arc<AtomicU32>,
    glitch_limit: GlitchLimit,
    /// The connection is in error for its glitches: nothing is written to it.
    broken: Cell<bool>,
    /// What parsing may add to a message.
    limit: usize,
    /// Whether the soft stop had begun as the last of a response was sent. C
    /// looks once at what is idle then, and a stop which begins later finds
    /// the connection so, however much is still to be done for the stream.
    pub stopped: bool,
}

/// The `h1s` of `slot`: every request has one from its first byte on, so the empty one made here
/// is never used.
#[inline]
fn h1s_of(slot: &mut Option<Box<H1s>>) -> &mut H1s {
    slot.get_or_insert_with(no_h1s)
}

#[cold]
fn no_h1s() -> Box<H1s> {
    H1s::take(Parser::request(Options::default()), Message::new(0), None)
}

impl Front {
    pub fn new(
        reader: Reader<ReadHalf<Transport>>,
        writer: WriteHalf<Transport>,
        limit: usize,
    ) -> Front {
        Front {
            more: None,
            reader,
            writer,
            socket: Sockets::default(),
            h1s: None,
            glitches: Arc::default(),
            glitch_limit: GlitchLimit::default(),
            broken: Cell::new(false),
            limit,
            stopped: false,
        }
    }

    /// Makes what a request needs, with the parser and the head it is to have.
    pub(crate) fn begin(&mut self, parser: Parser, message: Message) {
        self.h1s = Some(H1s::take(parser, message, self.reader.trace.clone()));
    }

    /// The request is over: its box is for the next one.
    pub(crate) fn end(&mut self) {
        if let Some(h1s) = self.h1s.take() {
            h1s.give();
        }
    }

    /// What is to become of the connection after the request under way.
    pub(crate) fn exchange(&mut self) -> &mut Exchange {
        &mut h1s_of(&mut self.h1s).exchange
    }

    /// Counts the glitches of bodies in `glitches`, the connection's.
    pub fn limit_glitches(&mut self, limit: GlitchLimit, glitches: Arc<AtomicU32>) {
        self.glitch_limit = limit;
        self.glitches = glitches;
    }

    /// What the glitches counted for the last request head, or for its
    /// refusal, have made of the connection; after [`Exchange::client_request`].
    pub fn glitched(&mut self, verdict: Glitched) {
        if verdict == Glitched::Tolerated {
            return;
        }
        let exchange = self.exchange();
        if exchange.want == Want::KeepAlive {
            exchange.want = Want::Close;
        }
        if verdict == Glitched::Fails {
            self.broken.set(true);
        }
    }

    pub fn is_broken(&self) -> bool {
        self.broken.get()
    }

    /// Writes of an unfinished response tell the system so, unless
    /// `no_delay`.
    pub fn corked_by(&mut self, more: Arc<AtomicBool>) {
        self.more = Some(more);
    }

    /// Leaves the trailers of the next response out.
    pub fn drop_trailers(&mut self) {
        h1s_of(&mut self.h1s).output.drop_trailers = true;
    }

    /// Writes the headers of the next response as `map` spells them.
    pub fn adjust_case(&mut self, map: Arc<CaseMap>) {
        h1s_of(&mut self.h1s).output.case_map = Some(map);
    }

    /// Makes ready to wait for the next request.
    pub fn reset(&mut self) {
        self.reader.body_awaited = false;
        self.reader.heard = crate::clock::now();
    }

    /// Whether the client's close of its side has been read along with the
    /// head of its request, which gives the request up (`H1C_F_EOS` when the
    /// stream is made): with all of it here, or not. Under `no option
    /// abortonclose` a whole request stands.
    pub async fn left_already(&mut self) -> Option<bool> {
        loop {
            let read = tokio::select! {
                biased;
                read = self.reader.fill_now() => read,
                () = std::future::ready(()) => return None,
            };
            match read {
                Ok(_) => {}
                Err(ReadError::Closed) => break,
                Err(_) => return None,
            }
        }
        let complete = self.holds_request();
        let h1s = h1s_of(&mut self.h1s);
        let tunnel = h1s.exchange.asks_tunnel() && !self.reader.buffer.is_empty();
        (!complete || !(h1s.ignore_close || tunnel)).then_some(complete)
    }

    /// Whether all of the request has arrived.
    pub fn holds_request(&self) -> bool {
        let Some(h1s) = &self.h1s else {
            return false;
        };
        let mut parser = h1s.parser.clone();
        let mut rest = self.reader.buffer.clone();
        let mut body = Message::new(self.limit);
        while !parser.is_done() && !rest.is_empty() {
            match parser.parse(&mut rest, &mut body, self.limit) {
                Ok(parsed) if parsed.consumed != 0 => {
                    rest.drain(..parsed.consumed);
                }
                _ => break,
            }
        }
        parser.is_done()
    }

    /// Has the source `h1` write the connection's lines from here on.
    pub(crate) fn traced(&mut self, side: std::sync::Arc<crate::trace::h1::Side>) {
        if let Some(h1s) = &mut self.h1s {
            h1s.output.trace = Some(side.clone());
        }
        self.reader.trace = Some(side);
    }

    /// The connection, for what only the transport can do.
    pub fn into_transport(self) -> Transport {
        self.reader.into_inner().unsplit(self.writer)
    }

    /// Keeps the connection no longer than the frontend at `proxy` runs, as
    /// seen when a response head goes out.
    pub fn close_with(&mut self, shared: Arc<Shared>, proxy: usize) {
        h1s_of(&mut self.h1s).closing = Some((shared, proxy));
    }
}

impl Client for Front {
    type Request<'a> = H1Request<'a>;
    type Response<'a> = H1Response<'a>;

    const PARKS: bool = true;

    fn kept(request: &H1Request<'_>, response: &H1Response<'_>) -> Kept {
        Kept {
            read: request.read,
            ended_data: request.ended_data,
            held: request.held,
            empties: request.empties,
            room: request.room,
            failed: request.failed,
            follows: response.follows,
        }
    }

    fn resumed(&mut self, kept: Kept) -> (H1Request<'_>, H1Response<'_>) {
        let (mut request, mut response) = self.split();
        request.read = kept.read;
        request.ended_data = kept.ended_data;
        request.held = kept.held;
        request.empties = kept.empties;
        request.room = kept.room;
        request.failed = kept.failed;
        response.follows = kept.follows;
        (request, response)
    }

    fn served_by(&mut self, backend: usize) {
        h1s_of(&mut self.h1s).backend = backend;
    }

    fn split(&mut self) -> (H1Request<'_>, H1Response<'_>) {
        let H1s {
            parser,
            exchange,
            output,
            refused_body,
            sent_flags,
            refused,
            no_delay,
            ignore_close,
            unclocked,
            closing,
            ..
        } = h1s_of(&mut self.h1s);
        if let Some(key) = parser.websocket_key() {
            output.ws_key = key;
        }
        if refused_body.is_none() {
            sent_flags.set(output.stream_flags(exchange));
        }
        refused.set(refused_body.is_some());
        let tunnel_attempt = exchange.asks_tunnel();
        let request = H1Request {
            read: 0,
            ended_data: false,
            socket: &self.socket,
            reader: &mut self.reader,
            parser,
            limit: self.limit,
            held: None,
            empties: false,
            room: None,
            ignore_close: *ignore_close,
            failed: false,
            tunnel_attempt,
            refused_body,
            glitches: &self.glitches,
            glitch_limit: self.glitch_limit,
            broken: &self.broken,
            sent_flags,
            refused,
            unclocked,
        };
        let response = H1Response {
            splice: self.socket.splice.as_ref(),
            io: &mut self.writer,
            exchange,
            writer: output,
            closing: closing.as_ref(),
            stopped: &mut self.stopped,
            broken: &self.broken,
            buffer: Vec::new(),
            lent: false,
            more: self.more.as_deref(),
            follows: false,
            no_delay,
            sent_flags,
            refused,
        };
        (request, response)
    }

    async fn handshake_done(&mut self, _: &hap_net::EarlyData) -> bool {
        self.writer.write(&[]).await.is_ok()
    }

    async fn notice_early(&mut self) {
        let h1s = h1s_of(&mut self.h1s);
        if !h1s.exchange.asks_tunnel() || !h1s.parser.is_done() {
            return;
        }
        // Without waiting for it.
        tokio::select! {
            biased;
            _ = self.reader.fill_now() => {}
            () = std::future::ready(()) => {}
        }
        if !self.reader.buffer.is_empty() {
            self.exchange().early_data();
        }
    }

    fn keeps_alive(&self) -> bool {
        self.h1s
            .as_ref()
            .is_some_and(|h1s| h1s.exchange.want == Want::KeepAlive)
    }

    fn close_after(&mut self) {
        self.exchange().want = Want::Close;
    }
}

/// What is left of the data under way which has not been read either.
pub(crate) fn unread<R>(parser: &Parser, reader: &Reader<R>) -> Option<u64>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let left = parser.body_left()?;
    Some(left.saturating_sub(reader.buffer.len() as u64)).filter(|&left| left != 0)
}

/// Of a read's buffer, this much has to be body for the buffer to go into the message: a smaller
/// piece is copied, so that what waits holds no more room than it needs.
fn fills_its_buffer(n: usize, buffer: &Vec<u8>) -> bool {
    n >= buffer.capacity() - buffer.capacity() / 4 && n >= 4096
}

/// Puts into `message`, which is empty, what [`Parser::parse`] would: body which has been read,
/// without looking at it and without copying it. `None` where that has more to do than move bytes,
/// or where little is there. C: h1_parse_msg_data, which swaps the buffers
pub(crate) fn hand_out<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut Reader<R>,
    parser: &mut Parser,
    message: &mut Message,
    limit: usize,
) -> Option<usize> {
    if !message.is_empty() || message.eom() {
        return None;
    }
    let left = parser.body_left()?;
    let flags = parser.flags();
    let n = usize::try_from(left)
        .map_or(reader.buffer.len(), |left| left.min(reader.buffer.len()))
        .min(limit.saturating_sub(BLOCK_OVERHEAD))
        .min(message.free_data());
    // What follows a chunk's data is framing, which the parser reads in the same call.
    let whole = if flags.has(MsgFlags::CHNK) {
        n == reader.buffer.len()
    } else {
        flags.has(MsgFlags::CLEN)
    };
    if !whole || !fills_its_buffer(n, &reader.buffer) {
        return None;
    }
    let pushed = message.push_owned(reader.hand_out(n), false);
    debug_assert!(pushed.is_ok(), "there is room");
    parser.pass_body(n as u64);
    if parser.is_done() {
        message.set_eom();
    }
    Some(n)
}

/// Server-sent events are passed on as they come
/// (`http_process_res_common`).
pub(crate) fn streams_events(message: &Message) -> bool {
    message
        .find_header(b"content-type", None, false)
        .is_some_and(|at| {
            let value = message.header_value(&at);
            value
                .get(..17)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"text/event-stream"))
        })
}

/// Whether the chunks which `read` continues, `skip` bytes into it, reach the end of their message.
fn holds_last_chunk(read: &[u8], skip: u64) -> bool {
    let mut rest = usize::try_from(skip).ok().and_then(|n| read.get(n..));
    loop {
        let Some(at) = rest.and_then(|r| r.iter().position(|&c| c == b'\n')) else {
            return false;
        };
        let (line, after) = rest.unwrap_or_default().split_at(at + 1);
        let digits = line.iter().map_while(|&c| char::from(c).to_digit(16));
        let size = digits.fold(0u64, |n, d| n.saturating_mul(16).saturating_add(d.into()));
        if !line.first().is_some_and(u8::is_ascii_hexdigit) {
            // The end of a chunk whose data has been taken.
            rest = Some(after);
        } else if size == 0 {
            // Trailers, and the empty line which ends them.
            return after.starts_with(b"\r\n") || after.windows(4).any(|w| w == b"\r\n\r\n");
        } else {
            let skip = usize::try_from(size.saturating_add(2)).ok();
            rest = skip.and_then(|n| after.get(n..));
        }
    }
}

/// A body which the parser has refused, with what it was looking at.
pub struct Refused {
    pub error: ParseError,
    pub data: Vec<u8>,
    pub head: usize,
    /// `H1S_F_*` of what had been written to the client.
    pub stream: u32,
}

pub struct H1Request<'a> {
    read: usize,
    /// See [`Request::take_ended_data`].
    ended_data: bool,
    socket: &'a Sockets,
    reader: &'a mut Reader<ReadHalf<Transport>>,
    parser: &'a mut Parser,
    limit: usize,
    /// What filters hold back of the request, if its body is filtered.
    held: Option<usize>,
    /// Nothing is read behind what is left of a read.
    empties: bool,
    /// What the server's multiplexer takes in one piece, if it is read for that.
    room: Option<usize>,
    ignore_close: bool,
    /// A read has found the connection broken.
    failed: bool,
    /// The request asks for a tunnel, so that what follows it belongs there.
    tunnel_attempt: bool,
    refused_body: &'a mut Option<Box<Refused>>,
    glitches: &'a AtomicU32,
    glitch_limit: GlitchLimit,
    broken: &'a Cell<bool>,
    sent_flags: &'a Cell<u32>,
    refused: &'a Cell<bool>,
    unclocked: &'a mut bool,
}

impl H1Request<'_> {
    /// Takes into `message` what the connection has read already of the request, and says
    /// whether that has brought anything.
    fn parse_held(&mut self, message: &mut Message) -> Result<bool, RequestError> {
        if self.reader.buffer.is_empty() {
            return Ok(false);
        }
        let had = (message.used(), message.eom());
        // What is left of the room the message may fill.
        let limit = match self.room {
            Some(room) => room + BLOCK_OVERHEAD,
            None => (self.limit + message.grown())
                .saturating_sub(message.used() + self.held.unwrap_or(0)),
        };
        if self.reader.trace.is_none()
            && hand_out(self.reader, self.parser, message, limit).is_some()
        {
            return Ok(true);
        }
        let parsed = self
            .parser
            .parse(&mut self.reader.buffer, message, limit)
            .map_err(|error| {
                // A body which is read again is refused again, and is
                // recorded once.
                self.refused.set(true);
                let stream = self.sent_flags.get();
                self.refused_body.get_or_insert_with(|| {
                    let total = self.glitches.fetch_add(1, Ordering::Relaxed) + 1;
                    if self.glitch_limit.judge(total) == Glitched::Fails {
                        self.broken.set(true);
                    }
                    Box::new(Refused {
                        error,
                        data: self.reader.buffer.clone(),
                        head: self.reader.head(),
                        stream,
                    })
                });
                RequestError::Invalid(error.status)
            })?;
        self.reader.consume(parsed.consumed);
        if let Some(side) = &self.reader.trace {
            side.more_body(self.parser, message);
        }
        // The framing of a chunk alone is nothing the client has
        // been heard to send (C: sc_ep_report_read_activity): the
        // caller's time for it goes on.
        Ok(parsed.consumed != 0
            && (had != (message.used(), message.eom()) || self.parser.is_done()))
    }

    /// Whether the client's close of its side leaves the request standing:
    /// under `no option abortonclose`, and with its share of a tunnel sent,
    /// which goes first (`h1s_is_tunnel_attempt`).
    fn stays_after_close(&self) -> bool {
        self.parser.is_done()
            && (self.ignore_close || self.tunnel_attempt && !self.reader.buffer.is_empty())
    }
}

impl Request for H1Request<'_> {
    fn takes_turns(&self) -> bool {
        true
    }

    fn found_bad(&self) -> Option<u16> {
        self.refused_body.as_ref().map(|r| r.error.status)
    }

    fn keep_free(&mut self, bytes: usize) {
        let room = self.reader.message_room().saturating_sub(bytes);
        self.limit = self.limit.max(room);
    }

    fn fill_for_application(&mut self) -> u64 {
        self.keep_free(APPLICATION_KEEPS);
        let most = self
            .reader
            .message_room()
            .saturating_sub(2 * APPLICATION_KEEPS);
        self.reader.read_at_most(most);
        self.parser.body_left().unwrap_or_else(|| self.announced())
    }

    async fn all_taken(&mut self) -> bool {
        self.reader.body_awaited || self.reader.drained().await
    }

    fn all_arrived(&self) -> bool {
        let read = &self.reader.buffer[..];
        if self.parser.flags().has(MsgFlags::CHNK) {
            let chunk = self.parser.body_left().map_or(0, |n| n.saturating_add(2));
            return self.parser.is_done() || holds_last_chunk(read, chunk);
        }
        self.parser.is_done()
            || self
                .parser
                .body_left()
                .is_some_and(|left| left <= read.len() as u64)
    }

    fn filtered(&mut self, held: usize) {
        self.held = Some(held);
    }

    fn body_left(&self) -> Option<u64> {
        self.parser.body_left()
    }

    fn receive_for(&mut self, room: usize) {
        self.room = Some(room);
    }

    // C: what goes to a server with the request's head is what the multiplexer has read by then,
    // while the stream waited for one; it does not read the connection for it.
    async fn receive_held(&mut self, message: &mut Message) {
        // A fault is met again by whoever waits for the rest.
        while !self.parser.is_done() && matches!(self.parse_held(message), Ok(true)) {}
    }

    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError> {
        // C reads while its buffer has room, so what is left of one read and
        // what has come since go into one message; not while it fast-forwards
        // (`H1C_F_WANT_FASTFWD`).
        // The end of the client's side is left for the next read.
        // A read for the other side's multiplexer is filled up with what it takes, also after
        // the others have had their turn.
        if self.room.is_some() && self.reader.owes_turn() {
            tokio::task::yield_now().await;
            self.reader.turn_had();
        }
        if (self.held.is_some() || self.parser.body_left().is_some())
            && (!self.empties || self.room.is_some())
            && !self.parser.is_done()
            && !self.reader.buffer.is_empty()
            && !self.reader.spent()
            && self.room.is_none_or(|room| self.reader.buffer.len() < room)
        {
            // A read for the other side's multiplexer takes all that has arrived: the poller is
            // asked once where the socket is not known to have more.
            let mut asked = self.room.is_none();
            loop {
                if let Some(room) = self.room {
                    self.reader.read_for(room - self.reader.buffer.len());
                }
                tokio::select! {
                    biased;
                    read = self.reader.fill_now() => match read {
                        Ok(n) => self.read = self.read.max(n),
                        Err(ReadError::Failed) => return Err(RequestError::Reset),
                        Err(ReadError::Closed | ReadError::TimedOut) => {}
                    },
                    () = std::future::ready(()) => {
                        if !asked {
                            asked = true;
                            // Nothing aborts that task, and it cannot panic.
                            let _ = tokio::task::spawn_local(tokio::task::yield_now()).await;
                            continue;
                        }
                    }
                }
                break;
            }
        }
        loop {
            if self.parse_held(message)? {
                return Ok(());
            }
            if self.parser.is_done() {
                return Ok(());
            }
            let under_way = unread(self.parser, self.reader);
            if let Some(room) = self.room {
                self.reader
                    .read_for(room.saturating_sub(self.reader.buffer.len()));
            }
            let mut waited = false;
            let read = {
                let mut read = pin!(self.reader.fill_before(inactivity, None));
                poll_fn(|cx| {
                    let read = read.as_mut().poll(cx);
                    waited |= read.is_pending();
                    read
                })
                .await
            };
            self.reader.body_awaited |= waited;
            match read {
                Ok(n) => {
                    self.read = self.read.max(n);
                    self.ended_data |= under_way.is_some_and(|left| n as u64 >= left);
                }
                Err(ReadError::TimedOut) => return Err(RequestError::TimedOut),
                Err(ReadError::Closed) => return Err(RequestError::Closed),
                Err(ReadError::Failed) => return Err(RequestError::Reset),
            }
        }
    }

    fn complete(&self) -> bool {
        self.parser.is_done()
    }

    fn announced(&self) -> u64 {
        announced(self.parser)
    }

    fn body_size(&self) -> u64 {
        self.parser.body_len()
    }

    fn unbuffered_body_left(&self) -> Option<u64> {
        unread(self.parser, self.reader)
    }

    async fn gone(&mut self, sent: Option<&Cell<bool>>) {
        loop {
            if let Some(sent) = sent {
                sent.set(!self.reader.buffer.is_empty());
            }
            match self.reader.fill().await {
                Ok(_) => {}
                Err(ReadError::Closed) if self.stays_after_close() => {
                    std::future::pending::<()>().await;
                }
                Err(error) => {
                    // Said once by the socket, which shows no error behind it.
                    self.failed |= matches!(error, ReadError::Failed);
                    break;
                }
            }
        }
    }

    async fn gone_unread(&mut self) {
        // Reading tells while there is room.
        let Some(socket) = &self.socket.hang_up else {
            return self.gone(None).await;
        };
        let hung_up = async {
            if socket.hung_up().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = self.gone(None) => {}
            () = hung_up => {}
        }
    }

    async fn reset(&mut self) {
        match &self.socket.hang_up {
            _ if self.failed => {}
            Some(socket) if socket.failed().await.is_ok() => {}
            _ => std::future::pending().await,
        }
    }

    async fn given_up(&mut self, room: &dyn Fn() -> usize) {
        let Some(socket) = self.socket.hang_up.clone() else {
            return std::future::pending().await;
        };
        let failed = async {
            if socket.failed().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        // What is left of the client's bytes. C reads its end once they are all in the request's
        // buffer, what had been read into the connection's before them included.
        let closed = async {
            if self.ignore_close || socket.hung_up().await.is_err() {
                std::future::pending::<()>().await;
            }
            // No waker: the caller polls again.
            poll_fn(
                |_| match socket.unread() + self.reader.buffer.len() <= room() {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                },
            )
            .await;
        };
        tokio::select! {
            biased;
            () = failed => {}
            () = closed => {}
        }
    }

    async fn gone_or_idle(&mut self, limit: Option<Duration>, used: usize, attached: bool) -> bool {
        let Some(limit) = limit else {
            self.gone(None).await;
            return false;
        };
        // How far what is buffered takes the request, parsed on a copy, which is made only
        // for what the request's own parser has not taken: most have nothing left.
        let mut ahead: Option<Box<(Parser, Message)>> = None;
        let (mut scanned, mut read) = (0, false);
        // What a read brought is heard of only once it adds to the message.
        let (mut had, mut heard) = (0, self.reader.heard);
        loop {
            while scanned < self.reader.buffer.len()
                && !ahead.as_ref().map_or(&*self.parser, |a| &a.0).is_done()
            {
                let (parser, body) = &mut **ahead.get_or_insert_with(|| {
                    Box::new((self.parser.clone(), Message::new(self.limit)))
                });
                let mut rest = self.reader.buffer[scanned..].to_vec();
                match parser.parse(&mut rest, body, self.limit) {
                    Ok(parsed) if parsed.consumed != 0 => scanned += parsed.consumed,
                    _ => break,
                }
            }
            let now = ahead.as_ref().map_or(0, |a| payload(&a.1));
            if read && now == had {
                self.reader.heard = heard;
            }
            (had, heard) = (now, self.reader.heard);
            let parser = ahead.as_ref().map_or(&*self.parser, |a| &a.0);
            if read && attached && parser.body_left().is_some() && now != 0 {
                *self.unclocked = true;
            }
            let done = parser.is_done();
            if *self.unclocked || !done && self.reader.full(used) {
                std::future::pending::<()>().await;
            }
            let filled = if !done {
                match timeout_at(self.reader.heard + limit, self.reader.fill()).await {
                    Ok(filled) => filled,
                    Err(_) => return true,
                }
            } else {
                self.reader.fill().await
            };
            match filled {
                Ok(_) => read = true,
                Err(ReadError::Closed) if self.stays_after_close() => {
                    std::future::pending::<()>().await;
                }
                Err(_) => return false,
            }
        }
    }

    fn early(&self) -> usize {
        if self.tunnel_attempt && self.parser.is_done() {
            self.reader.buffer.len()
        } else {
            0
        }
    }

    async fn sends_more(&mut self, seen: usize) -> bool {
        while self.early() == seen {
            match self.reader.fill().await {
                Ok(_) => {}
                Err(ReadError::Closed) if self.stays_after_close() => {
                    std::future::pending::<()>().await;
                }
                Err(_) => return false,
            }
        }
        true
    }

    fn tunnel(&mut self) {
        self.parser.set_tunnel();
    }

    fn splice_from(&self) -> Option<(SpliceHandle, u64)> {
        let left = self.parser.body_left()?;
        let from = self
            .socket
            .splice
            .as_ref()
            .filter(|_| self.reader.buffer.is_empty())?;
        Some((from.clone(), left))
    }

    fn empties(&mut self, on: bool) {
        self.empties = on && self.socket.splice.is_some();
    }

    fn pass_body(&mut self, n: u64) {
        self.parser.pass_body(n);
    }

    fn lendable(&self) -> Option<u64> {
        // The first read of the body goes into C's buffer as a whole, and takes
        // what the client has sent behind the body with it.
        let plain = self.reader.read_behind_head
            && self.reader.trace.is_none()
            && self.room.is_none()
            && !self.refused.get();
        self.parser
            .body_left()
            .filter(|&left| plain && left != 0 && !self.parser.is_done())
    }

    fn poll_lend(
        &mut self,
        context: &mut Context<'_>,
        out: &mut Vec<u8>,
        room: usize,
    ) -> Poll<Result<usize, RequestError>> {
        if self.reader.owes_turn() {
            self.reader.turn_had();
            // Behind what the system has ready, which waking the task at once would not wait for.
            let _ = std::pin::pin!(tokio::task::yield_now()).poll(context);
            return Poll::Pending;
        }
        let left = self.parser.body_left().unwrap_or(0);
        let room = usize::try_from(left).map_or(room, |left| left.min(room));
        if out.capacity() < room {
            *out = spare::take(spare::Use::Head);
        }
        out.reserve(room);
        let rest = self.reader.buffer.len().min(room);
        out.extend_from_slice(&self.reader.buffer[..rest]);
        self.reader.consume(rest);
        let read = match rest < room {
            true => self.reader.poll_read_into(context, out, room - rest),
            false => Poll::Pending,
        };
        let lent = out.len();
        if lent != 0 {
            self.parser.pass_body(lent as u64);
            return Poll::Ready(Ok(lent));
        }
        // Who waits for the client keeps no buffer.
        spare::give(spare::Use::Head, std::mem::take(out));
        match read {
            Poll::Ready(Err(ReadError::Closed)) => Poll::Ready(Err(RequestError::Closed)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(RequestError::Reset)),
            _ => Poll::Pending,
        }
    }

    fn take_read(&mut self) -> usize {
        std::mem::take(&mut self.read)
    }

    fn take_ended_data(&mut self) -> bool {
        std::mem::take(&mut self.ended_data)
    }

    fn hardening(&self) -> (Hardening, Hardening) {
        self.parser.hardening_report()
    }
}

pub struct H1Response<'a> {
    splice: Option<&'a SpliceHandle>,
    io: &'a mut WriteHalf<Transport>,
    exchange: &'a mut Exchange,
    writer: &'a mut Writer,
    closing: Option<&'a (Arc<Shared>, usize)>,
    stopped: &'a mut bool,
    broken: &'a Cell<bool>,
    buffer: Vec<u8>,
    /// `buffer` holds a piece of the body, read straight into it, which the next
    /// [`Response::send`] writes with what it has to add.
    lent: bool,
    more: Option<&'a AtomicBool>,
    /// The next message is to wait in the socket for what follows.
    follows: bool,
    no_delay: &'a mut bool,
    sent_flags: &'a Cell<u32>,
    /// A body has been refused.
    refused: &'a Cell<bool>,
}

impl Drop for H1Response<'_> {
    fn drop(&mut self) {
        spare::give(spare::Use::Head, std::mem::take(&mut self.buffer));
    }
}

/// Writes `data` from `sent` on as far as it goes without waiting.
fn poll_out<W: AsyncWrite + Unpin>(
    io: &mut W,
    context: &mut Context<'_>,
    data: &[u8],
    sent: &mut usize,
) -> Poll<io::Result<()>> {
    while *sent < data.len() {
        match Pin::new(&mut *io).poll_write(context, &data[*sent..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::from(ErrorKind::WriteZero)));
            }
            Poll::Ready(Ok(written)) => *sent += written,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => break,
        }
    }
    Poll::Ready(Ok(()))
}

/// [`write_all`] of bytes which stay where they are.
// Not `async fn`, which would hold the arguments twice in the future of every response.
#[expect(clippy::manual_async_fn)]
fn write_past<W: AsyncWrite + Unpin>(
    io: &mut W,
    data: &[u8],
    inactivity: Option<Duration>,
) -> impl Future<Output = io::Result<()>> {
    async move {
        let mut sent = 0;
        poll_fn(|context| poll_out(io, context, data, &mut sent)).await?;
        if sent == data.len() {
            return Ok(());
        }
        rarely(write_all(io, &data[sent..], inactivity)).await
    }
}

fn send_error(error: io::Error) -> SendError {
    match error.kind() {
        ErrorKind::TimedOut => SendError::TimedOut,
        _ => SendError::Gone,
    }
}

/// [`write_all`] of what `buffer` holds. One which has to wait for its peer
/// keeps no more room than the rest needs: a slow reader holds it for long.
// Not `async fn`, which would hold the arguments twice in the future of every response.
#[expect(clippy::manual_async_fn)]
fn write_out<W: AsyncWrite + Unpin>(
    io: &mut W,
    buffer: &mut Vec<u8>,
    inactivity: Option<Duration>,
) -> impl Future<Output = io::Result<()>> {
    async move {
        let mut sent = 0;
        poll_fn(|context| poll_out(io, context, buffer, &mut sent)).await?;
        if sent == buffer.len() {
            return Ok(());
        }
        buffer.drain(..sent);
        if buffer.capacity() > buffer.len() + buffer.len() / 4 + 4096 {
            buffer.shrink_to_fit();
        }
        // Few responses wait for their peer: its timer is not part of the others'.
        rarely(write_all(io, buffer, inactivity)).await
    }
}

impl H1Response<'_> {
    fn note_stop(&mut self) {
        *self.stopped = self.closing.is_some_and(|(shared, _)| shared.stopping());
    }
}

impl Response for H1Response<'_> {
    fn more_follows(&mut self) {
        self.follows = true;
    }

    fn splice_to(&self) -> Option<(SpliceHandle, u64)> {
        let room = self.writer.body_room(self.exchange)?;
        if self.broken.get() {
            return None;
        }
        Some((self.splice?.clone(), room))
    }

    fn pass_body(&mut self, n: u64) {
        self.note_stop();
        self.writer.pass_body(n);
    }

    /// C: h1_nego_ff, h1_done_ff
    fn lends(&self) -> bool {
        self.body_room().is_some()
    }

    fn forward(
        &mut self,
        room: usize,
        fill: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> Result<(), SendError> {
        if self.buffer.capacity() == 0 {
            self.buffer = spare::take(spare::Use::Head);
        }
        self.buffer.clear();
        self.buffer.reserve(room);
        let _ends = fill(&mut self.buffer);
        if self.buffer.is_empty() {
            // Who waits for the server keeps no buffer.
            spare::give(spare::Use::Head, std::mem::take(&mut self.buffer));
        } else {
            self.pass_body(self.buffer.len() as u64);
            self.lent = true;
        }
        Ok(())
    }

    fn body_room(&self) -> Option<u64> {
        // What the source `h1` traces is what the writer is given.
        if self.broken.get() || self.writer.cut || self.writer.trace.is_some() {
            return None;
        }
        self.writer.body_room(self.exchange)
    }

    // Not `async fn`, which would hold the arguments twice in the future of every response.
    #[expect(clippy::manual_async_fn)]
    fn send_body(
        &mut self,
        data: &[u8],
        inactivity: Option<Duration>,
    ) -> impl Future<Output = Result<(), SendError>> {
        async move {
            // A client which reads slowly keeps no buffer of ours.
            spare::give(spare::Use::Head, std::mem::take(&mut self.buffer));
            self.note_stop();
            self.writer.pass_body(data.len() as u64);
            if let Some(more) = self.more {
                let wait = !*self.no_delay && self.writer.expects_more(self.exchange);
                more.store(wait, Ordering::Relaxed);
            }
            let sent = write_past(self.io, data, inactivity).await;
            if let Some(more) = self.more {
                more.store(false, Ordering::Relaxed);
            }
            sent.map_err(send_error)
        }
    }

    fn forwards_unsized(&mut self, unsized_output: bool) {
        self.writer.pad_chunk_size = unsized_output;
    }

    fn release_output(&mut self) {
        if !self.lent {
            spare::give(spare::Use::Head, std::mem::take(&mut self.buffer));
        }
    }

    // Not `async fn`, which would hold the arguments twice in the future of every response.
    #[expect(clippy::manual_async_fn)]
    fn send(
        &mut self,
        message: &mut Message,
        announced: u64,
        inactivity: Option<Duration>,
    ) -> impl Future<Output = Result<(), SendError>> {
        async move {
            // Taken here: most `split`s write nothing.
            if self.buffer.capacity() == 0 {
                self.buffer = spare::take(spare::Use::Head);
            }
            let lent = std::mem::take(&mut self.lent);
            if !lent {
                self.buffer.clear();
            }
            self.note_stop();
            let stopping = self
                .closing
                .is_some_and(|(shared, proxy)| shared.closes(*proxy));
            if message.status_line().is_some() && streams_events(message) {
                *self.no_delay = true;
            }
            let written = self.writer.write(
                self.exchange,
                message,
                announced,
                stopping,
                &mut self.buffer,
            );
            // A response of which something was left out leaves the client with a
            // connection which carries nothing more.
            if self.writer.cut {
                self.exchange.want = Want::Close;
            }
            // What could be formatted before an error still goes out.
            if let Some(more) = self.more {
                let follows = std::mem::take(&mut self.follows);
                let wait = follows || !*self.no_delay && self.writer.expects_more(self.exchange);
                more.store(wait, Ordering::Relaxed);
            }
            if !self.refused.get() {
                self.sent_flags.set(self.writer.stream_flags(self.exchange));
            }
            // `h1_send` drops what a connection in error has to send.
            if self.broken.get() {
                self.buffer.clear();
            }
            let sent = write_out(self.io, &mut self.buffer, inactivity).await;
            if let Some(more) = self.more {
                more.store(false, Ordering::Relaxed);
            }
            // Between the pieces of a body the server may take long: C's buffer is released
            // once it has been sent.
            if lent || self.buffer.is_empty() {
                spare::give(spare::Use::Head, std::mem::take(&mut self.buffer));
            }
            sent.map_err(send_error)?;
            written.map_err(|error| match error {
                WriteError::Unwritable => SendError::Unwritable,
                WriteError::Short => SendError::Short,
            })
        }
    }

    fn complete(&self) -> bool {
        self.writer.is_done() || self.writer.is_tunnel()
    }

    fn is_tunnel(&self) -> bool {
        self.writer.is_tunnel()
    }

    fn takes_interim(&self) -> bool {
        self.exchange.request_flags & MsgFlags::VER_11 != 0
    }

    fn no_delay(&mut self) {
        *self.no_delay = true;
    }

    fn early_data(&mut self) {
        self.exchange.early_data();
    }

    fn no_fast_forward(&mut self) {
        self.writer.fast_forward = false;
    }

    async fn finish(&mut self) {
        let _ = self.io.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::Waker;

    use tokio::io::AsyncReadExt;

    use super::*;

    /// A body which has been read goes into the message in the buffer it was read into, and what
    /// comes of it is what the parser would have made.
    #[test]
    fn a_read_of_body_goes_into_the_message_as_it_is() {
        // A length takes part of a read, and the rest stays; a chunk only all of one, as what
        // may follow its data is for the parser.
        for (head, limit, n) in [
            (
                &b"HTTP/1.1 200 OK\r\ncontent-length: 20000\r\n\r\n"[..],
                15368,
                15360,
            ),
            (
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4e84\r\nhead of the chunk: a hundred bytes of it, which the parser takes with the size line, as it must here..",
                16108,
                16000,
            ),
        ] {
            let mut parser = Parser::response(Options::default(), hap_http::method::Method::Get, None);
            let mut message = Message::new(16384);
            let mut reader = Reader::new(tokio::io::empty(), 16384);
            reader.buffer.extend_from_slice(head);
            let parsed = parser.parse(&mut reader.buffer, &mut message, 16000).unwrap();
            reader.consume(parsed.consumed);
            let body: Vec<u8> = (0..16000u32).map(|at| at as u8).collect();
            let mut message = Message::new(16384);
            reader.buffer = Vec::with_capacity(16400);
            reader.buffer.extend_from_slice(&body);
            let read = reader.buffer.as_ptr();
            let taken = hand_out(&mut reader, &mut parser, &mut message, limit);
            assert_eq!(taken, Some(n), "{head:?}");
            assert_eq!(reader.buffer, body[n..]);
            let data: Vec<_> = message.blocks().collect();
            let [hap_http::message::Block::Data(data)] = &data[..] else {
                panic!("{data:?}");
            };
            assert_eq!(data.as_ptr(), read);
            assert_eq!(data[..], body[..n]);
            let left = if head.ends_with(b"here..") { 20100 - 102 } else { 20000 };
            assert_eq!(parser.body_left(), Some((left - n) as u64));
            // Too little for its buffer: the parser copies it.
            reader.buffer.truncate(100);
            let mut message = Message::new(16384);
            assert_eq!(
                hand_out(&mut reader, &mut parser, &mut message, limit),
                None
            );
        }
    }

    #[test]
    fn finds_the_last_chunk() {
        for (read, skip, whole) in [
            (&b"4\r\nabcd\r\n0\r\n\r\n"[..], 0, true),
            (b"4;a=b\r\nabcd\r\n0\r\nx: y\r\n\r\n", 0, true),
            (b"4\r\nabcd\r\n", 0, false),
            (b"4\r\nabcd\r\n0\r\n", 0, false),
            (b"cd\r\n0\r\n\r\n", 4, true),
            (b"\r\n0\r\n\r\n", 0, true),
            (b"ffffffffffffffffff\r\nab", 0, false),
            (b"", 9, false),
        ] {
            assert_eq!(holds_last_chunk(read, skip), whole, "{read:?} {skip}");
        }
    }

    #[tokio::test]
    async fn what_waits_to_be_written_keeps_no_more_than_it_needs() {
        let (mut near, mut far) = tokio::io::duplex(1024);
        let sent: Vec<u8> = (0..16384u32).map(|at| at as u8).collect();
        let mut buffer = Vec::with_capacity(65536);
        buffer.extend_from_slice(&sent);
        {
            let mut write = pin!(write_out(&mut near, &mut buffer, None));
            let mut context = Context::from_waker(Waker::noop());
            assert!(write.as_mut().poll(&mut context).is_pending());
            let mut got = vec![0; sent.len()];
            tokio::select! {
                done = write => done.unwrap(),
                _ = async {
                    far.read_exact(&mut got).await.unwrap();
                    std::future::pending::<()>().await
                } => {}
            }
        }
        assert!(buffer.capacity() < 32768);
    }

    #[tokio::test]
    async fn a_body_written_past_the_writer_arrives_whole() {
        let (mut near, mut far) = tokio::io::duplex(1024);
        let body: Vec<u8> = (0..16384u32).map(|at| at as u8).collect();
        let mut got = vec![0; body.len()];
        let (written, read) =
            tokio::join!(write_past(&mut near, &body, None), far.read_exact(&mut got));
        written.unwrap();
        read.unwrap();
        assert_eq!(got, body);
    }
}
