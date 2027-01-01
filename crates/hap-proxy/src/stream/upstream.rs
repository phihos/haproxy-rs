//! The server's side of an exchange, whichever protocol it speaks: where the
//! request is written to and where the response is read from.

use crate::h1::Glitched;
use crate::h1::split::{ReadHalf, WriteHalf};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::runtime::timer::timeout_at;
use hap_http::h1::{Hardening, MsgFlags, ParseError, Parser, Snapshot};
use hap_http::message::{BLOCK_OVERHEAD, Message};
use hap_net::{SpliceHandle, Transport};
use tokio::time::Instant;

use crate::h1::{Exchange, ReadError, Reader, Writer, announced};
use crate::h2::backend::Taken;
use crate::server::handle::Handle;

/// Where the request goes.
pub(super) enum Sink<'a> {
    H1 {
        server: &'a mut WriteHalf<Transport>,
        writer: &'a mut Writer,
        exchange: Exchange,
        /// The head, written out already.
        head: Vec<u8>,
        /// The server's socket, where it can be spliced.
        splice: Option<&'a SpliceHandle>,
    },
    H2 {
        stream: &'a Handle,
        /// The head and what of the body came with it.
        first: Message,
        /// `http-send-name-header`: the header and the server's name.
        name: Option<Box<(Vec<u8>, Vec<u8>)>>,
        max_headers: usize,
        drop_trailers: bool,
    },
}

/// Where the response comes from.
pub(super) enum Source<'a> {
    H1 {
        reader: &'a mut Reader<ReadHalf<Transport>>,
        parser: &'a mut Parser,
        /// The server's socket, where it can be spliced.
        splice: Option<&'a SpliceHandle>,
    },
    H2 {
        stream: &'a Handle,
        /// Bytes of the body seen.
        received: u64,
        /// The stream is over and nothing of it is left.
        failed: bool,
    },
}

/// Something of an HTTP/1 response which `show errors` is to have.
pub(super) struct Captured<'a> {
    pub at: Snapshot,
    /// Set where the response is refused.
    pub refused: Option<ParseError>,
    /// See [`hap_http::h1::Parsed::overtaken`].
    pub overtaken: u32,
    /// The glitches the connection counts for it.
    pub glitches: u32,
    pub data: &'a [u8],
    pub head: usize,
    /// The flags of the connection and of the stream, if FastCGI read it.
    pub fcgi: Option<(u32, u32)>,
}

/// Of a read's buffer, this much has to be body for the buffer to go into the message: a smaller
/// piece is copied, so that what waits holds no more room than it needs.
fn fills_its_buffer(n: usize, buffer: &Vec<u8>) -> bool {
    n >= buffer.capacity() - buffer.capacity() / 4 && n >= 4096
}

/// Puts into `message`, which is empty, what [`Parser::parse`] would: body which has been read,
/// without looking at it and without copying it. `None` where that has more to do than move bytes,
/// or where little is there. C: h1_parse_msg_data, which swaps the buffers
fn hand_out<R: tokio::io::AsyncRead + Unpin>(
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

/// What one look for more of the response took.
pub(super) struct Parsed {
    /// Something of what was waiting.
    pub consumed: usize,
}

impl Source<'_> {
    /// Moves what has arrived into `message`, `limit` bytes of payload at
    /// most. An error is a response which cannot be taken.
    pub fn parse(
        &mut self,
        message: &mut Message,
        limit: usize,
        record: impl FnOnce(&Captured<'_>) -> Glitched,
    ) -> Result<Parsed, ()> {
        match self {
            Source::H1 { reader, parser, .. } => {
                if reader.trace.is_none()
                    && let Some(consumed) = hand_out(reader, parser, message, limit)
                {
                    return Ok(Parsed { consumed });
                }
                let trace = reader.trace.as_deref();
                let headed = message.status_line().is_some() || parser.is_done();
                if let Some(side) = trace
                    && !headed
                    && !reader.buffer.is_empty()
                {
                    side.parses_head();
                }
                let parsed = parser.parse(&mut reader.buffer, message, limit);
                if let Some(side) = reader.trace.as_deref() {
                    side.response(parser, message, headed, parsed.is_ok());
                }
                let (at, error, overtaken, glitches) = match &parsed {
                    Ok(parsed) => (parsed.capture, None, parsed.overtaken, parsed.glitches),
                    Err(error) => (Some(error.at), Some(*error), error.overtaken, 1),
                };
                if let Some(at) = at {
                    let verdict = record(&Captured {
                        at,
                        refused: error,
                        overtaken,
                        glitches,
                        data: &reader.buffer,
                        head: reader.head(),
                        fcgi: None,
                    });
                    reader.glitched = reader.glitched.max(verdict);
                }
                let parsed = parsed.map_err(|_| ())?;
                reader.consume(parsed.consumed);
                Ok(Parsed {
                    consumed: parsed.consumed,
                })
            }
            Source::H2 {
                stream,
                received,
                failed,
            } => {
                let held = crate::log::payload(message);
                // The caller says what more the message may take.
                let room = message.used().saturating_add(limit);
                let taken = match stream.take(message, false, room) {
                    Taken::Something => 1,
                    Taken::Nothing => 0,
                    Taken::Invalid => {
                        if let Some(invalid) = stream.take_invalid() {
                            record(&Captured {
                                at: invalid.error.at,
                                refused: Some(invalid.error),
                                overtaken: invalid.error.overtaken,
                                // Only HTTP/1 counts them here.
                                glitches: 0,
                                data: &invalid.data,
                                head: invalid.head,
                                fcgi: Some((invalid.connection, invalid.stream)),
                            });
                        }
                        return Err(());
                    }
                    Taken::Failed => {
                        *failed = true;
                        0
                    }
                };
                *received += crate::log::payload(message).saturating_sub(held);
                Ok(Parsed { consumed: taken })
            }
        }
    }

    /// Whether the response comes from a FastCGI application.
    pub fn is_application(&self) -> bool {
        matches!(self, Source::H2 { stream, .. } if matches!(stream, Handle::Fcgi(_)))
    }

    /// Whether the multiplexer of a FastCGI application is about to hand over more, for the room which what
    /// was just parsed has made.
    pub fn refills(&self) -> bool {
        matches!(self, Source::H2 { stream: Handle::Fcgi(stream), .. } if stream.refills())
    }

    /// What counts as received and is no part of the message.
    pub fn take_uncounted(&self) -> u64 {
        match self {
            Source::H1 { .. } => 0,
            Source::H2 { stream, .. } => stream.take_bare_end(),
        }
    }

    /// Whether what was parsed of a response which [`Source::parse`] has
    /// just refused counts as received.
    pub fn counts_refused(&self) -> bool {
        match self {
            Source::H1 { .. } => false,
            Source::H2 { stream, .. } => stream.counts_refused(),
        }
    }

    /// Whether the server ended a response short of its announced length.
    pub fn cut_short(&self) -> bool {
        matches!(self, Source::H2 { stream: Handle::H2(stream), .. } if stream.cut_short())
    }

    /// Says that filters keep bytes of the body which count against the message's room.
    pub fn set_held(&mut self, held: bool) {
        if let Source::H1 { parser, .. } = self {
            parser.set_held(held);
        }
    }

    /// Bytes which have arrived and are not parsed yet.
    pub fn buffered(&self) -> usize {
        match self {
            Source::H1 { reader, .. } => reader.buffer.len(),
            Source::H2 { .. } => 0,
        }
    }

    /// Reads what has arrived behind a rest which a message had no room for,
    /// up to `room` bytes of both, without waiting. C reads them into the
    /// multiplexer's buffer in one go (`h1_fastfwd`), so they make one DATA
    /// frame. False if the connection has ended.
    pub async fn top_up(&mut self, room: usize) -> bool {
        let Source::H1 { reader, .. } = self else {
            return true;
        };
        let rest = reader.buffer.len();
        if rest == 0 || rest >= room || reader.spent() {
            return true;
        }
        reader.read_at_most(room - rest);
        let read = tokio::select! {
            biased;
            read = reader.fill_now() => read,
            () = std::future::ready(()) => return true,
        };
        read.is_ok()
    }

    /// How many of the bytes which come next are all body ([`Parser::body_left`]).
    pub fn body_left(&self) -> Option<u64> {
        match self {
            Source::H1 { parser, .. } => parser.body_left(),
            Source::H2 { .. } => None,
        }
    }

    /// Whether the body comes in chunks, whose ends follow the data.
    pub fn chunked(&self) -> bool {
        matches!(self, Source::H1 { parser, .. } if parser.flags().has(MsgFlags::CHNK))
    }

    /// Reads behind what has arrived of a body, without waiting, what is missing of `room` bytes,
    /// which the next one takes. False if the connection has ended. C: h1_fastfwd
    pub async fn top_up_for(&mut self, room: usize) -> bool {
        let Source::H1 { reader, .. } = self else {
            return true;
        };
        let rest = reader.buffer.len();
        if rest == 0 || rest >= room {
            return true;
        }
        if reader.spent() {
            tokio::task::yield_now().await;
            reader.turn_had();
        }
        reader.read_for(room - rest);
        let read = tokio::select! {
            biased;
            read = reader.fill_now() => read,
            () = std::future::ready(()) => return true,
        };
        read.is_ok()
    }

    /// Whether the body may be read past this reader into the buffer of who takes it
    /// ([`Source::lend`]). A source whose lines are traced hands it over as it did.
    pub fn lends(&self) -> bool {
        matches!(self, Source::H1 { reader, .. } if reader.trace.is_none())
    }

    /// Whether the others are to have their turn before more is read ([`Reader::owes_turn`]).
    pub fn owes_turn(&self) -> bool {
        matches!(self, Source::H1 { reader, .. } if reader.owes_turn())
    }

    pub fn turn_had(&mut self) {
        if let Source::H1 { reader, .. } = self {
            reader.turn_had();
        }
    }

    /// The next wait is only for something to lend. Not over TLS, whose records have to be read
    /// to be seen.
    pub fn await_only(&mut self) {
        if let Source::H1 {
            reader,
            splice: Some(_),
            ..
        } = self
        {
            reader.await_only();
        }
    }

    /// Appends to `out`, `room` bytes at most of which it has room for, what has arrived of the
    /// body: what was read already, and behind it, or where there is none, what one read gives.
    /// The parser has then passed it. `behind` is whether a read behind a rest is to be tried.
    /// Says what the read brought, pending where there was none. C: h1_fastfwd
    pub fn lend(
        &mut self,
        context: &mut Context<'_>,
        out: &mut Vec<u8>,
        room: usize,
        behind: bool,
    ) -> Poll<Result<usize, ReadError>> {
        let Source::H1 { reader, parser, .. } = self else {
            return Poll::Pending;
        };
        let left = parser.body_left().unwrap_or(0);
        let room = usize::try_from(left).map_or(room, |left| left.min(room));
        let rest = reader.buffer.len().min(room);
        let at = out.len();
        out.extend_from_slice(&reader.buffer[..rest]);
        reader.consume(rest);
        let read = if rest < room && (rest == 0 || behind) {
            reader.poll_read_into(context, out, room - rest)
        } else {
            Poll::Pending
        };
        parser.pass_body((out.len() - at) as u64);
        // What the reader held is no read of this one.
        match read {
            Poll::Ready(Ok(n)) if rest != 0 => Poll::Ready(Ok(rest + n)),
            read => read,
        }
    }

    pub fn read_for(&mut self, room: usize) {
        if let Source::H1 { reader, .. } = self {
            reader.read_for(room);
        }
    }

    /// Whether a stream of HTTP/2 holds what the message had no room for.
    pub fn left_over(&self) -> bool {
        match self {
            Source::H1 { .. } => false,
            Source::H2 { stream, .. } => stream.has_more(),
        }
    }

    /// Whether more has arrived than was taken.
    pub fn has_more(&self) -> bool {
        match self {
            Source::H1 { reader, .. } => !reader.buffer.is_empty(),
            Source::H2 { stream, .. } => stream.has_more(),
        }
    }

    /// The server's end, as far as it can be told from what was parsed: true
    /// if that completed the message.
    pub fn end_of_input(&mut self, message: &mut Message) -> bool {
        match self {
            Source::H1 { parser, .. } => parser.end_of_input(message),
            Source::H2 { .. } => false,
        }
    }

    /// Whether a multiplexed stream is already in error.
    pub fn in_error(&self) -> bool {
        matches!(self, Source::H2 { stream, .. }
            if matches!(&**stream, crate::server::handle::Handle::H2(h) if h.in_error()))
    }

    pub fn is_done(&self) -> bool {
        match self {
            Source::H1 { parser, .. } => parser.is_done(),
            Source::H2 { stream, .. } => stream.complete(),
        }
    }

    pub fn hardening_report(&self) -> (Hardening, Hardening) {
        match self {
            Source::H1 { parser, .. } => parser.hardening_report(),
            Source::H2 { stream, .. } => stream.hardening(),
        }
    }

    pub fn body_len(&self) -> u64 {
        match self {
            Source::H1 { parser, .. } => parser.body_len(),
            Source::H2 {
                stream, received, ..
            } => stream.content_length().unwrap_or(*received),
        }
    }

    pub fn flags(&self) -> MsgFlags {
        match self {
            Source::H1 { parser, .. } => parser.flags(),
            Source::H2 { stream, .. } => {
                if let Some(flags) = stream.parser_flags() {
                    return flags;
                }
                let length = match stream.content_length() {
                    Some(_) => MsgFlags::CLEN,
                    None => 0,
                };
                MsgFlags(MsgFlags::XFER_LEN | MsgFlags::VER_11 | length)
            }
        }
    }

    /// What is left of the data under way of an HTTP/1 server which has not
    /// been read either: what [`Forwarding::read`](super::count::Forwarding::read)
    /// takes.
    pub fn unbuffered_body_left(&self) -> Option<u64> {
        match self {
            Source::H1 { reader, parser, .. } => crate::h1::unread(parser, reader),
            Source::H2 { .. } => None,
        }
    }

    /// Bytes of a chunk announced and not there.
    pub fn announced(&self) -> u64 {
        match self {
            Source::H1 { parser, .. } => announced(parser),
            Source::H2 { .. } => 0,
        }
    }

    /// The server's socket and how much of the body may be taken there past
    /// the parser, which has nothing left to look at.
    pub fn splice_from(&self) -> Option<(SpliceHandle, u64)> {
        let Source::H1 {
            reader,
            parser,
            splice,
        } = self
        else {
            return None;
        };
        let left = parser.body_left()?;
        Some((splice.filter(|_| reader.buffer.is_empty())?.clone(), left))
    }

    /// That many have been.
    pub fn pass_body(&mut self, n: u64) {
        if let Source::H1 { parser, .. } = self {
            parser.pass_body(n);
        }
    }

    /// The socket has failed a `splice()`.
    pub fn failed(&mut self, error: &std::io::Error) {
        if let Source::H1 { reader, .. } = self {
            reader.failed(error);
        }
    }

    pub fn read_at_most(&mut self, most: usize) {
        if let Source::H1 { reader, .. } = self {
            reader.read_at_most(most);
        }
    }

    /// Waits for more, for `inactivity` and until `deadline` at most.
    // Not `async fn`, which would hold the arguments twice in the future of every response.
    #[expect(clippy::manual_async_fn)]
    pub fn fill_before(
        &mut self,
        inactivity: Option<Duration>,
        deadline: Option<Instant>,
    ) -> impl Future<Output = Result<usize, ReadError>> {
        async move {
            match self {
                Source::H1 { reader, .. } => reader.fill_before(inactivity, deadline).await,
                Source::H2 { stream, failed, .. } => {
                    if *failed {
                        return Err(ReadError::Failed);
                    }
                    let idle = inactivity.map(|t| Instant::now() + t);
                    let wait = stream.readable();
                    match deadline.into_iter().chain(idle).min() {
                        Some(at) => timeout_at(at, wait)
                            .await
                            .map_err(|_| ReadError::TimedOut)?,
                        None => wait.await,
                    }
                    Ok(1)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hap_http::h1::Options;
    use hap_http::method::Method;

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
            let mut parser = Parser::response(Options::default(), Method::Get, None);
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
}
