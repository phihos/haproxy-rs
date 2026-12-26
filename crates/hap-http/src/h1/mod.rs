//! HTTP/1: an incremental parser for requests and responses, and the serializer.
//!
//! The caller keeps the bytes received and drops what [`Parser::parse`] reports
//! as consumed. One parser reads one message (with the interim responses before
//! a final one); output goes to a [`Message`].

mod body;
mod convert;
mod framing;
mod head;
pub mod options;
mod raw;
mod scan;
pub mod serialize;
mod state;
mod trailers;
pub mod websocket;

pub use raw::parse_raw_response;

pub use framing::{BadEncoding, parse_connection, parse_transfer_encoding, parse_upgrade};
pub use options::{Direction, Hardening, LiveHardening, Options, Violations};
pub use state::{MsgFlags, State};

use crate::message::{BLOCK_OVERHEAD, BUFFER_HEADER_SIZE, Block, Message};
use crate::method::Method;
use body::{Body, LineScan};
use convert::Converted;
use head::Head;
use scan::{Context, Cursor, Scanned, scan};
use trailers::Trailers;

/// A buffer with less free space than this cannot take more input.
/// C: HTX_BUF_OVERHEAD
const BUFFER_OVERHEAD: usize = BUFFER_HEADER_SIZE + 2 * BLOCK_OVERHEAD;

/// The parser's view of a message at some point, as `show errors` records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    /// Offset of the offending byte: in the head for head errors, in the input
    /// of the call for body errors.
    pub position: usize,
    pub state: State,
    pub flags: MsgFlags,
    /// Bytes left of the content length or chunk.
    pub curr_len: u64,
    pub body_len: u64,
}

/// The message is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    /// Status of the error response: what the request earns, 502 for a response.
    pub status: u16,
    pub at: Snapshot,
    /// Records made in the same call before this one, which takes their
    /// place.
    pub overtaken: u32,
    /// It is in the body or the trailers, so the head was taken.
    pub in_body: bool,
    /// C records it before it marks the message as refused: a missing
    /// websocket key.
    pub unmarked: bool,
}

impl Parsed {
    fn record(&mut self, snapshot: Snapshot) {
        self.overtaken += u32::from(self.capture.is_some());
        self.capture = Some(snapshot);
    }
}

impl ParseError {
    fn of_body(self) -> ParseError {
        ParseError {
            in_body: true,
            ..self
        }
    }
}

/// What a call did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Bytes to drop from the front of the input.
    pub consumed: usize,
    /// The output must be drained before more can be parsed.
    pub congested: bool,
    /// A violation that was accepted, to be recorded.
    pub capture: Option<Snapshot>,
    /// Records which that one takes the place of.
    pub overtaken: u32,
    /// Violations of the heads which were let pass, each a glitch of the
    /// connection (C: h1_report_glitch in h1_handle_headers).
    pub glitches: u32,
}

/// Parser of one message.
#[derive(Debug, Clone)]
pub struct Parser {
    ctx: Context,
    state: State,
    /// Where to resume in the head, then its length.
    next: usize,
    method: Option<Method>,
    status: u16,
    websocket_key: Option<[u8; 24]>,
    /// What is kept between calls of an unfinished size line or trailer section.
    size_line: LineScan,
    trailers: Option<Box<trailers::Progress>>,
    /// The caller keeps bytes of the message outside `out` which count against its room.
    held: bool,
    /// A FastCGI application's response, which starts with its headers.
    fcgi: bool,
    /// An interim response said `close`. It holds for the connection, though
    /// the final response does not repeat it (`h1s_set_srv_conn_mode`).
    interim_close: bool,
}

impl Parser {
    fn new(options: Options, flags: u32, state: State) -> Parser {
        Parser {
            ctx: Context {
                options,
                flags: MsgFlags(flags | MsgFlags::NO_PHDR | MsgFlags::CLEAN_CONN_HDR),
                captured: None,
                curr_len: 0,
                body_len: 0,
                found: Hardening::NONE,
                fixed: Hardening::NONE,
            },
            state,
            next: 0,
            method: None,
            status: 0,
            websocket_key: None,
            size_line: LineScan::default(),
            trailers: None,
            held: false,
            fcgi: false,
            interim_close: false,
        }
    }

    pub fn request(options: Options) -> Parser {
        Parser::new(options, 0, State::RqBefore)
    }

    /// A parser for the response to a request made with `method`. `websocket_key`
    /// is the key sent to the server if it was generated here, so that the
    /// answer can be checked.
    pub fn response(options: Options, method: Method, websocket_key: Option<[u8; 24]>) -> Parser {
        let meth = match method {
            Method::Head => MsgFlags::METH_HEAD,
            Method::Connect => MsgFlags::METH_CONNECT,
            _ => 0,
        };
        let mut parser = Parser::new(options, MsgFlags::RESP | meth, State::RpBefore);
        parser.method = Some(method);
        parser.websocket_key = websocket_key;
        parser
    }

    /// A parser for what a FastCGI application writes: headers without a
    /// status line, then the body. `version_11` is the request's.
    /// C: fcgi_strm_parse_response
    pub fn fcgi_response(options: Options, method: Method, version_11: bool) -> Parser {
        let mut parser = Parser::response(options, method, None);
        if version_11 {
            parser.ctx.flags.set(MsgFlags::VER_11);
        }
        parser.state = State::HdrFirst;
        parser.fcgi = true;
        parser
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Whether the whole message has been read.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    pub fn flags(&self) -> MsgFlags {
        self.ctx.flags
    }

    /// Whether an interim response has asked for the connection to be closed.
    pub fn interim_close(&self) -> bool {
        self.interim_close
    }

    pub fn curr_len(&self) -> u64 {
        self.ctx.curr_len
    }

    pub fn body_len(&self) -> u64 {
        self.ctx.body_len
    }

    /// The method of the request, once its head is read.
    pub fn method(&self) -> Option<Method> {
        self.method
    }

    /// The status of the last response head read.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The `Sec-WebSocket-Key` of an upgrade request.
    pub fn websocket_key(&self) -> Option<[u8; 24]> {
        self.websocket_key
    }

    /// Hardening checks whose condition was met, and those that were applied.
    pub fn hardening_report(&self) -> (Hardening, Hardening) {
        (self.ctx.found, self.ctx.fixed)
    }

    fn snapshot(&self, position: usize) -> Snapshot {
        Snapshot {
            position,
            state: self.state,
            flags: self.ctx.flags,
            curr_len: self.ctx.curr_len,
            body_len: self.ctx.body_len,
        }
    }

    fn error(&self, status: u16, position: usize) -> ParseError {
        let status = if self.ctx.flags.has(MsgFlags::RESP) {
            502
        } else {
            status
        };
        ParseError {
            status,
            at: self.snapshot(position),
            overtaken: 0,
            in_body: false,
            unmarked: false,
        }
    }

    /// How many of the bytes which come next are all body, so that they may
    /// pass without being read here; `u64::MAX` for as many as there are.
    /// `None` where something of the framing is due.
    pub fn body_left(&self) -> Option<u64> {
        let flags = self.ctx.flags;
        match self.state {
            State::Data if flags.has(MsgFlags::CLEN) || flags.has(MsgFlags::CHNK) => {
                Some(self.ctx.curr_len).filter(|&n| n != 0)
            }
            State::Data if !flags.has(MsgFlags::XFER_LEN) => Some(u64::MAX),
            State::Tunnel => Some(u64::MAX),
            _ => None,
        }
    }

    /// `n` bytes of the body, no more than [`Parser::body_left`], have passed.
    pub fn pass_body(&mut self, n: u64) {
        let flags = self.ctx.flags;
        if self.state != State::Data || !flags.has(MsgFlags::CLEN) && !flags.has(MsgFlags::CHNK) {
            self.ctx.body_len += n;
            return;
        }
        self.ctx.curr_len = self.ctx.curr_len.saturating_sub(n);
        if self.ctx.curr_len == 0 {
            self.state = if flags.has(MsgFlags::CLEN) {
                State::Done
            } else {
                State::ChunkCrlf
            };
        }
    }

    /// Switches to copying bytes as tunnel data, after an upgrade or a CONNECT.
    pub fn set_tunnel(&mut self) {
        self.state = State::Tunnel;
        self.ctx
            .flags
            .clear(MsgFlags::XFER_LEN | MsgFlags::CLEN | MsgFlags::CHNK);
    }

    /// The peer closed. Returns whether the message is complete: a response
    /// without a length ends here.
    pub fn end_of_input(&mut self, out: &mut Message) -> bool {
        if self.state == State::Data && !self.ctx.flags.has(MsgFlags::XFER_LEN) {
            self.state = State::Done;
            out.set_eom();
        }
        self.state == State::Done
    }

    /// Parses as much of `input` as it can into `out`, adding at most `limit`
    /// bytes to it (normally `tune.bufsize` less the message header and
    /// `tune.maxrewrite`).
    ///
    /// Says whether the caller still holds bytes of the message elsewhere, so that an empty `out` does not
    /// mean that all of the buffer is free: trailers which do not fit then wait.
    pub fn set_held(&mut self, held: bool) {
        self.held = held;
    }

    /// The input may be modified: folded header lines and `Connection` values are
    /// rewritten in place, as `show errors` prints them.
    /// C: mux_h1.c: h1_process_demux
    pub fn parse(
        &mut self,
        input: &mut [u8],
        out: &mut Message,
        limit: usize,
    ) -> Result<Parsed, ParseError> {
        let mut parsed = Parsed::default();
        self.parse_parts(input, out, limit, &mut parsed)
            .map_err(|error| ParseError {
                overtaken: parsed.overtaken + u32::from(parsed.capture.is_some()),
                ..error
            })?;
        Ok(parsed)
    }

    fn parse_parts(
        &mut self,
        input: &mut [u8],
        out: &mut Message,
        limit: usize,
        parsed: &mut Parsed,
    ) -> Result<(), ParseError> {
        let mut room = limit;
        loop {
            let used = out.used();
            let at = parsed.consumed;
            match self.state {
                State::Done => break,
                State::Trailers => {
                    let done = self
                        .parse_trailers(&mut input[at..], at, out, room, parsed)
                        .map_err(ParseError::of_body)?;
                    if !done {
                        break;
                    }
                }
                State::Data | State::ChunkSize | State::ChunkCrlf | State::Tunnel => {
                    let taken = self
                        .parse_body(&input[at..], at, out, room)
                        .map_err(ParseError::of_body)?;
                    parsed.consumed += taken;
                    if self.state < State::Trailers || taken == 0 && self.state == State::Tunnel {
                        parsed.congested = parsed.consumed < input.len()
                            && matches!(self.state, State::Data | State::Tunnel);
                        break;
                    }
                }
                _ => {
                    if !self.parse_head(&mut input[at..], at, out, room, parsed)? {
                        break;
                    }
                }
            }
            room = room.saturating_sub(out.used().saturating_sub(used));
        }
        Ok(())
    }

    fn parse_body(
        &mut self,
        input: &[u8],
        offset: usize,
        out: &mut Message,
        room: usize,
    ) -> Result<usize, ParseError> {
        let mut body = Body {
            state: self.state,
            curr_len: self.ctx.curr_len,
            body_len: self.ctx.body_len,
            line: self.size_line,
        };
        let result = body.parse(self.ctx.flags, input, out, room);
        self.state = body.state;
        self.size_line = body.line;
        self.ctx.curr_len = body.curr_len;
        self.ctx.body_len = body.body_len;
        // a size line that fills the buffer can never be completed; C reports it
        // that way even when the line was found to be wrong
        let stuck = offset == 0
            && self.state == State::ChunkSize
            && self.ctx.flags.has(MsgFlags::CHNK)
            && !input.is_empty()
            && input.len() + BUFFER_OVERHEAD >= self.ctx.options.buffer_size;
        match result {
            Err(_) | Ok(0) if stuck => Err(self.error(400, 0)),
            Err(bad) => Err(self.error(400, offset + bad.position)),
            Ok(taken) => Ok(taken),
        }
    }

    /// Returns false when nothing more can be done in this call.
    fn parse_trailers(
        &mut self,
        input: &mut [u8],
        offset: usize,
        out: &mut Message,
        room: usize,
        parsed: &mut Parsed,
    ) -> Result<bool, ParseError> {
        if input.is_empty() {
            return Ok(false);
        }
        if room == 0 {
            parsed.congested = true;
            return Ok(false);
        }
        let held = self.held;
        match trailers::parse(&mut self.ctx, &mut self.trailers, input, out, (room, held)) {
            Trailers::Added(len) => {
                parsed.consumed += len;
                self.state = State::Done;
                out.set_eom();
                Ok(true)
            }
            Trailers::NoRoom => {
                parsed.congested = true;
                Ok(false)
            }
            Trailers::NeedMore => {
                if offset == 0 && input.len() + BUFFER_OVERHEAD >= self.ctx.options.buffer_size {
                    return Err(self.error(400, self.next));
                }
                Ok(false)
            }
            Trailers::Invalid(position) => {
                let position = position.map_or(self.next, |p| offset + p);
                Err(self.error(400, position))
            }
        }
    }

    /// Returns false when nothing more can be done in this call.
    fn parse_head(
        &mut self,
        input: &mut [u8],
        offset: usize,
        out: &mut Message,
        room: usize,
        parsed: &mut Parsed,
    ) -> Result<bool, ParseError> {
        let response = self.ctx.flags.has(MsgFlags::RESP);
        if input.is_empty() {
            return Ok(false);
        }
        // with no room at all the input is not even looked at
        if room == 0 {
            parsed.congested = true;
            return Ok(false);
        }
        let (mut head, len) = loop {
            let full = matches!(self.state, State::RqBefore | State::RpBefore)
                || self.fcgi && self.state == State::HdrFirst && self.next == 0;
            let mut head = full.then(Head::default);
            let mut cursor = Cursor::new(self.state, self.next);
            match scan(input, &mut cursor, &mut self.ctx, head.as_mut()) {
                Err(invalid) => {
                    self.state = invalid.state;
                    self.next = invalid.position;
                    return Err(self.error(400, invalid.position));
                }
                Ok(Scanned::NeedMore) => {
                    self.state = cursor.state;
                    self.next = cursor.next;
                    if offset == 0 && input.len() + BUFFER_OVERHEAD >= self.ctx.options.buffer_size
                    {
                        let status = if self.state < State::HdrFirst {
                            414
                        } else {
                            431
                        };
                        return Err(self.error(status, self.next));
                    }
                    return Ok(false);
                }
                Ok(Scanned::Restart) => {
                    // A FastCGI response does not say its version again.
                    let version = if self.fcgi { MsgFlags::VER_11 } else { 0 };
                    let kept = MsgFlags::RESTART_MASK | version;
                    self.reset_head(self.ctx.flags.0 & kept);
                }
                Ok(Scanned::Complete(len)) => break (head.unwrap_or_default(), len),
            }
        };
        self.next = len;
        self.state = convert::body_state(self.ctx.flags);

        let version = if self.fcgi {
            Some(convert::fcgi_version(&self.ctx))
        } else {
            convert::version(&mut self.ctx, &head, input)
        };
        let Some(version) = version else {
            let line = &head.line;
            let position = if response {
                line.first.start
            } else {
                line.third.start
            };
            // counted from the start of the input, unlike other head errors
            return Err(self.error(400, offset + position));
        };
        let mut done = false;
        let convert = if self.fcgi {
            convert::fcgi_response
        } else if response {
            convert::response
        } else {
            convert::request
        };
        let converted = convert(
            &mut self.ctx,
            &mut head,
            &mut done,
            input,
            version,
            out,
            room,
        );
        if done {
            self.state = State::Done;
        }
        match converted {
            Err(refused) => return Err(self.error(refused.0, self.next)),
            Ok(Converted::NoRoom) => {
                // the head is parsed again once there is room
                // The request's version and method, which a FastCGI
                // response does not say again, stay.
                let kept = MsgFlags::CONN_CLO | MsgFlags::CONN_KAL | MsgFlags::VER_11;
                let meth = MsgFlags::METH_HEAD | MsgFlags::METH_CONNECT;
                let flags = self.ctx.flags.0 & (kept | meth | MsgFlags::RESP)
                    | MsgFlags::NO_PHDR
                    | MsgFlags::CLEAN_CONN_HDR;
                self.reset_head(flags);
                self.ctx.captured = None;
                parsed.congested = true;
                return Ok(false);
            }
            Ok(Converted::Added) => {}
        }

        let method = if response {
            self.status = head.line.status;
            None
        } else {
            let method = Method::from_bytes(&input[head.line.first.clone()]);
            self.method = Some(method);
            Some(method)
        };
        self.check_head(method, out, parsed)?;
        if let Some(position) = self.ctx.captured {
            parsed.glitches += 1;
            // a websocket key which is let pass has been recorded already
            parsed.record(self.snapshot(position));
        }
        parsed.consumed += len;

        // an interim response is followed by another one
        if response && self.status < 200 && (self.status == 100 || self.status >= 102) {
            self.interim_close |= self.ctx.flags.has(MsgFlags::CONN_CLO);
            let flags = self.ctx.flags.0 & (MsgFlags::METH_HEAD | MsgFlags::METH_CONNECT);
            self.reset_head(flags | MsgFlags::RESP | MsgFlags::NO_PHDR | MsgFlags::CLEAN_CONN_HDR);
            self.ctx.captured = None;
        }
        Ok(true)
    }

    fn reset_head(&mut self, flags: u32) {
        self.ctx.flags = MsgFlags(flags);
        self.state = if self.fcgi {
            State::HdrFirst
        } else if self.ctx.flags.has(MsgFlags::RESP) {
            State::RpBefore
        } else {
            State::RqBefore
        };
        self.next = 0;
        self.ctx.curr_len = 0;
        self.ctx.body_len = 0;
    }

    /// Checks on a converted head. C: mux_h1.c: h1_handle_headers
    fn check_head(
        &mut self,
        method: Option<Method>,
        out: &Message,
        parsed: &mut Parsed,
    ) -> Result<(), ParseError> {
        let flags = self.ctx.flags;
        if !self.ctx.options.payload_with_any_method
            && !flags.has(MsgFlags::RESP | MsgFlags::VER_11)
            && ((flags.has(MsgFlags::CLEN) && self.ctx.body_len != 0) || flags.has(MsgFlags::CHNK))
            && matches!(method, Some(Method::Get | Method::Head | Method::Delete))
        {
            return Err(self.error(413, self.ctx.captured.unwrap_or(self.next)));
        }
        if flags.has(MsgFlags::TE_OTHER) {
            return Err(self.error(422, self.ctx.captured.unwrap_or(self.next)));
        }
        let websocket = MsgFlags::CONN_UPG | MsgFlags::UPG_WEBSOCKET;
        if flags.0 & websocket == websocket && !self.find_websocket_key(out) {
            let position = self.ctx.captured.unwrap_or(self.next);
            if !self.ctx.options.accept.allows(Violations::WEBSOCKET_KEY) {
                return Err(ParseError {
                    unmarked: true,
                    ..self.error(400, position)
                });
            }
            parsed.record(self.snapshot(position));
            parsed.glitches += 1;
        }
        Ok(())
    }

    /// Looks for the key of a request, or checks the answer of a response.
    /// C: h1_search_websocket_key
    fn find_websocket_key(&mut self, out: &Message) -> bool {
        let response = self.ctx.flags.has(MsgFlags::RESP);
        // only the headers of the message just added, from the last one
        let fields = out
            .blocks()
            .rev()
            .take_while(|b| !matches!(b, Block::Request(_) | Block::Response(_)));
        for block in fields {
            let Block::Header(f) = block else { continue };
            if !response && f.name == b"sec-websocket-key" {
                if let Ok(key) = <[u8; 24]>::try_from(f.value.as_slice()) {
                    self.websocket_key = Some(key);
                    return true;
                }
            } else if response && f.name == b"sec-websocket-accept" {
                return self
                    .websocket_key
                    .is_none_or(|key| websocket::accept_key(&key).eq_ignore_ascii_case(&f.value));
            }
        }
        false
    }
}
