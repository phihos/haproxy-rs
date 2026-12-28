//! What one HTTP/3 connection does with what its streams receive, and what it
//! sends on its own behalf. C: h3.c
//!
//! Nothing here holds received bytes: the caller's stream buffer does, and
//! [`Connection::receive`] says how many of them are done with.

use hap_core::varint;

use super::qpack::{self, Instruction};
use super::receive::{self, Context, Length, Refusal};
use super::{
    Code, Counters, Function, Point, Step as Told, Watch, frame_type, setting, stream_type,
};
use crate::h1::{Hardening, Options};
use crate::header_list::Checks;
use crate::message::{LineFlags, Message};

/// `sizeof(ncb_sz_t)`: what C's receive buffer keeps for itself. A frame which
/// must be whole cannot be longer than the rest.
const RECEIVE_BUFFER_RESERVE: usize = 4;

/// The settings of the configuration which concern a connection.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// `hardening` is the profile of this connection; `accept`, `max_headers`
    /// and `buffer_size` are also used.
    pub options: Options,
    /// `tune.maxrewrite`
    pub max_rewrite: usize,
    /// `option accept-unsafe-violations-in-http-request`
    pub relaxed: bool,
}

/// What a stream is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// Bidirectional: one request and its response.
    Request,
    /// Unidirectional, whose type has not come yet.
    Untyped,
    Control,
    QpackEncoder,
    QpackDecoder,
    /// Unidirectional of a type which is ignored.
    Unknown,
}

/// How far the peer's message has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Before,
    Headers,
    Data,
    Trailers,
}

/// What the connection keeps about a stream on which the peer sends.
#[derive(Debug, Clone)]
pub struct Stream {
    /// Its number, for whoever watches.
    id: u64,
    /// A frame is being read (`demux_frame_type != H3_FT_UNINIT`).
    demux: bool,
    kind: StreamKind,
    state: State,
    frame_type: u64,
    /// What of the current frame is still to come.
    frame_left: u64,
    length: Length,
    /// The stream was given up: what else comes is dropped.
    failed: bool,
    found: Hardening,
    fixed: Hardening,
}

impl Stream {
    fn new(kind: StreamKind) -> Stream {
        Stream {
            id: 0,
            demux: false,
            kind,
            state: State::Before,
            frame_type: 0,
            frame_left: 0,
            length: Length::default(),
            failed: false,
            found: Hardening::NONE,
            fixed: Hardening::NONE,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// The type of the frame being read and what of it is still to come.
    pub fn frame(&self) -> Option<(u64, u64)> {
        self.demux.then_some((self.frame_type, self.frame_left))
    }

    pub fn kind(&self) -> StreamKind {
        self.kind
    }

    /// The `content-length` of the peer's message.
    pub fn declared_length(&self) -> Option<u64> {
        self.length.declared
    }

    /// The hardening conditions met and acted on in what the peer sent.
    pub fn hardening(&self) -> (Hardening, Hardening) {
        (self.found, self.fixed)
    }

    /// The code with which the connection is closed if the peer resets the
    /// stream or asks to stop it (`h3_close()`), which holds for our own
    /// control stream too.
    pub fn critical(&self) -> Option<Code> {
        matches!(
            self.kind,
            StreamKind::Control | StreamKind::QpackEncoder | StreamKind::QpackDecoder
        )
        .then_some(Code::H3_CLOSED_CRITICAL_STREAM)
    }

    /// The stream is the peer's control stream.
    pub fn is_control(&self) -> bool {
        matches!(self.kind, StreamKind::Control)
    }

    /// To be told when the response to a HEAD is awaited, which has no content
    /// whatever length it declares.
    pub(super) fn expect_no_content(&mut self) {
        self.length.bodyless = true;
    }
}

/// What the caller does next. But for `Close`, the bytes counted as consumed
/// are dropped from the stream's buffer first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing more can be done with what there is. If nothing was consumed, a
    /// frame may be cut by a border of the receive buffers.
    More,
    /// The head of a request or a response was appended. Call again if there
    /// is data left.
    Head,
    /// The message has no room. Call again once it has been taken from.
    Full,
    /// Stop reading and reset the stream, both with this code.
    Reset(Code),
    /// Stop reading with this code.
    StopReading(Code),
    /// Close the connection with this code.
    Close(Code),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub consumed: usize,
    pub outcome: Outcome,
}

/// Why the upper layer closes its side of a request stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalClose {
    /// The message is over; `sent` if any byte of the stream has gone out.
    Normal {
        sent: bool,
    },
    Abort,
    /// The stream and its connection are to go.
    KillConnection,
    /// Only what the peer still sends is unwanted.
    Read,
}

/// What a [`LocalClose`] does on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAction {
    /// End the stream.
    Finish,
    Reset(Code),
    /// Reset the stream and close the connection with the code.
    ResetAndClose(Code),
    StopReading(Code),
}

/// C: h3_lclose
pub fn local_close(why: LocalClose) -> LocalAction {
    match why {
        LocalClose::Normal { sent: true } => LocalAction::Finish,
        // some clients close the connection on an end without a HEADERS frame
        LocalClose::Normal { sent: false } | LocalClose::Abort => {
            LocalAction::Reset(Code::H3_REQUEST_CANCELLED)
        }
        LocalClose::KillConnection => LocalAction::ResetAndClose(Code::H3_EXCESSIVE_LOAD),
        LocalClose::Read => LocalAction::StopReading(Code::H3_REQUEST_CANCELLED),
    }
}

/// The HTTP/3 state of a connection.
pub struct Connection {
    watch: Option<Watch>,
    /// We opened it.
    client: bool,
    settings: Settings,
    /// Of the peer's SETTINGS.
    settings_received: bool,
    /// The peer's unidirectional streams which may exist once.
    opened: [bool; 3],
    control_sent: bool,
    /// The first bidirectional stream of the peer which has not been opened.
    next_request: u64,
    goaway_sent: Option<u64>,
    goaway_received: Option<u64>,
    /// Faults of the peer, for `tune.quic.fe.sec.glitches-threshold`; a
    /// connection over it is closed with H3_EXCESSIVE_LOAD.
    glitches: u32,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection")
    }
}

/// The type and the length of the frame at the front.
fn frame_header(data: &mut &[u8]) -> Option<(u64, u64)> {
    let mut rest = *data;
    let header = (varint::get(&mut rest)?, varint::get(&mut rest)?);
    *data = rest;
    Some(header)
}

/// Whether the type is one which is looked at only when the frame is whole.
/// C: h3_frame_is_known
fn is_known(kind: u64) -> bool {
    kind <= 9 || kind == frame_type::MAX_PUSH_ID
}

/// A frame which holds one identifier and nothing else.
fn identifier(mut payload: &[u8]) -> Result<u64, Code> {
    match varint::get(&mut payload) {
        Some(id) if payload.is_empty() => Ok(id),
        _ => Err(Code::H3_FRAME_ERROR),
    }
}

/// Why a frame or a stream ends what is being done.
enum Fault {
    /// The connection is closed; `true` if the peer is blamed with a glitch.
    Connection(Code, bool),
    /// The stream is reset; `true` for a glitch.
    Stream(Code, bool),
}

/// What became of a frame's payload.
struct Step {
    taken: usize,
    outcome: Option<Outcome>,
}

impl Step {
    fn taken(taken: usize) -> Step {
        Step {
            taken,
            outcome: None,
        }
    }
}

impl Connection {
    /// The `http-hardening` checks which messages are read with from here on.
    pub fn set_hardening(&mut self, checks: Hardening) {
        self.settings.options.hardening = checks;
    }

    pub fn new(client: bool, settings: Settings) -> Connection {
        Connection {
            watch: None,
            client,
            settings,
            settings_received: false,
            opened: [false; 3],
            control_sent: false,
            next_request: u64::from(client),
            goaway_sent: None,
            goaway_received: None,
            glitches: 0,
        }
    }

    /// Whom to tell what is done, or nobody.
    pub fn watch(&mut self, watch: Option<Watch>) {
        self.watch = watch;
    }

    pub fn watched(&self) -> bool {
        self.watch.is_some()
    }

    #[inline]
    fn tell(&self, stream: &Stream, step: Told<'_>) {
        if self.watch.is_some() {
            self.tell_watcher(stream, step);
        }
    }

    #[cold]
    #[inline(never)]
    fn tell_watcher(&self, stream: &Stream, step: Told<'_>) {
        if let Some(watch) = &self.watch {
            watch(step, stream);
        }
    }

    pub fn glitches(&self) -> u32 {
        self.glitches
    }

    /// The identifier of the peer's GOAWAY: no new request is to be made.
    pub fn goaway_received(&self) -> Option<u64> {
        self.goaway_received
    }

    /// The first bytes of our control stream, the only stream we open: its
    /// type and SETTINGS. `streams` is how many unidirectional streams the
    /// peer lets us open. The transport is not to hold that stream to its
    /// congestion window (`set_unrestricted`, before the first write) and
    /// closes the connection with H3_CLOSED_CRITICAL_STREAM if the peer ends
    /// it (`set_critical`). C: h3_finalize, h3_control_send
    pub fn start(&mut self, streams: u64) -> Result<Vec<u8>, Code> {
        if streams < 3 {
            self.glitches += 1;
            return Err(Code::H3_GENERAL_PROTOCOL_ERROR);
        }
        let mut settings = Vec::new();
        for (id, value) in [
            (setting::QPACK_MAX_TABLE_CAPACITY, 0),
            (setting::QPACK_BLOCKED_STREAMS, 4096),
            (setting::MAX_FIELD_SECTION_SIZE, varint::MAX),
        ] {
            varint::put(&mut settings, id);
            varint::put(&mut settings, value);
        }
        let mut out = Vec::new();
        varint::put(&mut out, stream_type::CONTROL);
        varint::put(&mut out, frame_type::SETTINGS);
        varint::put_bytes(&mut out, &settings);
        self.control_sent = true;
        Ok(out)
    }

    /// The GOAWAY to put on our control stream, if it is open and takes it;
    /// it counts as sent either way. The connection is then closed with
    /// H3_NO_ERROR. C: h3_send_goaway, h3_shutdown
    pub fn goaway(&mut self) -> Option<Vec<u8>> {
        let id = if self.client { 0 } else { self.next_request };
        self.goaway_sent = Some(id);
        if !self.control_sent {
            return None;
        }
        let mut payload = Vec::new();
        varint::put(&mut payload, id);
        let mut out = Vec::new();
        varint::put(&mut out, frame_type::GOAWAY);
        varint::put_bytes(&mut out, &payload);
        Some(out)
    }

    /// The state for stream `id`. With a code, stop reading and reset it at
    /// once: it is past our GOAWAY. C: h3_attach
    pub fn open(&mut self, id: u64) -> (Stream, Option<Code>) {
        if id & 2 != 0 {
            let mut stream = Stream::new(StreamKind::Untyped);
            stream.id = id;
            return (stream, None);
        }
        let mut stream = Stream::new(StreamKind::Request);
        stream.id = id;
        if id & 1 == u64::from(!self.client) {
            // one of ours
            return (stream, None);
        }
        self.next_request = self.next_request.max(id + 4);
        let refused = self.goaway_sent.is_some_and(|first| id >= first);
        stream.failed = refused;
        (stream, refused.then_some(Code::H3_REQUEST_REJECTED))
    }

    /// Takes what has arrived on `stream` without a gap: `data`, and `fin` if
    /// the stream ends with it. Appends to `out` what belongs to the message.
    /// To be called again while there is data and the outcome is
    /// [`Outcome::Head`], and after `Full` or `More` once there is room or
    /// more data. C: h3_rcv_buf
    pub fn receive(
        &mut self,
        stream: &mut Stream,
        data: &[u8],
        fin: bool,
        out: &mut Message,
        counters: &Counters,
    ) -> Received {
        let mut rest = data;
        self.tell(stream, Told::Enter(Function::Receive));
        let outcome = match self.demultiplex(stream, &mut rest, fin, out, counters) {
            Ok(outcome) => outcome,
            Err(Fault::Connection(code, glitch)) => {
                self.glitches += u32::from(glitch);
                Outcome::Close(code)
            }
            Err(Fault::Stream(code, glitch)) => {
                self.glitches += u32::from(glitch);
                stream.failed = true;
                rest = &[];
                Outcome::Reset(code)
            }
        };
        if stream.frame_left == 0 {
            stream.demux = false;
        }
        let left = match outcome {
            Outcome::Close(_) => Told::Failed(Function::Receive),
            _ => Told::Leave(Function::Receive),
        };
        self.tell(stream, left);
        Received {
            consumed: data.len() - rest.len(),
            outcome,
        }
    }

    fn demultiplex(
        &mut self,
        stream: &mut Stream,
        data: &mut &[u8],
        fin: bool,
        out: &mut Message,
        counters: &Counters,
    ) -> Result<Outcome, Fault> {
        if stream.failed {
            *data = &[];
            return Ok(Outcome::More);
        }
        if stream.kind == StreamKind::Untyped {
            self.tell(stream, Told::Enter(Function::UniInit));
            let Some(kind) = varint::get(data) else {
                self.tell(stream, Told::At(Point::UniTypeIncomplete));
                self.tell(stream, Told::Leave(Function::UniInit));
                return Ok(Outcome::More);
            };
            let typed = self.type_stream(stream, kind);
            let left = match typed {
                Ok(_) => Told::Leave(Function::UniInit),
                Err(_) => Told::Failed(Function::UniInit),
            };
            self.tell(stream, left);
            if typed.is_err() {
                self.tell(stream, Told::At(Point::UniUnreadable));
            }
            if let Some(outcome) = typed? {
                *data = &[];
                return Ok(outcome);
            }
        }
        match stream.kind {
            StreamKind::QpackEncoder | StreamKind::QpackDecoder => {
                // neither side may close them
                if fin {
                    return Err(Fault::Connection(Code::H3_CLOSED_CRITICAL_STREAM, false));
                }
                let parse = match stream.kind {
                    StreamKind::QpackEncoder => qpack::encoder_stream,
                    _ => qpack::decoder_stream,
                };
                loop {
                    match parse(data) {
                        Instruction::Skip(n) => *data = &data[n..],
                        Instruction::More => return Ok(Outcome::More),
                        Instruction::Error(code) => {
                            self.tell(stream, Told::At(Point::NonH3Uni));
                            return Err(Fault::Connection(code, false));
                        }
                    }
                }
            }
            StreamKind::Unknown => {
                *data = &[];
                return Ok(Outcome::More);
            }
            StreamKind::Control if fin => {
                self.tell(stream, Told::At(Point::ControlClosed));
                return Err(Fault::Connection(Code::H3_CLOSED_CRITICAL_STREAM, true));
            }
            _ => {}
        }
        if data.is_empty() && fin {
            self.tell(stream, Told::At(Point::FinWithoutData));
            return self.end(stream, out);
        }

        while !data.is_empty() {
            if stream.frame_left == 0 {
                let Some((kind, length)) = frame_header(data) else {
                    if fin {
                        self.tell(stream, Told::At(Point::TruncatedHeader));
                        return Err(Fault::Connection(Code::H3_FRAME_ERROR, true));
                    }
                    self.tell(stream, Told::At(Point::IncompleteHeader));
                    break;
                };
                stream.frame_type = kind;
                stream.frame_left = length;
                stream.demux = true;
                self.tell(stream, Told::At(Point::NewFrame));
                counters.frame(kind);
                if let Some(code) = self.refused_frame(stream, kind) {
                    self.tell(stream, Told::At(Point::InvalidFrame));
                    return Err(Fault::Connection(code, true));
                }
                if stream.kind == StreamKind::Request && kind == frame_type::DATA {
                    stream.length.data = stream.length.data.wrapping_add(length);
                    self.check_length(stream, fin && length == data.len() as u64)?;
                }
            }

            let (kind, length) = (stream.frame_type, stream.frame_left);
            if fin && length > data.len() as u64 {
                self.tell(stream, Told::At(Point::TruncatedOnFin));
                return Err(Fault::Connection(Code::H3_FRAME_ERROR, true));
            }
            if kind != frame_type::DATA && is_known(kind) {
                let limit = self
                    .settings
                    .options
                    .buffer_size
                    .saturating_sub(RECEIVE_BUFFER_RESERVE);
                if length > limit as u64 {
                    self.tell(stream, Told::At(Point::FrameTooBig));
                    return Err(Fault::Connection(Code::H3_EXCESSIVE_LOAD, true));
                }
                if length > data.len() as u64 {
                    self.tell(stream, Told::At(Point::IncompletePayload));
                    break;
                }
            }
            let last = fin && length == data.len() as u64;
            if last {
                self.check_length(stream, true)?;
            }
            // what of the frame is here
            let payload = &data[..length.min(data.len() as u64) as usize];
            let step = self.frame(stream, kind, payload, last, out)?;
            stream.frame_left -= step.taken as u64;
            *data = &data[step.taken..];
            if let Some(outcome) = step.outcome {
                return Ok(outcome);
            }
        }
        Ok(Outcome::More)
    }

    /// The type of a unidirectional stream. C: h3_init_uni_stream
    fn type_stream(&mut self, stream: &mut Stream, kind: u64) -> Result<Option<Outcome>, Fault> {
        let (which, is) = match kind {
            stream_type::CONTROL => (0, StreamKind::Control),
            stream_type::QPACK_ENCODER => (1, StreamKind::QpackEncoder),
            stream_type::QPACK_DECODER => (2, StreamKind::QpackDecoder),
            stream_type::PUSH => {
                self.tell(
                    stream,
                    Told::At(if self.client {
                        Point::PushFromServer
                    } else {
                        Point::PushFromClient
                    }),
                );
                // clients do not push, and we allow no push ID
                let code = if self.client {
                    Code::H3_ID_ERROR
                } else {
                    Code::H3_STREAM_CREATION_ERROR
                };
                return Err(Fault::Connection(code, true));
            }
            _ => {
                stream.kind = StreamKind::Unknown;
                self.tell(stream, Told::At(Point::UniTypeUnknown));
                return Ok(Some(Outcome::StopReading(Code::H3_NO_ERROR)));
            }
        };
        if std::mem::replace(&mut self.opened[which], true) {
            let twice = [
                Point::ControlDuplicated,
                Point::EncoderDuplicated,
                Point::DecoderDuplicated,
            ];
            self.tell(stream, Told::At(twice[which]));
            return Err(Fault::Connection(Code::H3_STREAM_CREATION_ERROR, true));
        }
        stream.kind = is;
        Ok(None)
    }

    /// Why `h3_parse_push_frm()` refuses `payload`.
    #[cold]
    fn tell_identifier(&self, stream: &Stream, mut payload: &[u8]) {
        let point = match varint::get(&mut payload) {
            Some(_) => Point::PushMismatch,
            None => Point::PushTruncated,
        };
        self.tell(stream, Told::At(point));
    }

    /// The end of the stream came after all its data.
    fn end(&mut self, stream: &mut Stream, out: &mut Message) -> Result<Outcome, Fault> {
        if stream.frame_left != 0 {
            self.tell(stream, Told::At(Point::TruncatedAtEnd));
            return Err(Fault::Connection(Code::H3_FRAME_ERROR, true));
        }
        self.check_length(stream, true)?;
        if stream.kind == StreamKind::Request {
            if stream.state == State::Before {
                self.tell(stream, Told::At(Point::NoMessage));
                return Err(self.incomplete());
            }
            out.set_eom();
        }
        Ok(Outcome::More)
    }

    fn incomplete(&self) -> Fault {
        let code = if self.client {
            Code::H3_MESSAGE_ERROR
        } else {
            Code::H3_REQUEST_INCOMPLETE
        };
        Fault::Stream(code, true)
    }

    fn check_length(&self, stream: &Stream, end: bool) -> Result<(), Fault> {
        self.tell(stream, Told::Enter(Function::BodySize));
        if stream.length.fits(end, self.client) {
            self.tell(stream, Told::Leave(Function::BodySize));
            Ok(())
        } else {
            self.tell(stream, Told::At(Point::ContentLength));
            self.tell(stream, Told::Failed(Function::BodySize));
            Err(Fault::Stream(Code::H3_MESSAGE_ERROR, true))
        }
    }

    /// The error of a frame of type `kind` at this place.
    /// C: h3_check_frame_valid
    fn refused_frame(&self, stream: &Stream, kind: u64) -> Option<Code> {
        let control = stream.kind == StreamKind::Control;
        let unexpected = |yes: bool| yes.then_some(Code::H3_FRAME_UNEXPECTED);
        let missing = (!self.settings_received).then_some(Code::H3_MISSING_SETTINGS);
        match kind {
            frame_type::DATA => {
                unexpected(control || !matches!(stream.state, State::Headers | State::Data))
            }
            frame_type::HEADERS => unexpected(control || stream.state == State::Trailers),
            frame_type::CANCEL_PUSH | frame_type::GOAWAY => unexpected(!control).or(missing),
            frame_type::SETTINGS => unexpected(!control || self.settings_received),
            frame_type::PUSH_PROMISE => unexpected(control || !self.client),
            frame_type::MAX_PUSH_ID => unexpected(!control || self.client).or(missing),
            // the types which HTTP/2 had
            2 | 6 | 8 | 9 => Some(Code::H3_FRAME_UNEXPECTED),
            // anything may be ignored, but not in the place of SETTINGS
            _ => missing.filter(|_| control),
        }
    }

    /// Handles what is there of the current frame.
    fn frame(
        &mut self,
        stream: &mut Stream,
        kind: u64,
        payload: &[u8],
        last: bool,
        out: &mut Message,
    ) -> Result<Step, Fault> {
        let function = match kind {
            frame_type::DATA => Function::Data,
            frame_type::HEADERS if stream.state != State::Before => Function::Trailers,
            frame_type::HEADERS if self.client => Function::ResponseHead,
            frame_type::HEADERS => Function::RequestHead,
            frame_type::SETTINGS => Function::Settings,
            frame_type::GOAWAY => Function::Goaway,
            frame_type::PUSH_PROMISE => Function::Push,
            _ => return self.other_frame(stream, kind, payload, last, out),
        };
        self.tell(stream, Told::Enter(function));
        let step = match kind {
            frame_type::DATA => Ok(self.data(stream, payload, last, out)),
            frame_type::HEADERS => self.headers(stream, payload, last, out),
            _ => self.other_frame(stream, kind, payload, last, out),
        };
        self.tell(stream, Told::Leave(function));
        match (kind, &step) {
            (frame_type::GOAWAY, Err(_)) => self.tell(stream, Told::At(Point::GoawayError)),
            (frame_type::SETTINGS, Err(_)) => self.tell(stream, Told::At(Point::SettingsError)),
            (frame_type::PUSH_PROMISE, Err(_)) => self.tell(stream, Told::At(Point::PushPromise)),
            _ => {}
        }
        step
    }

    /// The frames which carry no part of a message.
    fn other_frame(
        &mut self,
        stream: &mut Stream,
        kind: u64,
        payload: &[u8],
        last: bool,
        out: &mut Message,
    ) -> Result<Step, Fault> {
        let fail = |code| Fault::Connection(code, true);
        match kind {
            frame_type::CANCEL_PUSH => {
                self.tell(stream, Told::At(Point::CancelPush));
                identifier(payload).map_err(|code| {
                    self.tell_identifier(stream, payload);
                    fail(code)
                })?;
                // we never push, nor promise to
                Err(fail(Code::H3_ID_ERROR))
            }
            frame_type::GOAWAY => {
                let id = identifier(payload).map_err(fail)?;
                if self.goaway_received.is_some_and(|before| id > before) {
                    return Err(fail(Code::H3_ID_ERROR));
                }
                self.goaway_received = Some(id);
                Ok(Step::taken(payload.len()))
            }
            frame_type::SETTINGS => {
                self.peer_settings(payload).map_err(fail)?;
                self.settings_received = true;
                Ok(Step::taken(payload.len()))
            }
            frame_type::PUSH_PROMISE => {
                if payload.is_empty() {
                    Err(fail(Code::H3_FRAME_ERROR))
                } else {
                    // no glitch is counted here
                    Err(Fault::Connection(Code::H3_ID_ERROR, false))
                }
            }
            frame_type::MAX_PUSH_ID => {
                identifier(payload).map_err(|code| {
                    self.tell_identifier(stream, payload);
                    fail(code)
                })?;
                Ok(Step::taken(payload.len()))
            }
            _ => {
                if stream.kind == StreamKind::Request && last {
                    if stream.state == State::Before {
                        self.tell(stream, Told::At(Point::UnknownEnds));
                        return Err(self.incomplete());
                    }
                    out.set_eom();
                }
                Ok(Step::taken(payload.len()))
            }
        }
    }

    /// Nothing of the peer's SETTINGS changes what we send.
    /// C: h3_parse_settings_frm
    fn peer_settings(&self, mut payload: &[u8]) -> Result<(), Code> {
        let mut seen = 0u64;
        while !payload.is_empty() {
            let (id, _) = frame_header(&mut payload).ok_or(Code::H3_FRAME_ERROR)?;
            // larger identifiers may be repeated
            if id < 64 {
                if seen & (1 << id) != 0 {
                    return Err(Code::H3_SETTINGS_ERROR);
                }
                seen |= 1 << id;
            }
            // those of HTTP/2 which have no meaning here
            if matches!(id, 0 | 2..=5) {
                return Err(Code::H3_SETTINGS_ERROR);
            }
        }
        Ok(())
    }

    /// C: h3_data_to_htx
    fn data(&self, stream: &mut Stream, payload: &[u8], last: bool, out: &mut Message) -> Step {
        stream.state = State::Data;
        if payload.is_empty() {
            if last {
                out.set_eom();
                self.tell(stream, Told::At(Point::EmptyEom));
            } else {
                self.tell(stream, Told::At(Point::NoData));
            }
            return Step::taken(0);
        }
        let taken = out.push_data(payload, false);
        let mut step = Step::taken(taken);
        if taken < payload.len() {
            step.outcome = Some(Outcome::Full);
        } else if last {
            out.set_eom();
        }
        step
    }

    fn headers(
        &self,
        stream: &mut Stream,
        payload: &[u8],
        last: bool,
        out: &mut Message,
    ) -> Result<Step, Fault> {
        let options = &self.settings.options;
        let trailers = stream.state != State::Before;
        let decoded = |payload| {
            qpack::decode(payload, 2 * options.max_headers, options.buffer_size).map_err(
                |e| match e {
                    qpack::Error::Decompression => {
                        Fault::Connection(Code::QPACK_DECOMPRESSION_FAILED, true)
                    }
                    _ => Fault::Connection(Code::H3_INTERNAL_ERROR, false),
                },
            )
        };
        let mut checks = Checks {
            options,
            found: stream.found,
            fixed: stream.fixed,
        };
        let result = if trailers {
            self.trailers(stream, payload, last, out, &mut checks, decoded)
        } else {
            self.head(stream, payload, last, out, &mut checks, decoded)
        };
        (stream.found, stream.fixed) = (checks.found, checks.fixed);
        result
    }

    /// The first HEADERS frames. C: h3_req_headers_to_htx,
    /// h3_resp_headers_to_htx
    fn head<'p>(
        &self,
        stream: &mut Stream,
        payload: &'p [u8],
        last: bool,
        out: &mut Message,
        checks: &mut Checks<'_>,
        decoded: impl Fn(&'p [u8]) -> Result<Vec<crate::header_list::Header<'p>>, Fault>,
    ) -> Result<Step, Fault> {
        let malformed = Fault::Stream(Code::H3_MESSAGE_ERROR, true);
        if payload.is_empty() {
            self.tell(stream, Told::At(Point::EmptyHeaders));
            return Err(malformed);
        }
        let list = decoded(payload).inspect_err(|_| {
            self.tell(stream, Told::At(Point::Qpack));
        })?;
        // an earlier message is still there: wait. As C does, the client
        // counts a final response as received at this point
        if !out.is_empty() {
            if self.client && !stream.length.interim {
                stream.state = State::Headers;
            }
            return Ok(Step {
                taken: 0,
                outcome: Some(Outcome::Full),
            });
        }
        let mut context = Context {
            length: &mut stream.length,
            checks,
            client: self.client,
            fin: last,
            max_rewrite: self.settings.max_rewrite,
        };
        let result = if self.client {
            receive::response(&list, out, &mut context).map(|status| (100..200).contains(&status))
        } else {
            receive::request(&list, out, &mut context, self.settings.relaxed).map(|()| false)
        };
        if self.watch.is_some() {
            for header in &list {
                self.tell(stream, Told::Field(header.name.bytes(), &header.value));
            }
        }
        match result {
            Ok(interim) => {
                if self.client {
                    let which = if interim {
                        Point::InterimResponse
                    } else {
                        Point::FinalResponse
                    };
                    self.tell(stream, Told::At(which));
                }
                stream.length.interim = interim;
                if !interim {
                    stream.state = State::Headers;
                }
                Ok(Step {
                    taken: payload.len(),
                    outcome: Some(Outcome::Head),
                })
            }
            Err(refusal) => {
                if let Some(why) = why(refusal) {
                    self.tell(stream, Told::At(why));
                }
                *out = Message::new(out.capacity());
                Err(fault(refusal))
            }
        }
    }

    /// C: h3_trailers_to_htx
    fn trailers<'p>(
        &self,
        stream: &mut Stream,
        payload: &'p [u8],
        last: bool,
        out: &mut Message,
        checks: &mut Checks<'_>,
        decoded: impl Fn(&'p [u8]) -> Result<Vec<crate::header_list::Header<'p>>, Fault>,
    ) -> Result<Step, Fault> {
        if payload.is_empty() && !last {
            self.tell(stream, Told::At(Point::EmptyTrailers));
            stream.state = State::Trailers;
            return Ok(Step::taken(0));
        }
        let list = if payload.is_empty() {
            None
        } else {
            Some(decoded(payload).inspect_err(|_| {
                self.tell(stream, Told::At(Point::TrailersQpack));
            })?)
        };
        stream.state = State::Trailers;
        if list.is_some() && !out.is_empty() {
            return Ok(Step {
                taken: 0,
                outcome: Some(Outcome::Full),
            });
        }
        if stream.length.data == 0 {
            // said on the head, if it is still here
            out.add_line_flags(LineFlags::BODYLESS);
        }
        match list {
            None => out.set_eom(),
            Some(list) => {
                receive::trailers(&list, out, checks).map_err(|refusal| {
                    if let Some(why) = why(refusal) {
                        self.tell(stream, Told::At(why));
                    }
                    fault(refusal)
                })?;
                if last {
                    out.set_eom();
                }
            }
        }
        Ok(Step::taken(payload.len()))
    }
}

fn fault(refusal: Refusal) -> Fault {
    match refusal {
        Refusal::Malformed(_) => Fault::Stream(Code::H3_MESSAGE_ERROR, true),
        Refusal::Rejected { glitch, .. } => Fault::Stream(Code::H3_REQUEST_REJECTED, glitch),
        Refusal::Internal => Fault::Connection(Code::H3_INTERNAL_ERROR, false),
    }
}

fn why(refusal: Refusal) -> Option<Point> {
    match refusal {
        Refusal::Malformed(why) | Refusal::Rejected { why, .. } => why,
        Refusal::Internal => None,
    }
}
