//! Message blocks to bytes on the wire, with the framing and `Connection`
//! headers HTTP/1 needs.
//! C: mux_h1.c: h1_make_reqline, h1_make_stline, h1_make_headers, h1_make_eoh,
//! h1_make_data, h1_make_trailers, h1_set_cli_conn_mode, h1_set_srv_conn_mode

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hap_http::h1::serialize::{self, CaseMap};
use hap_http::h1::{Hardening, MsgFlags, State, parse_connection, parse_upgrade, websocket};
use hap_http::header::parse_content_length;
use hap_http::message::{Block, Field, LineFlags, Message, RequestLine, StatusLine};
use hap_http::method::Method;

/// What is to become of a connection after the exchange (`H1S_F_WANT_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Want {
    #[default]
    KeepAlive,
    Close,
    Tunnel,
}

/// What the options say of a connection's life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Modes {
    /// A message without `Connection: keep-alive` of its own ends the
    /// connection: `option httpclose` of the frontend for the client, `option
    /// httpclose` or `http-server-close` for the server.
    pub force_close: bool,
    /// `option http-pretend-keepalive`: the server is not told of a close.
    pub pretend_keepalive: bool,
    /// `h1-do-not-close-on-insecure-transfer-encoding`
    pub keep_on_te_with_length: bool,
}

/// One connection's view of a request and its response (C's `struct h1s`).
#[derive(Debug, Clone)]
pub struct Exchange {
    pub method: Method,
    pub status: u16,
    pub want: Want,
    pub modes: Modes,
    /// The message flags of the request on this connection.
    pub request_flags: u32,
    /// No body goes out with the response.
    pub bodyless_response: bool,
    /// The request's body was replaced by `content-length: 0`.
    bodyless_request: bool,
}

impl Default for Exchange {
    fn default() -> Exchange {
        Exchange {
            method: Method::Other,
            status: 0,
            want: Want::KeepAlive,
            modes: Modes::default(),
            request_flags: 0,
            bodyless_response: false,
            bodyless_request: false,
        }
    }
}

fn has(flags: u32, mask: u32) -> bool {
    flags & mask != 0
}

impl Exchange {
    /// The request of a client has been read. `stopping` closes what would
    /// have been kept.
    pub fn client_request(&mut self, method: Method, flags: MsgFlags, stopping: bool) {
        self.method = method;
        self.request_flags = flags.0;
        self.bodyless_response = method == Method::Head;
        if !has(flags.0, MsgFlags::VER_11 | MsgFlags::CONN_KAL) || has(flags.0, MsgFlags::CONN_CLO)
        {
            self.want = Want::Close;
        }
        self.stop_keeping(stopping);
    }

    /// The response of a server has been read.
    pub fn server_response(&mut self, status: u16, flags: MsgFlags, stopping: bool) {
        self.status = status;
        if self.tunnels() {
            self.want = Want::Tunnel;
        } else if self.want == Want::KeepAlive
            && (!has(flags.0, MsgFlags::XFER_LEN)
                || has(flags.0, MsgFlags::CONN_CLO)
                || !has(flags.0, MsgFlags::VER_11 | MsgFlags::CONN_KAL))
        {
            self.want = Want::Close;
        }
        self.stop_keeping(stopping);
    }

    /// Whether the request is a `CONNECT` or an upgrade.
    pub fn asks_tunnel(&self) -> bool {
        self.method == Method::Connect || has(self.request_flags, MsgFlags::CONN_UPG)
    }

    /// The client sent more than a request which asks for a tunnel.
    pub fn early_data(&mut self) {
        if self.asks_tunnel() && self.want == Want::KeepAlive {
            self.want = Want::Close;
        }
    }

    fn tunnels(&self) -> bool {
        self.method == Method::Connect && (200..300).contains(&self.status) || self.status == 101
    }

    fn stop_keeping(&mut self, stopping: bool) {
        if stopping && self.want == Want::KeepAlive {
            self.want = Want::Close;
        }
    }
}

/// Where the writer is in the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Start,
    Headers,
    Body,
    /// Past the data, in the trailer section.
    Trailers,
    Done,
    Tunnel,
}

/// Which way a part of a request takes to its server, which decides whether it
/// is held back there (`MSG_MORE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passage {
    /// With the head, which is never held back (C: `SC_FL_SND_ASAP`, one shot).
    WithHead,
    /// Through the stream: an unfinished message waits for more of it (C: `h1_snd_buf`).
    Stream,
    /// Past the stream, from one connection to the other: as what went before
    /// (C: `h1_done_ff`), and a chunk is closed only by what follows.
    Forwarded,
}

/// Why a message could not be written (`H1S_F_PROCESSING_ERROR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// It cannot be written as it is; what preceded the fault is in `out`.
    Unwritable,
    /// The body ended short of its `content-length` while it was copied
    /// straight from one connection to the other: all of it is in `out`, and
    /// C blames the side which was written to.
    Short,
}

/// What most heads fit, so that one is not allocated piece by piece.
const HEAD_ROOM: usize = 256;

/// As long as this, a piece of a body which nothing precedes is handed on as
/// the buffer it is in, not copied.
const HANDED_ON: usize = 4096;

/// Appends `data` to `out`. C: h1_make_data, its zero-copy case
fn hand_on(out: &mut Vec<u8>, data: Vec<u8>) {
    if out.is_empty() && data.len() >= HANDED_ON {
        *out = data;
    } else {
        out.extend_from_slice(&data);
    }
}

/// The writer of one message (C's output `struct h1m`).
#[derive(Debug)]
pub struct Writer {
    pub progress: Progress,
    /// `h1-case-adjust`, where the proxy asks for it.
    pub case_map: Option<Arc<CaseMap>>,
    flags: u32,
    remaining: u64,
    body_len: u64,
    have_length: bool,
    have_chunked: bool,
    have_connection: bool,
    /// `option http-drop-request-trailers` or its response counterpart.
    pub drop_trailers: bool,
    /// A response: the `Sec-WebSocket-Key` of its request.
    pub ws_key: [u8; 24],
    /// A request: the key made up for a server because it had none.
    pub generated_key: Option<[u8; 24]>,
    have_ws_key: bool,
    /// A request: the header `http-send-name-header` names, which only the
    /// proxy may send, and where its line belongs in what has been written.
    pub server_name: Option<Arc<[u8]>>,
    pub server_name_at: Option<usize>,
    /// Bytes still to come of the chunk whose size has gone out.
    chunk_left: u64,
    /// The data of a chunk has gone out past the writer, and the line end
    /// which closes it goes with what follows.
    crlf_due: bool,
    /// Data which follows the head may go straight from one connection to the
    /// other (C's fast-forwarding), which changes how a body shorter than
    /// announced fails.
    pub fast_forward: bool,
    /// Something of the body was left out, so the peer's idea of the
    /// connection is not to be trusted.
    pub cut: bool,
    /// The announced length went out in a later part of the message than the
    /// head, after which C's mux drops whatever else comes (`H1_MSG_TRAILERS`).
    exhausted: bool,
    /// Of a connection whose lines the source `h1` writes.
    pub(crate) trace: crate::trace::h1::Traced,
    /// The flag of the socket to a server for `MSG_MORE` ([`Writer::cork`]).
    pub more: Option<Arc<AtomicBool>>,
    /// The last part was held back (C: `H1C_F_CO_MSG_MORE`).
    held: bool,
    /// What is being written goes past the stream ([`Passage::Forwarded`]).
    forwarded: bool,
    /// What is being written is handed past the stream by a sender which does not know how much:
    /// C reserves a chunk size of eight digits for it (`h1_nego_ff` without an exact size).
    pub pad_chunk_size: bool,
}

impl Writer {
    pub fn new(response: bool) -> Writer {
        let mut flags = MsgFlags::CLEAN_CONN_HDR;
        if response {
            flags |= MsgFlags::RESP;
        }
        Writer {
            progress: Progress::Start,
            case_map: None,
            flags,
            remaining: 0,
            body_len: 0,
            have_length: false,
            have_chunked: false,
            have_connection: false,
            drop_trailers: false,
            ws_key: [0; 24],
            generated_key: None,
            have_ws_key: false,
            server_name: None,
            server_name_at: None,
            chunk_left: 0,
            crlf_due: false,
            fast_forward: true,
            cut: false,
            exhausted: false,
            trace: None,
            more: None,
            held: false,
            forwarded: false,
            pad_chunk_size: false,
        }
    }

    /// Has the system hold back what is written from now on, until more follows (`MSG_MORE`).
    pub fn cork(&self, wait: bool) {
        if let Some(more) = &self.more {
            more.store(wait, Ordering::Relaxed);
        }
    }

    /// Whether a body whose end was announced is still to come, which holds
    /// back what has been written of it (`htx_expect_more`).
    pub fn expects_more(&self, ex: &Exchange) -> bool {
        self.progress == Progress::Body
            && !self.skips_payload(ex)
            && (self.chunked() || has(self.flags, MsgFlags::CLEN) && self.remaining != 0)
    }

    /// Says how what is written next goes to the server.
    pub fn passes(&mut self, passage: Passage) {
        self.forwarded = passage == Passage::Forwarded;
    }

    /// Whether what has just been written waits at the server for more, which
    /// [`Writer::cork`] is then told. `no_delay` is `option http-no-delay`, a
    /// tunnel or a stream of events (C: `SC_FL_SND_NEVERWAIT`).
    pub fn holds(&mut self, ex: &Exchange, passage: Passage, no_delay: bool) -> bool {
        let unfinished = self.expects_more(ex) || self.progress == Progress::Trailers;
        self.held = unfinished
            && match passage {
                Passage::WithHead => false,
                Passage::Stream => !no_delay,
                Passage::Forwarded => self.held,
            };
        self.held
    }

    /// How many bytes of the body may go out next without passing through
    /// the writer; `None` where it has something to add first, or drops them.
    pub fn body_room(&self, ex: &Exchange) -> Option<u64> {
        match self.progress {
            Progress::Tunnel => Some(u64::MAX),
            Progress::Body if !self.skips_payload(ex) && !self.exhausted => {
                if self.chunked() {
                    Some(self.chunk_left).filter(|&n| n != 0)
                } else if has(self.flags, MsgFlags::CLEN) {
                    Some(self.remaining).filter(|&n| n != 0)
                } else {
                    Some(u64::MAX)
                }
            }
            _ => None,
        }
    }

    /// `n` bytes of the body, no more than [`Writer::body_room`], have gone
    /// out past it.
    pub fn pass_body(&mut self, n: u64) {
        if self.progress != Progress::Body {
            return;
        }
        if has(self.flags, MsgFlags::CLEN) {
            self.remaining = self.remaining.saturating_sub(n);
            if self.remaining == 0 {
                self.progress = Progress::Done;
            }
        }
        if self.chunked() {
            self.chunk_left = self.chunk_left.saturating_sub(n);
            self.crlf_due |= self.chunk_left == 0;
        }
    }

    /// Whether the whole message has been written.
    pub fn is_done(&self) -> bool {
        self.progress == Progress::Done
    }

    /// The flags C's stream has for what it has written (`H1S_F_*`), as
    /// `show errors` prints them.
    pub fn stream_flags(&self, ex: &Exchange) -> u32 {
        use crate::cli::errors::stream_flags as flag;
        let want = match ex.want {
            Want::KeepAlive => flag::WANT_KAL,
            Want::Close => flag::WANT_CLO,
            Want::Tunnel => flag::WANT_TUN,
        };
        [
            (self.have_connection, flag::HAVE_O_CONN),
            (self.have_length, flag::HAVE_CLEN),
            (self.have_chunked, flag::HAVE_CHNK),
            (self.have_ws_key, flag::HAVE_WS_KEY),
            (self.progress == Progress::Done, flag::EOM_SENT),
            (ex.bodyless_response, flag::BODYLESS_RESP),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .fold(want, |flags, (_, bit)| flags | bit)
    }

    pub fn is_tunnel(&self) -> bool {
        self.progress == Progress::Tunnel
    }

    /// Switches to copying bytes.
    pub fn set_tunnel(&mut self) {
        self.progress = Progress::Tunnel;
        self.flags &= !(MsgFlags::XFER_LEN | MsgFlags::CLEN | MsgFlags::CHNK);
    }

    /// Whether the message asks for another protocol, or accepts one.
    pub fn upgrades(&self) -> bool {
        has(self.flags, MsgFlags::CONN_UPG)
    }

    fn response(&self) -> bool {
        has(self.flags, MsgFlags::RESP)
    }

    fn skips_payload(&self, ex: &Exchange) -> bool {
        if self.response() {
            ex.bodyless_response
        } else {
            ex.bodyless_request
        }
    }

    fn chunked(&self) -> bool {
        has(self.flags, MsgFlags::CHNK)
    }

    /// The state C's `h1m` has for what has been written.
    pub(crate) fn message_state(&self) -> State {
        match self.progress {
            Progress::Start if self.response() => State::RpBefore,
            Progress::Start => State::RqBefore,
            Progress::Headers => State::HdrName,
            Progress::Body if self.chunked() => State::ChunkSize,
            Progress::Body => State::Data,
            Progress::Trailers => State::Trailers,
            Progress::Done => State::Done,
            Progress::Tunnel => State::Tunnel,
        }
    }

    /// The bytes of the announced length which are still to be sent, and the
    /// length.
    pub(crate) fn lengths(&self) -> (u64, u64) {
        (self.remaining, self.body_len)
    }

    pub(crate) fn flags(&self) -> MsgFlags {
        MsgFlags(self.flags)
    }

    /// Appends to `out` everything `message` holds, which is left empty.
    /// `stopping` is the soft stop, seen when the connection mode is decided.
    /// `announced` is how many bytes the sender has said will follow those in
    /// `message`, so that a chunk keeps the size it came with (C's `kop`).
    pub fn write(
        &mut self,
        ex: &mut Exchange,
        message: &mut Message,
        announced: u64,
        stopping: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), WriteError> {
        let Some(side) = self.trace.clone() else {
            let written = self.encode(ex, message, announced, stopping, out);
            self.pad_chunk_size = false;
            return written;
        };
        let sending = side.sending(self, message);
        let written = self.encode(ex, message, announced, stopping, out);
        self.pad_chunk_size = false;
        side.sent(sending, self, ex);
        written
    }

    fn encode(
        &mut self,
        ex: &mut Exchange,
        message: &mut Message,
        announced: u64,
        stopping: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), WriteError> {
        let ended = message.eom();
        if (ended || !message.is_empty()) && std::mem::take(&mut self.crlf_due) {
            out.extend_from_slice(b"\r\n");
        }
        // Whether an earlier call has written the head.
        let later = self.progress == Progress::Body;
        // Where the headers and the data of this call began: C gives up all
        // of either on a fault (`h1_make_headers`, `h1_make_data`).
        let (mut headers_at, mut data_at) = (None, None);
        for (block, is_last) in message.drain() {
            let last = ended && is_last;
            match block {
                Block::Request(line) => {
                    out.reserve(HEAD_ROOM);
                    self.request_line(ex, &line, out);
                }
                Block::Response(line) => {
                    out.reserve(HEAD_ROOM);
                    self.status_line(ex, &line, out);
                }
                Block::Header(field) => {
                    let start = *headers_at.get_or_insert(out.len());
                    self.header(ex, field, out)
                        .inspect_err(|_| out.truncate(start))?;
                }
                Block::EndOfHeaders => self.end_of_headers(ex, last, stopping, out),
                Block::Data(data) => {
                    let start = *data_at.get_or_insert(out.len());
                    self.data(ex, data, announced, (last, later), out)
                        .inspect_err(|&error| {
                            if error == WriteError::Unwritable {
                                out.truncate(start);
                            }
                        })?;
                }
                Block::Trailer(field) => {
                    self.last_chunk(ex, out)?;
                    // A pseudo one only opens the section (see `filters::torn_trailers`).
                    if self.chunked()
                        && !field.name.starts_with(b":")
                        && !self.skips_payload(ex)
                        && !self.drop_trailers
                        && !self.is_server_name(&field.name)
                    {
                        serialize::header(&field.name, &field.value, self.case_map.as_deref(), out);
                    }
                }
                Block::EndOfTrailers => {
                    self.last_chunk(ex, out)?;
                    if self.chunked() && !self.skips_payload(ex) {
                        out.extend_from_slice(b"\r\n");
                    }
                    self.progress = Progress::Done;
                }
                Block::Tunnel(data) => hand_on(out, data),
            }
        }
        // The end came with nothing to carry it.
        if ended && self.progress == Progress::Body {
            self.all_sent(ex)?;
            if self.chunked() && !self.skips_payload(ex) {
                out.extend_from_slice(b"0\r\n\r\n");
            }
            self.progress = Progress::Done;
        }
        Ok(())
    }

    /// Fails if the body is to end with less than was announced.
    fn all_sent(&self, ex: &Exchange) -> Result<(), WriteError> {
        let short = self.chunk_left != 0 || has(self.flags, MsgFlags::CLEN) && self.remaining != 0;
        if short && !self.skips_payload(ex) {
            return Err(WriteError::Unwritable);
        }
        Ok(())
    }

    /// The zero chunk that opens the trailer section.
    fn last_chunk(&mut self, ex: &Exchange, out: &mut Vec<u8>) -> Result<(), WriteError> {
        if self.progress == Progress::Body {
            self.all_sent(ex)?;
            self.progress = Progress::Trailers;
            if self.chunked() && !self.skips_payload(ex) {
                out.extend_from_slice(serialize::LAST_CHUNK);
            }
        }
        Ok(())
    }

    fn line_flags(&mut self, flags: LineFlags) {
        for (from, to) in [
            (LineFlags::CHNK, MsgFlags::CHNK),
            (LineFlags::CLEN, MsgFlags::CLEN),
            (LineFlags::XFER_ENC, MsgFlags::XFER_ENC),
        ] {
            if flags.has(from) {
                self.flags |= to;
            }
        }
    }

    fn version(&mut self, version: &[u8]) {
        if let [_, _, _, _, _, major, _, minor] = version
            && (*major > b'1' || (*major == b'1' && *minor >= b'1'))
        {
            self.flags |= MsgFlags::VER_11;
        }
    }

    fn request_line(&mut self, ex: &mut Exchange, line: &RequestLine, out: &mut Vec<u8>) {
        serialize::request_line(line, out);
        ex.method = line.method;
        self.version(&line.version);
        self.flags |= MsgFlags::XFER_LEN;
        self.line_flags(line.flags);
        if line.flags.has(LineFlags::BODYLESS) && !has(self.flags, MsgFlags::CLEN) {
            self.flags = (self.flags & !MsgFlags::CHNK) | MsgFlags::CLEN;
            self.have_length = true;
        }
        if line.flags.has(LineFlags::BODYLESS_RESP) || line.method == Method::Head {
            ex.bodyless_response = true;
        }
        self.progress = Progress::Headers;
    }

    fn status_line(&mut self, ex: &mut Exchange, line: &StatusLine, out: &mut Vec<u8>) {
        serialize::status_line(line, out);
        ex.status = line.status;
        self.version(&line.version);
        if line.flags.has(LineFlags::XFER_LEN) {
            self.flags |= MsgFlags::XFER_LEN;
            self.line_flags(line.flags);
        }
        if line.status < 200 {
            self.have_connection = true;
        } else if matches!(line.status, 204 | 304) {
            ex.bodyless_response = true;
        }
        // No chunks to an HTTP/1.0 client.
        if !has(ex.request_flags, MsgFlags::VER_11)
            && line.status >= 200
            && !has(self.flags, MsgFlags::CLEN)
        {
            if ex.bodyless_response {
                self.flags &= !(MsgFlags::XFER_ENC | MsgFlags::CHNK);
            } else {
                self.flags &= !(MsgFlags::XFER_LEN | MsgFlags::XFER_ENC | MsgFlags::CHNK);
            }
        }
        self.progress = Progress::Headers;
    }

    fn header(
        &mut self,
        ex: &Exchange,
        mut field: Field,
        out: &mut Vec<u8>,
    ) -> Result<(), WriteError> {
        let response = self.response();
        let mut value = std::mem::take(&mut field.value);
        match field.name.as_slice() {
            [b':', ..] => return Ok(()),
            b"transfer-encoding" => {
                if response && (ex.status < 200 || ex.status == 204)
                    || !self.chunked()
                    || self.have_chunked
                {
                    return Ok(());
                }
                value = b"chunked".into();
                self.have_chunked = true;
            }
            b"content-length" => {
                let previous = self.have_length.then_some(self.body_len);
                let (length, keep) = parse_content_length(&value, previous, |_| false)
                    .map_err(|_| WriteError::Unwritable)?;
                if length == 0 && response && (ex.status < 200 || ex.status == 204) {
                    self.flags |= MsgFlags::CLEN;
                }
                if !has(self.flags, MsgFlags::CLEN) || self.have_length {
                    return Ok(());
                }
                value = value[keep].into();
                self.have_length = true;
                self.remaining = length;
                self.body_len = length;
            }
            b"connection" => {
                let mut flags = MsgFlags(self.flags);
                let len = parse_connection(&mut flags, &mut value);
                self.flags = flags.0;
                value.truncate(len);
                if value.is_empty() {
                    return Ok(());
                }
            }
            b"upgrade" => {
                let mut flags = MsgFlags(self.flags);
                let len = parse_upgrade(&mut flags, &mut value, |_: Hardening| false);
                self.flags = flags.0;
                value.truncate(len);
                if value.is_empty() {
                    return Ok(());
                }
            }
            b"te" => {
                // Only the `trailers` token may be passed on.
                let found = value
                    .windows(8)
                    .position(|w| w.eq_ignore_ascii_case(b"trailers"));
                match found {
                    Some(at) if value.len() == at + 8 || value[at + 8] == b',' => {
                        value = b"trailers".into();
                    }
                    _ => return Ok(()),
                }
            }
            _ => {}
        }
        let key: &[u8] = if response {
            b"sec-websocket-accept"
        } else {
            b"sec-websocket-key"
        };
        self.have_ws_key |= field.name == key;
        if self.is_server_name(&field.name) {
            return Ok(());
        }
        serialize::header(&field.name, &value, self.case_map.as_deref(), out);
        Ok(())
    }

    fn is_server_name(&self, name: &[u8]) -> bool {
        !self.response() && self.server_name.as_deref() == Some(name)
    }

    /// The handshake header a WebSocket upgrade needs and lacks, which only
    /// accepted violations or another protocol leave out.
    fn websocket_key(&mut self, response: bool, out: &mut Vec<u8>) {
        if response {
            let accept = websocket::accept_key(&self.ws_key);
            self.own_header(b"sec-websocket-accept", &accept, out);
        } else {
            let mut random = [0; 16];
            for word in random.chunks_mut(4) {
                word.copy_from_slice(&crate::runtime::random().to_be_bytes());
            }
            let key = websocket::key_from_random(random);
            self.generated_key = Some(key);
            self.own_header(b"sec-websocket-key", &key, out);
        }
        self.have_ws_key = true;
    }

    /// A header the writer adds of itself.
    fn own_header(&self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        serialize::header(name, value, self.case_map.as_deref(), out);
    }

    /// The connection mode as the message going out settles it, and the
    /// `Connection` header that says so.
    fn connection(&mut self, ex: &mut Exchange, stopping: bool) -> Option<&'static [u8]> {
        let ver_11 = has(self.flags, MsgFlags::VER_11);
        if self.response() {
            if ex.method == Method::Connect && (200..300).contains(&ex.status) || ex.status == 101 {
                ex.want = Want::Tunnel;
            } else if ex.want == Want::KeepAlive
                && (!has(self.flags, MsgFlags::XFER_LEN) || has(self.flags, MsgFlags::CONN_CLO))
            {
                ex.want = Want::Close;
            }
        } else if has(self.flags, MsgFlags::CONN_CLO) {
            ex.want = Want::Close;
        }
        // Of the request this is only asked about the server connection.
        if ex.want == Want::KeepAlive
            && ex.modes.force_close
            && !has(self.flags, MsgFlags::CONN_KAL)
        {
            ex.want = Want::Close;
        }
        ex.stop_keeping(stopping);
        if ex.want == Want::Tunnel || has(self.flags, MsgFlags::CONN_UPG) {
            return None;
        }
        if self.response() {
            match ex.want {
                Want::KeepAlive => {
                    (!ver_11 || !has(ex.request_flags, MsgFlags::VER_11)).then_some(b"keep-alive")
                }
                _ => ver_11.then_some(b"close"),
            }
        } else if ex.want == Want::KeepAlive || ex.modes.pretend_keepalive {
            (!ver_11).then_some(b"keep-alive")
        } else {
            ver_11.then_some(b"close")
        }
    }

    fn end_of_headers(&mut self, ex: &mut Exchange, last: bool, stopping: bool, out: &mut Vec<u8>) {
        let response = self.response();
        let length = has(self.flags, MsgFlags::CLEN);
        // A rule removed the header that framed the message.
        if (length && !self.have_length) || (self.chunked() && !self.have_chunked) {
            if self.have_length {
                self.flags &= !(MsgFlags::XFER_ENC | MsgFlags::CHNK);
            } else if self.have_chunked {
                self.remaining = 0;
                self.body_len = 0;
                self.flags &= !MsgFlags::CLEN;
            } else if response {
                self.flags &=
                    !(MsgFlags::XFER_LEN | MsgFlags::XFER_ENC | MsgFlags::CLEN | MsgFlags::CHNK);
            } else {
                self.own_header(b"content-length", b"0", out);
                self.flags = (self.flags & !(MsgFlags::XFER_ENC | MsgFlags::CHNK)) | MsgFlags::CLEN;
                self.have_length = true;
                ex.bodyless_request = true;
                self.remaining = 0;
                self.body_len = 0;
            }
        }

        if !self.have_connection {
            let te_and_length = MsgFlags::XFER_ENC | MsgFlags::CLEN;
            if self.flags & te_and_length == te_and_length {
                self.flags &= !MsgFlags::CLEN;
                if !ex.modes.keep_on_te_with_length {
                    ex.want = Want::Close;
                }
            } else if self.flags & (MsgFlags::VER_11 | MsgFlags::XFER_ENC) == MsgFlags::XFER_ENC {
                ex.want = Want::Close;
            } else if has(self.flags, MsgFlags::CLEN)
                && self.body_len != 0
                && last
                && (!response || !ex.bodyless_response)
            {
                // announced data that will never come
                ex.want = Want::Close;
            }
            if let Some(value) = self.connection(ex, stopping) {
                self.own_header(b"connection", value, out);
            }
            self.have_connection = true;
        }

        let framing = MsgFlags::VER_11
            | MsgFlags::RESP
            | MsgFlags::CLEN
            | MsgFlags::CHNK
            | MsgFlags::XFER_LEN;
        let connect = ex.method == Method::Connect;
        let request_needs =
            !connect && self.flags & framing == (MsgFlags::VER_11 | MsgFlags::XFER_LEN);
        let response_needs = ex.status >= 200
            && !ex.bodyless_response
            && !(connect && ex.status < 300)
            && self.flags & framing == (MsgFlags::VER_11 | MsgFlags::RESP | MsgFlags::XFER_LEN);
        if request_needs || response_needs {
            if !self.have_chunked {
                self.own_header(b"transfer-encoding", b"chunked", out);
                self.have_chunked = true;
            }
            self.flags |= MsgFlags::CHNK;
        }

        if !response && self.server_name.is_some() {
            self.server_name_at = Some(out.len());
        }

        let websocket = MsgFlags::CONN_UPG | MsgFlags::UPG_WEBSOCKET;
        if !self.have_ws_key && self.flags & websocket == websocket {
            self.websocket_key(response, out);
        }

        out.extend_from_slice(b"\r\n");
        if !response && connect {
            self.progress = Progress::Done;
        } else if response && (connect && (200..300).contains(&ex.status) || ex.status == 101) {
            self.set_tunnel();
        } else if response && ex.status < 200 && (ex.status == 100 || ex.status >= 102) && !last {
            // Another head follows. A response a rule gave such a status has
            // none, and what it carries cannot be written.
            let case_map = self.case_map.take();
            let trace = self.trace.take();
            *self = Writer::new(true);
            self.case_map = case_map;
            self.trace = trace;
        } else if last {
            // C's mux still waits for the next head and so shuts the
            // connection.
            if response && ex.status < 200 && (ex.status == 100 || ex.status >= 102) {
                ex.want = Want::Close;
            }
            if self.chunked() && !(response && ex.bodyless_response) {
                out.extend_from_slice(b"0\r\n\r\n");
            }
            self.progress = Progress::Done;
        } else {
            self.progress = Progress::Body;
        }
    }

    fn data(
        &mut self,
        ex: &mut Exchange,
        data: Vec<u8>,
        announced: u64,
        (last, later): (bool, bool),
        out: &mut Vec<u8>,
    ) -> Result<(), WriteError> {
        if self.exhausted {
            self.cut |= !data.is_empty();
            if last {
                self.progress = Progress::Done;
            }
            return Ok(());
        }
        if self.progress != Progress::Body {
            return Err(WriteError::Unwritable);
        }
        if !self.skips_payload(ex) {
            // Nothing goes out of data which does not agree with the length.
            if has(self.flags, MsgFlags::CLEN) {
                let sent = data.len() as u64;
                if sent > self.remaining {
                    return Err(WriteError::Unwritable);
                }
                if last && sent < self.remaining {
                    if !(later && self.fast_forward) {
                        return Err(WriteError::Unwritable);
                    }
                    hand_on(out, data);
                    return Err(WriteError::Short);
                }
                self.remaining -= sent;
                self.exhausted = later && !last && sent != 0 && self.remaining == 0;
            }
            if self.chunked() {
                self.chunk(&data, announced, out);
            } else {
                hand_on(out, data);
            }
        }
        if last {
            if self.chunked() && !self.skips_payload(ex) {
                if self.chunk_left != 0 {
                    return Err(WriteError::Unwritable);
                }
                out.extend_from_slice(b"0\r\n\r\n");
            }
            // C's `h1_make_zero_copy()` marks the message done only where it
            // has a length or chunks. A status below 100 has neither
            // without `content-length`, so a last piece of its own leaves
            // the connection to be shut.
            let unframed = !has(self.flags, MsgFlags::CLEN) && !self.chunked();
            if later && self.response() && ex.status < 100 && unframed {
                ex.want = Want::Close;
            }
            self.progress = Progress::Done;
        }
        Ok(())
    }

    /// Writes data as part of a chunk, opening one if none is under way.
    fn chunk(&mut self, data: &[u8], announced: u64, out: &mut Vec<u8>) {
        let mut data = data;
        while !data.is_empty() {
            if self.chunk_left == 0 {
                if std::mem::take(&mut self.crlf_due) {
                    out.extend_from_slice(b"\r\n");
                }
                self.chunk_left = data.len() as u64 + announced;
                match self.pad_chunk_size {
                    true => serialize::padded_chunk_size(self.chunk_left, out),
                    false => serialize::chunk_size(self.chunk_left, out),
                }
            }
            let take = usize::try_from(self.chunk_left)
                .unwrap_or(usize::MAX)
                .min(data.len());
            out.extend_from_slice(&data[..take]);
            data = &data[take..];
            self.chunk_left -= take as u64;
            if self.chunk_left == 0 && self.forwarded {
                self.crlf_due = true;
            } else if self.chunk_left == 0 {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}
