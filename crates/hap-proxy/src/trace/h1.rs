//! The lines of the source `h1`: the HTTP/1 multiplexer, towards clients and
//! towards servers.
//! C: mux_h1.c: h1_trace(), h1_trace_fill_ctx()
//!
//! C keeps a connection's state and those of its two messages in one place,
//! which `h1_trace` prints with each line. Here the two directions of a
//! connection are apart, so a connection which is traced keeps them for the
//! traces alone, in a [`Side`] which its reader and its writer share. C prints
//! addresses and flags for `h1c`, `h1s` and the buffers from `minimal` on,
//! and the `htx` above the level `user`: those are left out.

use std::cell::RefCell;
use std::io::Write as _;
use std::sync::{Arc, Weak};

use hap_http::h1::{MsgFlags, Parser, State};
use hap_http::message::{Block, Message};
use parking_lot::Mutex;

use super::{Context, Place, Shown, level, source, write};
use crate::h1::{Exchange, Want, Writer};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::H1;

/// `H1_VERB_MINIMAL`
const MINIMAL: usize = 2;
/// `H1_VERB_SIMPLE`
const SIMPLE: usize = 3;

/// One `TRACE()` of `mux_h1.c`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Site {
    level: usize,
    events: u64,
    at: &'static str,
    message: &'static str,
}

/// Its events, numbered as the source lists them.
mod event {
    pub const H1C_RECV: u64 = 1 << 1;
    pub const H1C_SEND: u64 = 1 << 2;
    pub const H1C_BLK: u64 = 1 << 3;
    pub const H1C_WAKE: u64 = 1 << 4;
    pub const H1C_ERR: u64 = 1 << 6;
    pub const RX_DATA: u64 = 1 << 7;
    pub const RX_EOI: u64 = 1 << 8;
    pub const RX_HDRS: u64 = 1 << 9;
    pub const RX_BODY: u64 = 1 << 10;
    pub const RX_TLRS: u64 = 1 << 11;
    pub const TX_DATA: u64 = 1 << 12;
    pub const TX_HDRS: u64 = 1 << 14;
    pub const TX_BODY: u64 = 1 << 15;
    pub const TX_TLRS: u64 = 1 << 16;
    pub const H1S_NEW: u64 = 1 << 17;
    pub const H1S_BLK: u64 = 1 << 18;
    pub const H1S_END: u64 = 1 << 19;
    pub const H1S_ERR: u64 = 1 << 20;
    pub const STRM_WAKE: u64 = 1 << 24;
    pub const STRM_SHUT: u64 = 1 << 25;
}

macro_rules! sites {
    ($($name:ident: $level:ident, $at:literal, $events:expr, $message:literal;)*) => {
        $(const $name: Site = Site {
            level: level::$level,
            events: $events,
            at: $at,
            message: $message,
        };)*
    };
}

use event as ev;

sites! {
    RECV_SUBSCRIBING: STATE, "src/mux_h1.c:4438", ev::H1C_RECV,
        "failed to receive data, subscribing";
    CREATED_FRONT: STATE, "src/mux_h1.c:1142", ev::H1S_NEW, "created new H1 front stream";
    CREATED_BACK: STATE, "src/mux_h1.c:1178", ev::H1S_NEW, "created new H1 back stream";
    PARSING_HEADERS: PROTO, "src/mux_h1.c:2379", ev::RX_DATA | ev::RX_HDRS,
        "parsing message headers";
    RCVD_REQUEST_HEADERS: USER, "src/mux_h1.c:2387", ev::RX_DATA | ev::RX_HDRS,
        "rcvd H1 request headers";
    RCVD_RESPONSE_HEADERS: USER, "src/mux_h1.c:2387", ev::RX_DATA | ev::RX_HDRS,
        "rcvd H1 response headers";
    RCVD_INTERIM: STATE, "src/mux_h1.c:2396", ev::RX_DATA | ev::RX_HDRS, "1xx response rcvd";
    PARSING_PAYLOAD: PROTO, "src/mux_h1.c:2400", ev::RX_DATA | ev::RX_BODY,
        "parsing message payload";
    RCVD_REQUEST_DATA: PROTO, "src/mux_h1.c:2405", ev::RX_DATA | ev::RX_BODY,
        "rcvd H1 request payload data";
    RCVD_RESPONSE_DATA: PROTO, "src/mux_h1.c:2405", ev::RX_DATA | ev::RX_BODY,
        "rcvd H1 response payload data";
    PARSING_TRAILERS: PROTO, "src/mux_h1.c:2409", ev::RX_DATA | ev::RX_TLRS,
        "parsing message trailers";
    RCVD_REQUEST_TRAILERS: PROTO, "src/mux_h1.c:2417", ev::RX_DATA | ev::RX_TLRS,
        "rcvd H1 request trailers";
    RCVD_RESPONSE_TRAILERS: PROTO, "src/mux_h1.c:2417", ev::RX_DATA | ev::RX_TLRS,
        "rcvd H1 response trailers";
    REQUEST_RECEIVED: USER, "src/mux_h1.c:2421", ev::RX_DATA | ev::RX_EOI,
        "H1 request fully rcvd";
    RESPONSE_RECEIVED: USER, "src/mux_h1.c:2421", ev::RX_DATA | ev::RX_EOI,
        "H1 response fully rcvd";
    DISABLE_INPUT: STATE, "src/mux_h1.c:2459", ev::RX_DATA | ev::H1S_BLK,
        "Disable input processing";
    CAN_FAST_FORWARD: STATE, "src/mux_h1.c:2557", ev::RX_DATA | ev::RX_BODY,
        "notify the mux can use fast-forward";
    NO_FAST_FORWARD: STATE, "src/mux_h1.c:2561", ev::RX_DATA | ev::RX_BODY,
        "notify the mux can't use fast-forward anymore";
    REJECT_MESSAGE: ERROR, "src/mux_h1.c:2160", ev::RX_DATA | ev::RX_HDRS | ev::H1S_ERR,
        "parsing error, reject H1 message";
    PARSING_OR_NOT_IMPLEMENTED: ERROR, "src/mux_h1.c:2488", ev::RX_DATA | ev::H1S_ERR,
        "parsing or not-implemented error";
    INCOMPLETE: STATE, "src/mux_h1.c:4687", ev::RX_DATA | ev::H1C_BLK | ev::H1C_WAKE,
        "Incomplete message, subscribing";
    PARSING_ERROR: ERROR, "src/mux_h1.c:4680", ev::H1C_WAKE | ev::H1C_ERR,
        "parsing error detected";
    DETECT_CLOSE_REQUEST: STATE, "src/mux_h1.c:1734", ev::RX_DATA | ev::RX_HDRS,
        "detect close mode (req)";
    TUNNEL_CLIENT: STATE, "src/mux_h1.c:1710", ev::TX_DATA | ev::TX_HDRS,
        "set tunnel mode (resp)";
    TUNNEL_SERVER: STATE, "src/mux_h1.c:1793", ev::RX_DATA | ev::RX_HDRS,
        "set tunnel mode (resp)";
    CLOSE_SERVER: STATE, "src/mux_h1.c:1803", ev::RX_DATA | ev::RX_HDRS,
        "detect close mode (resp)";
    ADD_REQUEST_KEEPALIVE: STATE, "src/mux_h1.c:1843", ev::TX_DATA | ev::TX_HDRS,
        "add \"Connection: keep-alive\"";
    ADD_REQUEST_CLOSE: STATE, "src/mux_h1.c:1849", ev::TX_DATA | ev::TX_HDRS,
        "add \"Connection: close\"";
    ADD_RESPONSE_KEEPALIVE: STATE, "src/mux_h1.c:1866", ev::TX_DATA | ev::TX_HDRS,
        "add \"Connection: keep-alive\"";
    ADD_RESPONSE_CLOSE: STATE, "src/mux_h1.c:1872", ev::TX_DATA | ev::TX_HDRS,
        "add \"Connection: close\"";
    SENDING_REQUEST: USER, "src/mux_h1.c:2660", ev::TX_DATA | ev::TX_HDRS,
        "sending request headers";
    REENABLE_INPUT_SENDING: STATE, "src/mux_h1.c:2693",
        ev::TX_DATA | ev::H1S_BLK | ev::STRM_WAKE, "Re-enable input processing";
    SENDING_RESPONSE: USER, "src/mux_h1.c:2746", ev::TX_DATA | ev::TX_HDRS,
        "sending response headers";
    REQUEST_HEADERS_SENT: PROTO, "src/mux_h1.c:3183", ev::TX_DATA | ev::TX_HDRS,
        "H1 request headers xferred";
    INTERIM_SENT: STATE, "src/mux_h1.c:3161", ev::TX_DATA | ev::TX_HDRS, "1xx response xferred";
    RESPONSE_HEADERS_SENT: PROTO, "src/mux_h1.c:3183", ev::TX_DATA | ev::TX_HDRS,
        "H1 response headers xferred";
    DATA_SENT: PROTO, "src/mux_h1.c:3570", ev::TX_DATA | ev::TX_BODY,
        "H1 message payload data xferred";
    REQUEST_TRAILERS_SENT: PROTO, "src/mux_h1.c:3779", ev::TX_DATA | ev::TX_TLRS,
        "H1 request trailers xferred";
    RESPONSE_TRAILERS_SENT: PROTO, "src/mux_h1.c:3779", ev::TX_DATA | ev::TX_TLRS,
        "H1 response trailers xferred";
    REQUEST_SENT: USER, "src/mux_h1.c:4042", ev::TX_DATA, "H1 request fully xferred";
    RESPONSE_SENT: USER, "src/mux_h1.c:4042", ev::TX_DATA, "H1 response fully xferred";
    REENABLE_INPUT_SENT: STATE, "src/mux_h1.c:4048",
        ev::TX_DATA | ev::H1S_BLK | ev::STRM_WAKE, "Re-enable input processing";
    SHUT_CONNECTION_GONE: STATE, "src/mux_h1.c:1265", ev::STRM_SHUT,
        "shutdown on connection (EOS || CLOSING || ERROR)";
    DEFER_SHUT: STATE, "src/mux_h1.c:1273", ev::STRM_SHUT,
        "defer shutdown to drain request first";
    KEEP_ALIVE: STATE, "src/mux_h1.c:1277", ev::STRM_SHUT, "keep connection alive (want_kal)";
    SHUT_CONNECTION: STATE, "src/mux_h1.c:1282", ev::STRM_SHUT,
        "shutdown on connection (abort || want_clo)";
    SET_IDLE: STATE, "src/mux_h1.c:1234", ev::H1C_ERR,
        "set idle mode on h1c, waiting for the next request";
    CLOSE_DETACHED: STATE, "src/mux_h1.c:1238", ev::H1S_END, "close h1c";
    CLOSE_RELEASED: STATE, "src/mux_h1.c:4731", ev::H1S_END, "close h1c";
    PENDING_SHUTDOWN: STATE, "src/mux_h1.c:4529", ev::H1C_SEND,
        "process pending shutdown for writes";
    REPORT_ERROR_TO_SE: STATE, "src/mux_h1.c:4751", ev::H1C_RECV,
        "report (ERR_PENDING|ERROR) to SE";
    DEMUX_ERROR: STATE, "src/mux_h1.c:2609", ev::RX_DATA | ev::H1S_ERR, "report ERROR to SE";
    REPORT_EOS: STATE, "src/mux_h1.c:957", ev::RX_DATA, "report EOS to SE";
    REPORT_EOI: STATE, "src/mux_h1.c:962", ev::RX_DATA, "report EOI to SE";
    ABORTED: ERROR, "src/mux_h1.c:968", ev::RX_DATA | ev::H1S_ERR,
        "message aborted, set error on SC";
    CLIENT_CLOSED_WAITING: STATE, "src/mux_h1.c:938", ev::RX_DATA | ev::H1S_ERR,
        "client closed while waiting the response, abort (abortonclose)";
}

/// One message of an `h1s` (`struct h1m`).
#[derive(Debug, Clone, Copy)]
struct Msg {
    state: State,
    flags: u32,
    curr: u64,
    body: u64,
}

impl Msg {
    fn new(state: State, flags: u32) -> Msg {
        Msg {
            state,
            flags,
            curr: 0,
            body: 0,
        }
    }

    fn done(&self) -> bool {
        self.state == State::Done
    }
}

/// The states of a connection (`enum h1_cs`), as `h1c_st_to_str` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conn {
    Idle,
    Embryonic,
    Running,
    Closing,
    Closed,
}

impl Conn {
    fn name(self) -> &'static str {
        match self {
            Conn::Idle => "IDL",
            Conn::Embryonic => "EMB",
            Conn::Running => "RUN",
            Conn::Closing => "CLI",
            Conn::Closed => "CLD",
        }
    }
}

#[derive(Debug)]
struct Now {
    conn: Conn,
    /// The request and the response of the `h1s`, while there is one.
    stream: Option<[Msg; 2]>,
    /// The input is blocked until the other side has been sent
    /// (`H1S_F_RX_BLK`).
    blocked: bool,
    /// The connection takes another stream (`H1S_F_WANT_KAL`).
    keeps: bool,
    /// The peer has closed its side, or the connection has failed.
    gone: bool,
    /// Requests have been answered on it (`H1C_F_WAIT_NEXT_REQ`).
    served: bool,
    /// The line which awaits bytes has been written for this wait.
    waits: bool,
    /// The stream has asked what becomes of the connection.
    shut: bool,
    /// The connection ended with an error.
    failed: bool,
}

/// A connection which is traced.
pub(crate) struct Side {
    shared: Arc<Shared>,
    back: bool,
    /// The session's number, as the source `session` has it.
    session: usize,
    /// The index of the frontend, or of the backend of a server's.
    proxy: usize,
    /// One more than the listener's index, 0 for none.
    listener: usize,
    now: Mutex<Now>,
}

impl std::fmt::Debug for Side {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Side")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

/// A client's connection which goes without its stream having ended takes
/// what waits for that with it.
impl Drop for Side {
    fn drop(&mut self) {
        if !self.back {
            // The thread may be ending.
            let _ = LEAVING.try_with(|leaving| {
                leaving
                    .borrow_mut()
                    .retain(|(session, _)| *session != self.session);
            });
        }
    }
}

/// What a connection keeps for its traces: the client's, or that of the
/// server which has its stream.
pub(crate) type Traced = Option<Arc<Side>>;

thread_local! {
    /// The client's side of each session whose stream is under way, by which
    /// the server's finds it.
    static CLIENTS: RefCell<Vec<(usize, Weak<Side>)>> = const { RefCell::new(Vec::new()) };
    /// Emptied for a session as its stream ends.
    static LEAVING: RefCell<Vec<(usize, Arc<Side>)>> = const { RefCell::new(Vec::new()) };
}

/// The server sides of `session` which wait for the end of their stream.
fn leaving(session: usize) -> Vec<Arc<Side>> {
    LEAVING.with_borrow_mut(|leaving| {
        let (ours, others) = std::mem::take(leaving)
            .into_iter()
            .partition::<Vec<_>, _>(|(at, _)| *at == session);
        *leaving = others;
        ours.into_iter().map(|(_, side)| side).collect()
    })
}

fn client_of(session: usize) -> Option<Arc<Side>> {
    CLIENTS.with_borrow(|clients| {
        let found = clients.iter().find(|(at, _)| *at == session);
        found.and_then(|(_, side)| side.upgrade())
    })
}

/// The state right after a head which the parser has taken with what
/// followed it.
fn after_head(parser: &Parser) -> State {
    let flags = parser.flags();
    if flags.has(MsgFlags::CHNK) {
        State::ChunkSize
    } else if flags.has(MsgFlags::CLEN) && parser.body_len() > 0
        || !flags.has(MsgFlags::XFER_LEN) && flags.has(MsgFlags::RESP)
    {
        State::Data
    } else {
        State::Done
    }
}

fn in_head(state: State) -> bool {
    !matches!(
        state,
        State::Data | State::ChunkSize | State::Trailers | State::Done | State::Tunnel
    )
}

/// The start line which is still at the head of `message`.
fn start_line(message: &Message, out: &mut Vec<u8>) {
    let parts = if let Some(line) = message.request_line() {
        [&line.name[..], &line.uri[..], &line.version[..]]
    } else if let Some(line) = message.status_line() {
        [&line.version[..], &line.code[..], &line.reason[..]]
    } else {
        return;
    };
    out.extend_from_slice(b" - \"");
    out.extend_from_slice(&parts.join(&b' '));
    out.push(b'"');
}

impl Side {
    fn new(
        shared: &Arc<Shared>,
        back: bool,
        session: usize,
        proxy: usize,
        listener: usize,
    ) -> Side {
        Side {
            shared: shared.clone(),
            back,
            session,
            proxy,
            listener,
            now: Mutex::new(Now {
                conn: Conn::Idle,
                stream: None,
                blocked: false,
                keeps: true,
                gone: false,
                served: false,
                waits: false,
                shut: false,
                failed: false,
            }),
        }
    }

    /// Writes the line of `site`, with the start line of `head` where C has
    /// the message at hand.
    fn line(&self, site: &Site, head: Option<&Message>) {
        let mut start = Vec::new();
        if let Some(message) = head {
            start_line(message, &mut start);
        }
        self.emit(site, &start);
    }

    #[cold]
    fn emit(&self, site: &Site, start: &[u8]) {
        let number = std::ptr::from_ref(self).addr();
        let now = self.now.lock();
        let stream = now.stream.map_or(0, |_| number + 1);
        let context = Context {
            connection: number,
            session: if stream != 0 { self.session } else { 0 },
            frontend: if self.back { 0 } else { self.proxy + 1 },
            backend: if self.back { self.proxy + 1 } else { 0 },
            listener: self.listener,
            stream,
            own: stream,
            ..Context::default()
        };
        let place = Place {
            source: SOURCE,
            level: site.level,
            events: site.events,
            at: site.at,
            function: None,
        };
        // C gives some calls the connection alone, and one none at all.
        let bare = std::ptr::eq(site.message, PARSING_ERROR.message);
        let alone = [&RECV_SUBSCRIBING, &PENDING_SHUTDOWN, &CLOSE_RELEASED]
            .iter()
            .any(|other| std::ptr::eq(site.message, other.message) && site.at == other.at);
        write(&self.shared, &place, &context, |shown, line| {
            line.extend_from_slice(site.message.as_bytes());
            if shown.verbosity == 0 || bare {
                return;
            }
            self.decorate(&now, alone, shown, start, line);
        });
    }

    fn decorate(&self, now: &Now, alone: bool, shown: Shown, start: &[u8], line: &mut Vec<u8>) {
        let side = if self.back { 'B' } else { 'F' };
        let _ = write!(line, " : [{side},{}]", now.conn.name());
        if let Some([request, response]) = now.stream.filter(|_| !alone) {
            let _ = write!(
                line,
                " [{}, {}]",
                request.state.name(),
                response.state.name()
            );
            if shown.verbosity > SIMPLE {
                for (name, m) in [(" - req", request), ("  res", response)] {
                    let _ = write!(
                        line,
                        "{name}=(.fl=0x{:08x} .curr_len={} .body_len={})",
                        m.flags, m.curr, m.body
                    );
                }
            }
        }
        if shown.verbosity > MINIMAL {
            line.extend_from_slice(start);
        }
    }

    fn change<R>(&self, change: impl FnOnce(&mut Now) -> R) -> R {
        change(&mut self.now.lock())
    }

    /// The message this side reads.
    fn input(&self) -> usize {
        usize::from(self.back)
    }

    fn msg(&self, at: usize) -> Msg {
        self.now
            .lock()
            .stream
            .map_or_else(|| Msg::new(State::Done, 0), |messages| messages[at])
    }

    fn set_msg(&self, at: usize, change: impl FnOnce(&mut Msg)) {
        if let Some(messages) = &mut self.now.lock().stream {
            change(&mut messages[at]);
        }
    }

    fn create(&self) {
        self.change(|now| {
            now.conn = if self.back {
                Conn::Running
            } else {
                Conn::Embryonic
            };
            now.stream = Some([
                Msg::new(State::RqBefore, 0x1000),
                Msg::new(State::RpBefore, 0x1004),
            ]);
            now.blocked = self.back;
            now.keeps = true;
            now.shut = false;
        });
    }

    /// Nothing is there to be read, and the connection awaits it.
    pub fn awaits(&self) {
        let first = self.change(|now| {
            let idle = now.conn == Conn::Idle && !now.waits && !now.served;
            now.waits |= idle;
            idle
        });
        if first {
            self.line(&RECV_SUBSCRIBING, None);
        }
    }

    /// The first byte of a request has come.
    pub fn begins(&self) {
        if self.now.lock().stream.is_none() {
            self.create();
            self.line(&CREATED_FRONT, None);
        }
    }

    pub fn parses_head(&self) {
        self.line(&PARSING_HEADERS, None);
    }

    /// What `parser` has made of the bytes of a head which it has not
    /// finished.
    pub fn incomplete(&self, parser: &Parser) {
        self.note(parser);
        if !self.back {
            self.line(&INCOMPLETE, None);
        }
    }

    fn note(&self, parser: &Parser) {
        let at = self.input();
        self.set_msg(at, |m| {
            m.state = parser.state();
            m.flags = parser.flags().0;
            m.curr = parser.curr_len();
            m.body = parser.body_len();
        });
    }

    /// The parser refuses what it has of a message.
    pub fn refuses(&self, parser: &Parser) {
        self.note(parser);
        self.line(&REJECT_MESSAGE, None);
        self.line(&PARSING_OR_NOT_IMPLEMENTED, None);
    }

    /// A head is complete; `message` has it, and perhaps what followed it.
    pub fn head(&self, parser: &Parser, message: &Message) {
        let at = self.input();
        self.note(parser);
        let state = after_head(parser);
        let complete = parser.state();
        self.set_msg(at, |m| m.state = state);
        let flags = parser.flags();
        // The head is told of before any of the body is taken, though the
        // parser may have gone through both.
        if flags.has(MsgFlags::CLEN) {
            self.set_msg(at, |m| m.curr = m.body);
        }
        let version_11 = flags.has(MsgFlags::VER_11);
        let closes = flags.has(MsgFlags::CONN_CLO);
        let keeps_said = flags.has(MsgFlags::CONN_KAL);
        let interim = |status: u16| status < 200 && (status == 100 || status >= 102);
        let status = message.status_line().map_or(0, |line| line.status);
        // The parser takes an interim response and what follows it in one go.
        let after_interim = message.blocks().skip(1).find_map(|block| match block {
            Block::Response(line) if !interim(line.status) => Some(line.status),
            _ => None,
        });
        if self.back && interim(status) {
            self.set_msg(at, |m| m.state = State::Done);
            self.line(&RCVD_RESPONSE_HEADERS, Some(message));
            self.set_msg(at, |m| *m = Msg::new(State::RpBefore, 0x1404));
            self.line(&RCVD_INTERIM, None);
            if after_interim.is_none() {
                return;
            }
            self.parses_head();
            self.note(parser);
            self.set_msg(at, |m| m.state = state);
        }
        let status = after_interim.unwrap_or(status);
        if !self.back {
            if !(version_11 || keeps_said) || closes {
                self.change(|now| now.keeps = false);
                self.line(&DETECT_CLOSE_REQUEST, None);
            }
        } else if status == 101 {
            self.change(|now| now.keeps = false);
            self.line(&TUNNEL_SERVER, None);
        } else if self.now.lock().keeps
            && (!flags.has(MsgFlags::XFER_LEN) || closes || !(version_11 || keeps_said))
        {
            self.change(|now| now.keeps = false);
            self.line(&CLOSE_SERVER, None);
        }
        let response = self.back;
        let rcvd = if response {
            &RCVD_RESPONSE_HEADERS
        } else {
            &RCVD_REQUEST_HEADERS
        };
        self.line(rcvd, Some(message));
        self.body(parser, message, state, complete);
    }

    /// What follows of one reading of a message whose head is complete:
    /// `before` is the state it was in, `after` the one the parser is in.
    fn body(&self, parser: &Parser, message: &Message, before: State, after: State) {
        let at = self.input();
        let response = self.back;
        let pick = |request: &'static Site, reply: &'static Site| {
            if response { reply } else { request }
        };
        let chunked = parser.flags().has(MsgFlags::CHNK);
        let mut state = before;
        if matches!(state, State::Data | State::ChunkSize) {
            self.line(&PARSING_PAYLOAD, None);
            let ended = matches!(after, State::Done | State::Trailers);
            if ended {
                state = if chunked {
                    State::Trailers
                } else {
                    State::Done
                };
                self.set_msg(at, |m| {
                    m.state = state;
                    m.curr = 0;
                });
                self.line(pick(&RCVD_REQUEST_DATA, &RCVD_RESPONSE_DATA), Some(message));
            } else {
                self.set_msg(at, |m| {
                    m.state = after;
                    m.curr = parser.curr_len();
                });
            }
        }
        if state == State::Trailers {
            self.line(&PARSING_TRAILERS, None);
            if after == State::Done {
                state = State::Done;
                self.set_msg(at, |m| m.state = state);
                self.line(
                    pick(&RCVD_REQUEST_TRAILERS, &RCVD_RESPONSE_TRAILERS),
                    Some(message),
                );
            }
        }
        if state == State::Done {
            self.line(pick(&REQUEST_RECEIVED, &RESPONSE_RECEIVED), Some(message));
            let unfinished = self
                .now
                .lock()
                .stream
                .is_some_and(|[rq, rp]| !rq.done() || !rp.done());
            if unfinished {
                self.change(|now| now.blocked = true);
                self.line(&DISABLE_INPUT, None);
            }
        }
        self.change(|now| now.conn = Conn::Running);
        let forwards = matches!(state, State::Data | State::Tunnel);
        self.line(
            if forwards {
                &CAN_FAST_FORWARD
            } else {
                &NO_FAST_FORWARD
            },
            None,
        );
    }

    /// What the parser has made of one more piece of a response; `headed` if
    /// its head had been taken before.
    pub fn response(&self, parser: &Parser, message: &Message, headed: bool, ok: bool) {
        if !ok {
            self.refuses(parser);
        } else if headed {
            self.more_body(parser, message);
        } else if message.status_line().is_some() {
            self.head(parser, message);
        } else if parser.state() != State::RpBefore {
            self.incomplete(parser);
        }
    }

    /// More of a body has been looked for.
    pub fn more_body(&self, parser: &Parser, message: &Message) {
        let before = self.msg(self.input()).state;
        if matches!(before, State::Data | State::ChunkSize | State::Trailers) {
            let after = parser.state();
            self.body(parser, message, before, after);
        }
    }

    /// The peer's side of the connection has ended, `failed` with an error.
    pub fn input_ended(&self, failed: bool) {
        let (conn, stream, gone) = self.change(|now| {
            let gone = std::mem::replace(&mut now.gone, true);
            now.failed |= failed;
            (now.conn, now.stream, gone)
        });
        let Some([request, response]) = stream else {
            return;
        };
        if gone || matches!(conn, Conn::Closed) {
            return;
        }
        if failed && self.back {
            self.line(&REPORT_ERROR_TO_SE, None);
        }
        if !self.back && request.done() && !response.done() {
            self.line(&CLIENT_CLOSED_WAITING, None);
            return;
        }
        let input = [request, response][self.input()];
        // A server's connection which holds part of a head is not parsed again.
        if in_head(input.state)
            && (!self.back || matches!(input.state, State::RqBefore | State::RpBefore))
        {
            self.parses_head();
        }
        self.line(&REPORT_EOS, None);
        if input.done() || !in_head(input.state) && input.flags & MsgFlags::XFER_LEN == 0 {
            self.line(&REPORT_EOI, None);
        } else {
            self.line(&ABORTED, None);
            if failed && self.back {
                self.line(&DEMUX_ERROR, None);
            }
        }
    }

    /// A request is refused by the mux itself: what it says as it gives the
    /// connection up. `parsing` where the refusal is one of the parser.
    pub fn refused(&self, parsing: bool) {
        let had_stream = self.now.lock().stream.is_some();
        if had_stream {
            self.change(|now| now.conn = Conn::Closing);
            self.line(&CLOSE_DETACHED, None);
            self.change(|now| now.stream = None);
            if parsing {
                self.line(&PARSING_ERROR, None);
            }
        }
        self.change(|now| now.conn = Conn::Closing);
        self.line(&PENDING_SHUTDOWN, None);
        if parsing && had_stream {
            self.change(|now| now.conn = Conn::Closed);
            self.line(&CLOSE_RELEASED, None);
        }
    }

    /// The connection ends between two requests.
    pub fn ends_idle(&self) {
        let shuts = self.change(|now| {
            let shuts = now.conn == Conn::Idle && !now.served;
            if shuts {
                now.conn = Conn::Closing;
            }
            shuts
        });
        if shuts {
            self.line(&PENDING_SHUTDOWN, None);
        }
    }

    /// `h1s_must_shut_conn`, which also says what comes of the connection.
    fn shut(&self) {
        let Some([request, response]) = self.now.lock().stream else {
            return;
        };
        let (conn, gone, keeps) = {
            let now = self.now.lock();
            (now.conn, now.gone, now.keeps)
        };
        let site = if conn == Conn::Closing || gone {
            &SHUT_CONNECTION_GONE
        } else if !self.back && !request.done() && response.done() {
            &DEFER_SHUT
        } else if keeps && request.done() && response.done() {
            &KEEP_ALIVE
        } else {
            &SHUT_CONNECTION
        };
        self.change(|now| now.shut = true);
        self.line(site, None);
        if !matches!(site.message, m if m == KEEP_ALIVE.message || m == DEFER_SHUT.message) {
            self.change(|now| now.conn = Conn::Closing);
        }
    }

    /// `h1s_destroy`
    fn detach(&self) {
        let idle = self.change(|now| {
            let done = now.stream.is_some_and(|[rq, rp]| rq.done() && rp.done());
            let idle = !now.gone && now.keeps && done && now.conn == Conn::Running;
            now.stream?;
            now.conn = if idle { Conn::Idle } else { Conn::Closed };
            now.served |= idle;
            now.waits = false;
            Some(idle)
        });
        if let Some(idle) = idle {
            self.line(if idle { &SET_IDLE } else { &CLOSE_DETACHED }, None);
            self.change(|now| now.stream = None);
        }
    }

    /// Takes what `writer` is about to send.
    pub fn sending(&self, writer: &Writer, message: &Message) -> Sending {
        let mut sending = Sending {
            head: None,
            headers_end: false,
            data: false,
            trailers: false,
            was_done: writer.is_done(),
            version_11: false,
            interim: false,
        };
        for block in message.blocks() {
            match block {
                Block::Request(_) | Block::Response(_) => {
                    if let Block::Response(line) = block {
                        sending.interim =
                            line.status < 200 && (line.status == 100 || line.status >= 102);
                    }
                    let mut head = Vec::new();
                    start_line(message, &mut head);
                    sending.version_11 =
                        head.ends_with(b"HTTP/1.1\"") || head.starts_with(b" - \"HTTP/1.1");
                    sending.head = Some(head);
                }
                Block::EndOfHeaders => sending.headers_end = true,
                Block::Data(_) | Block::Tunnel(_) => sending.data = true,
                Block::Trailer(_) | Block::EndOfTrailers => sending.trailers = true,
                Block::Header(_) => {}
            }
        }
        sending
    }

    /// What `writer` has sent of what [`Side::sending`] took.
    pub fn sent(&self, sending: Sending, writer: &Writer, ex: &Exchange) {
        let response = !self.back;
        let out = usize::from(response);
        // One which the close of the connection ends stays in its data.
        let unbounded = response
            && !writer.flags().has(MsgFlags::XFER_LEN)
            && ex.want != Want::Tunnel
            && !ex.bodyless_response;
        let state = if unbounded {
            State::Data
        } else {
            writer.message_state()
        };
        let flags = writer.flags().0;
        let length = writer.flags().has(MsgFlags::CLEN).then(|| writer.lengths());
        let set = |state| {
            self.set_msg(out, |m| {
                m.state = state;
                m.flags = flags;
            });
        };
        if response && ex.want != Want::KeepAlive {
            self.change(|now| now.keeps = false);
        }
        if let Some(head) = &sending.head {
            let site = if response {
                &SENDING_RESPONSE
            } else {
                &SENDING_REQUEST
            };
            self.emit(site, head);
            if !response && self.change(|now| std::mem::take(&mut now.blocked)) {
                self.line(&REENABLE_INPUT_SENDING, None);
            }
        }
        // A head is told of before any of the body has gone.
        if let Some((_, body)) = length.filter(|_| sending.headers_end) {
            self.set_msg(out, |m| (m.curr, m.body) = (body, body));
        }
        if sending.headers_end && sending.interim {
            set(State::RpBefore);
            self.line(&INTERIM_SENT, None);
            self.line(&RESPONSE_HEADERS_SENT, None);
            return;
        }
        if sending.headers_end {
            set(State::HdrName);
            self.connection_header(&sending, writer, ex);
            set(if sending.data && writer.is_done() {
                if writer.flags().has(MsgFlags::CHNK) {
                    State::ChunkSize
                } else {
                    State::Data
                }
            } else {
                state
            });
            let site = if response {
                &RESPONSE_HEADERS_SENT
            } else {
                &REQUEST_HEADERS_SENT
            };
            self.line(site, None);
        }
        if sending.data {
            if let Some((left, _)) = length {
                self.set_msg(out, |m| m.curr = left);
            }
            set(if sending.trailers {
                State::Trailers
            } else {
                state
            });
            self.line(&DATA_SENT, None);
        }
        if sending.trailers {
            set(State::Trailers);
            let site = if response {
                &RESPONSE_TRAILERS_SENT
            } else {
                &REQUEST_TRAILERS_SENT
            };
            self.line(site, None);
        }
        set(state);
        if writer.is_done() && !sending.was_done && !unbounded {
            let site = if response {
                &RESPONSE_SENT
            } else {
                &REQUEST_SENT
            };
            self.line(site, None);
            if response && self.change(|now| std::mem::take(&mut now.blocked)) {
                self.line(&REENABLE_INPUT_SENT, None);
            }
        }
        // The stream asks for the response as soon as its request is out.
        if !response && sending.head.is_some() {
            self.parses_head();
        }
    }

    /// The `Connection` header the writer adds of itself.
    fn connection_header(&self, sending: &Sending, writer: &Writer, ex: &Exchange) {
        let flags = writer.flags();
        if flags.has(MsgFlags::CONN_UPG) || ex.want == Want::Tunnel {
            if !self.back && ex.want == Want::Tunnel {
                self.line(&TUNNEL_CLIENT, None);
            }
            return;
        }
        let response = !self.back;
        let keeps = ex.want == Want::KeepAlive;
        let out = usize::from(response);
        self.set_msg(out, |m| m.state = State::LastLf);
        let version_11 = sending.version_11;
        let request_11 = ex.request_flags & MsgFlags::VER_11 != 0;
        let site = if response {
            if keeps && !(version_11 && request_11) {
                Some(&ADD_RESPONSE_KEEPALIVE)
            } else {
                (!keeps && version_11).then_some(&ADD_RESPONSE_CLOSE)
            }
        } else if keeps {
            (!version_11).then_some(&ADD_REQUEST_KEEPALIVE)
        } else {
            version_11.then_some(&ADD_REQUEST_CLOSE)
        };
        if let Some(site) = site {
            self.line(site, None);
        }
    }
}

/// What a writer is about to send of a message.
#[derive(Debug)]
pub(crate) struct Sending {
    head: Option<Vec<u8>>,
    headers_end: bool,
    data: bool,
    trailers: bool,
    was_done: bool,
    /// The message's version.
    version_11: bool,
    /// An interim response.
    interim: bool,
}

/// The side of a client's connection, made when one is first wanted.
pub(crate) fn client(
    shared: &Arc<Shared>,
    session: usize,
    proxy: usize,
    listener: usize,
) -> Arc<Side> {
    let side = Arc::new(Side::new(shared, false, session, proxy, listener));
    CLIENTS.with_borrow_mut(|clients| {
        // Those of connections which are gone go with the next one.
        clients.retain(|(at, side)| *at != session && side.strong_count() != 0);
        clients.push((session, Arc::downgrade(&side)));
    });
    side
}

/// A server connection has a stream of the session `session`: `reused` says
/// that it has served before.
#[cold]
pub(crate) fn server(
    shared: &Arc<Shared>,
    session: usize,
    proxy: usize,
    reused: bool,
) -> Arc<Side> {
    let side = Arc::new(Side::new(shared, true, session, proxy, 0));
    side.create();
    side.line(&CREATED_BACK, None);
    if !reused {
        side.line(&RECV_SUBSCRIBING, None);
    }
    side
}

/// The stream of a request is through with both connections: the server's
/// side, then the client's.
#[cold]
pub(crate) fn detached(server: &Arc<Side>, kept: bool) {
    let client = client_of(server.session);
    // A client whose response has not begun is shut when it has.
    let client = client.filter(|client| client.msg(1).state != State::RpBefore);
    if let Some(client) = &client {
        client.shut();
    }
    if !kept {
        server.change(|now| now.keeps = false);
    }
    server.shut();
    if let Some(client) = &client {
        client.shut();
    }
    let ended = {
        let now = server.now.lock();
        now.gone && !now.failed
    };
    if ended {
        server.line(&PENDING_SHUTDOWN, None);
        server.line(&PENDING_SHUTDOWN, None);
        server.line(&CLOSE_RELEASED, None);
    }
    if kept {
        server.detach();
    } else {
        // C keeps the `h1s` of one which is closed until the stream ends.
        // Only a client of HTTP/1 says when that is.
        if client_of(server.session).is_none() {
            server.detach();
            return;
        }
        LEAVING.with_borrow_mut(|leaving| leaving.push((server.session, server.clone())));
    }
}

/// The client's stream ends.
pub(crate) fn finished(side: &Side, keeps: bool) {
    if !keeps {
        side.change(|now| now.keeps = false);
    }
    if !side.now.lock().shut {
        side.shut();
    }
    for server in leaving(side.session) {
        server.detach();
    }
    side.detach();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_states() {
        for state in [
            State::RqBefore,
            State::RpBefore,
            State::HdrName,
            State::LastLf,
        ] {
            assert!(in_head(state), "{state:?}");
        }
        for state in [
            State::Data,
            State::ChunkSize,
            State::Trailers,
            State::Done,
            State::Tunnel,
        ] {
            assert!(!in_head(state), "{state:?}");
        }
    }

    #[test]
    fn sites_name_the_file() {
        for site in [&CREATED_FRONT, &SHUT_CONNECTION, &PARSING_ERROR] {
            assert!(site.at.starts_with("src/mux_h1.c:"), "{}", site.at);
        }
        assert_eq!(Conn::Embryonic.name(), "EMB");
        assert!(Msg::new(State::Done, 0).done());
    }
}
