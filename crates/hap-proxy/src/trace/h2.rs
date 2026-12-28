//! The lines of the source `h2`: the HTTP/2 multiplexer, towards clients and
//! towards servers.
//! C: mux_h2.c: h2_trace(), h2_trace_fill_ctx()
//!
//! C prints addresses for `h2c` and `h2s`; here a number stands for each, and
//! the flags and buffers which C adds from `minimal` on are left out.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_http::message::Block;

use super::{Context, Place, Shown, level, source, write};
use crate::h2::{Conn, Phase, StreamState};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::H2;

/// `H2_VERB_MINIMAL`
const MINIMAL: usize = 2;

/// Whose connection it is. A connection has it from its start, so that the
/// source can be started under it.
pub(crate) struct Tracing {
    pub shared: Arc<Shared>,
    /// The session's number, as the source `session` has it.
    pub session: usize,
    /// The index of the frontend, or of the backend of a server's.
    pub proxy: usize,
    /// One more than the listener's index, 0 for none.
    pub listener: usize,
}

impl std::fmt::Debug for Tracing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tracing")
            .field("session", &self.session)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

/// One `TRACE()` of `mux_h2.c`.
#[derive(Debug)]
pub(crate) struct Site {
    level: usize,
    events: u64,
    at: &'static str,
    /// Named by the lines of the developer level.
    function: Option<&'static str>,
    message: &'static str,
}

impl Site {
    const fn at(level: usize, at: &'static str, events: u64, message: &'static str) -> Site {
        Site {
            level,
            events,
            at,
            function: None,
            message,
        }
    }

    const fn error(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::ERROR, at, events, message)
    }

    const fn user(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::USER, at, events, message)
    }

    const fn proto(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::PROTO, at, events, message)
    }

    const fn state(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::STATE, at, events, message)
    }

    const fn devel(
        at: &'static str,
        function: &'static str,
        events: u64,
        message: &'static str,
    ) -> Site {
        Site {
            level: level::DEVELOPER,
            events,
            at,
            function: Some(function),
            message,
        }
    }
}

fn number(conn: &Conn, sid: u32) -> usize {
    std::ptr::from_ref(conn).addr() + sid as usize
}

fn state_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Preface => "PRF",
        Phase::Settings => "STG",
        Phase::Open => "FRH",
        Phase::Error => "ERR",
        Phase::Failed => "ERR2",
    }
}

fn stream_state_name(state: StreamState) -> &'static str {
    match state {
        StreamState::Open => "OPN",
        StreamState::HalfClosedLocal => "HLOC",
        StreamState::HalfClosedRemote => "HREM",
        StreamState::Error => "ERR",
        StreamState::Closed => "CLO",
    }
}

/// What `h2_trace` puts behind the message.
fn decorate(
    t: &Tracing,
    conn: &Conn,
    site: &Site,
    sid: Option<u32>,
    head: Option<&Block>,
    shown: Shown,
    line: &mut Vec<u8>,
) {
    let proxy = &t.shared.proxies[t.proxy];
    if shown.verbosity >= MINIMAL {
        let side = if conn.config.back { 'B' } else { 'F' };
        let _ = write!(line, " : h2c={:#x}({side}=", number(conn, 0));
        line.extend_from_slice(&proxy.name);
        let _ = write!(line, ",{})", state_name(conn.phase));
        if conn.error.code() != 0 {
            let _ = write!(line, " err={}/{:02x}", conn.error.name(), conn.error.code());
        }
        let glitches = conn.glitches.load(Ordering::Relaxed);
        if glitches != 0 {
            let _ = write!(line, " glitches={glitches}");
        }
        if let Some(sid) = sid {
            match conn.streams.get(&sid) {
                Some(stream) => {
                    let _ = write!(
                        line,
                        " h2s={:#x}({sid},{})",
                        number(conn, sid),
                        stream_state_name(stream.state)
                    );
                }
                None if sid > conn.max_id => line.extend_from_slice(b" h2s=IDL"),
                None => line.extend_from_slice(b" h2s=CLO"),
            }
        }
    }
    // The start line of a message which has just been taken or sent.
    if site.level == level::USER && shown.verbosity != MINIMAL {
        let id = sid.unwrap_or(conn.current);
        match head {
            Some(Block::Request(l)) => {
                let _ = write!(line, " : [{id}] H2 REQ: ");
                for (part, after) in [(&l.name, " "), (&l.uri, " "), (&l.version, "")] {
                    line.extend_from_slice(part);
                    line.extend_from_slice(after.as_bytes());
                }
            }
            Some(Block::Response(l)) => {
                let _ = write!(line, " : [{id}] H2 RES: ");
                for (part, after) in [(&l.version, " "), (&l.code, " "), (&l.reason, "")] {
                    line.extend_from_slice(part);
                    line.extend_from_slice(after.as_bytes());
                }
            }
            _ => {}
        }
    }
}

fn place(site: &'static Site) -> Place {
    Place {
        source: SOURCE,
        level: site.level,
        events: site.events,
        at: site.at,
        function: site.function,
    }
}

fn context(t: &Tracing, conn: &Conn, sid: Option<u32>) -> Context {
    let proxy = t.proxy + 1;
    let stream = sid
        .filter(|sid| conn.streams.contains_key(sid))
        .map_or(0, |sid| number(conn, sid));
    Context {
        connection: number(conn, 0),
        session: if stream != 0 || !conn.config.back {
            t.session
        } else {
            0
        },
        frontend: if conn.config.back { 0 } else { proxy },
        backend: if conn.config.back { proxy } else { 0 },
        listener: t.listener,
        stream,
        own: stream,
        ..Context::default()
    }
}

#[cold]
fn emit(
    t: &Tracing,
    conn: &Conn,
    site: &'static Site,
    sid: Option<u32>,
    head: Option<&Block>,
) {
    write(&t.shared, &place(site), &context(t, conn, sid), |shown, line| {
        line.extend_from_slice(site.message.as_bytes());
        if shown.verbosity != 0 {
            decorate(t, conn, site, sid, head, shown, line);
        }
    });
}

/// A `TRACE_ENTER` or `TRACE_LEAVE` which C gives no arguments.
#[cold]
pub(crate) fn bare(shared: &Shared, site: &'static Site) {
    write(shared, &place(site), &Context::default(), |_, line| {
        line.extend_from_slice(site.message.as_bytes());
    });
}

/// `h2c_handle_rst_stream` formats this line itself.
#[cold]
fn reset_line(t: &Tracing, conn: &Conn, sid: u32, code: u32) {
    let at = place(&RECEIVED_RST_STREAM);
    write(&t.shared, &at, &context(t, conn, Some(sid)), |_, line| {
        let side = if conn.config.back { 'B' } else { 'F' };
        let _ = write!(
            line,
            "received RST_STREAM({}) : h2c={:#x}({side}=",
            code as i32,
            number(conn, 0)
        );
        line.extend_from_slice(&t.shared.proxies[t.proxy].name);
        let id = if conn.streams.contains_key(&sid) {
            number(conn, sid)
        } else {
            0
        };
        let _ = write!(line, ",{},0x0) h2s={id:#x}({sid})", match conn.phase {
                // The frame is still being taken.
                Phase::Open => "FRP",
                phase => state_name(phase),
            });
    });
}

/// Its events, numbered as the source lists them.
mod event {
    pub const H2C_NEW: u64 = 1 << 0;
    pub const H2C_RECV: u64 = 1 << 1;
    pub const H2C_SEND: u64 = 1 << 2;
    pub const H2C_FCTL: u64 = 1 << 3;
    pub const H2C_BLK: u64 = 1 << 4;
    pub const H2C_WAKE: u64 = 1 << 5;
    pub const H2C_END: u64 = 1 << 6;
    pub const H2C_ERR: u64 = 1 << 7;
    pub const RX_FHDR: u64 = 1 << 8;
    pub const RX_FRAME: u64 = 1 << 9;
    pub const RX_EOI: u64 = 1 << 10;
    pub const RX_PREFACE: u64 = 1 << 11;
    pub const RX_DATA: u64 = 1 << 12;
    pub const RX_HDR: u64 = 1 << 13;
    pub const RX_PRIO: u64 = 1 << 14;
    pub const RX_RST: u64 = 1 << 15;
    pub const RX_SETTINGS: u64 = 1 << 16;
    pub const RX_PUSH: u64 = 1 << 17;
    pub const RX_PING: u64 = 1 << 18;
    pub const RX_GOAWAY: u64 = 1 << 19;
    pub const RX_WU: u64 = 1 << 20;
    pub const RX_CONT: u64 = 1 << 21;
    pub const TX_FRAME: u64 = 1 << 22;
    pub const TX_EOI: u64 = 1 << 23;
    pub const TX_PREFACE: u64 = 1 << 24;
    pub const TX_DATA: u64 = 1 << 25;
    pub const TX_HDR: u64 = 1 << 26;
    pub const TX_PRIO: u64 = 1 << 27;
    pub const TX_RST: u64 = 1 << 28;
    pub const TX_SETTINGS: u64 = 1 << 29;
    pub const TX_PUSH: u64 = 1 << 30;
    pub const TX_PING: u64 = 1 << 31;
    pub const TX_GOAWAY: u64 = 1 << 32;
    pub const TX_WU: u64 = 1 << 33;
    pub const TX_CONT: u64 = 1 << 34;
    pub const H2S_NEW: u64 = 1 << 35;
    pub const H2S_RECV: u64 = 1 << 36;
    pub const H2S_SEND: u64 = 1 << 37;
    pub const H2S_FCTL: u64 = 1 << 38;
    pub const H2S_BLK: u64 = 1 << 39;
    pub const H2S_WAKE: u64 = 1 << 40;
    pub const H2S_END: u64 = 1 << 41;
    pub const H2S_ERR: u64 = 1 << 42;
    pub const STRM_NEW: u64 = 1 << 43;
    pub const STRM_RECV: u64 = 1 << 44;
    pub const STRM_SEND: u64 = 1 << 45;
    pub const STRM_FULL: u64 = 1 << 46;
    pub const STRM_WAKE: u64 = 1 << 47;
    pub const STRM_SHUT: u64 = 1 << 48;
    pub const STRM_END: u64 = 1 << 49;
    pub const STRM_ERR: u64 = 1 << 50;
    pub const PROTO_ERR: u64 = 1 << 51;
}

pub(crate) const DISABLED_ON_FRONTENDS: Site = Site::error(
    "src/mux_h2.c:1456",
    event::H2C_NEW | event::H2C_END | event::H2C_ERR,
    "H2 disabled on frontends",
);
pub(crate) const NEW_CONNECTION: Site = Site::user(
    "src/mux_h2.c:1595",
    event::H2C_NEW,
    "new H2 connection",
);
pub(crate) const COUNTING_STREAM_AS_RECEIVING_DATA: Site = Site::state(
    "src/mux_h2.c:2064",
    event::H2S_RECV,
    "counting H2 stream as receiving data",
);
pub(crate) const COUNTING_STREAM_AS_NOT_RECEIVING_DATA: Site = Site::state(
    "src/mux_h2.c:2076",
    event::H2S_RECV,
    "counting H2 stream as not receiving data",
);
pub(crate) const RELEASING_STREAM: Site = Site::state(
    "src/mux_h2.c:2092",
    event::H2S_NEW,
    "releasing H2 stream",
);
pub(crate) const HEADERS_FRAME_CAUSING_MAX_CONCURRENT_STREAMS_TO_BE_EXCEEDED: Site = Site::error(
    "src/mux_h2.c:2282",
    event::H2S_NEW | event::RX_FRAME | event::RX_HDR,
    "HEADERS frame causing MAX_CONCURRENT_STREAMS to be exceeded",
);
pub(crate) const CREATED_NEW_FRONT_STREAM: Site = Site::state(
    "src/mux_h2.c:2340",
    event::H2S_NEW,
    "created new H2 front stream",
);
pub(crate) const FAILED_TO_ALLOCATE_A_NEW_STREAM: Site = Site::error(
    "src/mux_h2.c:2347",
    event::H2S_NEW | event::RX_FRAME | event::RX_HDR,
    "Failed to allocate a new stream",
);
pub(crate) const ABORTING_STREAM_SINCE_NEGOTIATED_LIMIT_IS_TOO_LOW: Site = Site::error(
    "src/mux_h2.c:2368",
    event::H2S_NEW,
    "Aborting stream since negotiated limit is too low",
);
pub(crate) const ABORTING_STREAM_SINCE_NO_MORE_STREAMS_LEFT: Site = Site::error(
    "src/mux_h2.c:2373",
    event::H2S_NEW,
    "Aborting stream since no more streams left",
);
pub(crate) const FAILED_TO_ALLOCATE_A_NEW_STREAM_2380: Site = Site::error(
    "src/mux_h2.c:2380",
    event::H2S_NEW,
    "Failed to allocate a new stream",
);
pub(crate) const FAILED_TO_ALLOCATE_A_NEW_STREAM_2385: Site = Site::error(
    "src/mux_h2.c:2385",
    event::H2S_NEW,
    "Failed to allocate a new stream",
);
pub(crate) const CREATED_NEW_BACK_STREAM: Site = Site::state(
    "src/mux_h2.c:2399",
    event::H2S_NEW,
    "created new H2 back stream",
);
pub(crate) const I_O_ERROR_OR_SHORT_READ_ON_PREFACE: Site = Site::error(
    "src/mux_h2.c:2536",
    event::RX_FRAME | event::RX_PREFACE,
    "I/O error or short read on PREFACE",
);
pub(crate) const NEGATIVE_INITIAL_WINDOW_SIZE: Site = Site::state(
    "src/mux_h2.c:3053",
    event::RX_FRAME | event::RX_SETTINGS | event::H2C_ERR | event::PROTO_ERR,
    "negative INITIAL_WINDOW_SIZE",
);
pub(crate) const GLITCH_LIMIT_REACHED_ON_SETTINGS_FRAME: Site = Site::state(
    "src/mux_h2.c:3064",
    event::RX_FRAME | event::RX_SETTINGS | event::H2C_ERR | event::PROTO_ERR,
    "glitch limit reached on SETTINGS frame",
);
pub(crate) const MAX_FRAME_SIZE_OUT_OF_RANGE: Site = Site::error(
    "src/mux_h2.c:3073",
    event::RX_FRAME | event::RX_SETTINGS,
    "MAX_FRAME_SIZE out of range",
);
pub(crate) const ENABLE_PUSH_OUT_OF_RANGE: Site = Site::error(
    "src/mux_h2.c:3086",
    event::RX_FRAME | event::RX_SETTINGS,
    "ENABLE_PUSH out of range",
);
pub(crate) const RECEIVING_PING_ACK_FRAME: Site = Site::proto(
    "src/mux_h2.c:3178",
    event::RX_FRAME | event::RX_PING,
    "receiving H2 PING ACK frame",
);
pub(crate) const STREAM_WINDOW_UPDATE_INC_0: Site = Site::error(
    "src/mux_h2.c:3493",
    event::RX_FRAME | event::RX_WU,
    "stream WINDOW_UPDATE inc=0",
);
pub(crate) const STREAM_WINDOW_UPDATE_INC_0_3508: Site = Site::error(
    "src/mux_h2.c:3508",
    event::RX_FRAME | event::RX_WU,
    "stream WINDOW_UPDATE inc<0",
);
pub(crate) const CONN_WINDOW_UPDATE_INC_0: Site = Site::error(
    "src/mux_h2.c:3527",
    event::RX_FRAME | event::RX_WU,
    "conn WINDOW_UPDATE inc=0",
);
pub(crate) const CONN_WINDOW_UPDATE_INC_0_3535: Site = Site::error(
    "src/mux_h2.c:3535",
    event::RX_FRAME | event::RX_WU,
    "conn WINDOW_UPDATE inc<0",
);
pub(crate) const PRIORITY_DEPENDS_ON_ITSELF: Site = Site::error(
    "src/mux_h2.c:3619",
    event::RX_FRAME | event::RX_WU,
    "PRIORITY depends on itself",
);
pub(crate) const RECEIVED_EARLY_RST_STREAM: Site = Site::state(
    "src/mux_h2.c:3668",
    event::RX_FRAME | event::RX_RST,
    "received early RST_STREAM",
);
pub(crate) const NOT_ALLOWED_TO_GET_AN_EXTRA_BUFFER_FOR_REQUEST_TRAILERS: Site = Site::user(
    "src/mux_h2.c:3720",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "Not allowed to get an extra buffer for H2 request trailers",
);
pub(crate) const UNRECOVERABLE_ERROR_DECODING_TRAILERS: Site = Site::user(
    "src/mux_h2.c:3735",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "Unrecoverable error decoding H2 trailers",
);
pub(crate) const STREAM_ERROR_DECODING_TRAILERS: Site = Site::user(
    "src/mux_h2.c:3757",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "Stream error decoding H2 trailers",
);
pub(crate) const RCVD_TRAILERS_ON_CLOSED_STREAM: Site = Site::user(
    "src/mux_h2.c:3798",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "rcvd H2 trailers on closed stream",
);
pub(crate) const HEADERS_ON_INVALID_STREAM_ID: Site = Site::error(
    "src/mux_h2.c:3805",
    event::RX_FRAME | event::RX_HDR,
    "HEADERS on invalid stream ID",
);
pub(crate) const STREAM_LIMIT_VIOLATED: Site = Site::state(
    "src/mux_h2.c:3823",
    event::STRM_SHUT,
    "Stream limit violated",
);
pub(crate) const UNRECOVERABLE_ERROR_DECODING_REQUEST: Site = Site::user(
    "src/mux_h2.c:3873",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "Unrecoverable error decoding H2 request",
);
pub(crate) const RCVD_UNPARSABLE_REQUEST: Site = Site::user(
    "src/mux_h2.c:3880",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "rcvd unparsable H2 request",
);
pub(crate) const RCVD_REQUEST: Site = Site::user(
    "src/mux_h2.c:3884",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW,
    "rcvd H2 request  ",
);
pub(crate) const REFUSED_REQ: Site = Site::user(
    "src/mux_h2.c:3896",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "refused H2 req.  ",
);
pub(crate) const NOT_ALLOWED_TO_GET_AN_EXTRA_BUFFER_FOR_RESPONSE_HEADERS: Site = Site::user(
    "src/mux_h2.c:4011",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "Not allowed to get an extra buffer for H2 response HEADERS",
);
pub(crate) const UNRECOVERABLE_ERROR_DECODING_HEADERS: Site = Site::user(
    "src/mux_h2.c:4026",
    event::RX_FRAME | event::RX_HDR,
    "Unrecoverable error decoding H2 HEADERS",
);
pub(crate) const RESPONSE_HEADERS_IN_INVALID_STATE: Site = Site::error(
    "src/mux_h2.c:4033",
    event::RX_FRAME | event::RX_HDR,
    "response HEADERS in invalid state",
);
pub(crate) const COULDN_T_DECODE_RESPONSE_HEADERS: Site = Site::error(
    "src/mux_h2.c:4052",
    event::RX_FRAME | event::RX_HDR,
    "couldn't decode response HEADERS",
);
pub(crate) const UNBLOCK_H2S_BLOCKED_ON_TUNNEL_ESTABLISHMENT_ABORT: Site = Site::state(
    "src/mux_h2.c:4080",
    event::RX_FRAME | event::RX_DATA,
    "Unblock h2s blocked on tunnel establishment/abort",
);
pub(crate) const RCVD_RESPONSE: Site = Site::user(
    "src/mux_h2.c:4084",
    event::RX_FRAME | event::RX_HDR,
    "rcvd H2 response ",
);
pub(crate) const REJECTED_RESPONSE: Site = Site::user(
    "src/mux_h2.c:4099",
    event::RX_FRAME | event::RX_HDR | event::STRM_NEW | event::STRM_END,
    "rejected H2 response",
);
pub(crate) const UNEXPECTED_DATA_FRAME_BEFORE_THE_MESSAGE_HEADERS: Site = Site::error(
    "src/mux_h2.c:4138",
    event::RX_FRAME | event::RX_DATA,
    "Unexpected DATA frame before the message headers",
);
pub(crate) const DATA_FRAME_LARGER_THAN_CONTENT_LENGTH: Site = Site::error(
    "src/mux_h2.c:4146",
    event::RX_FRAME | event::RX_DATA,
    "DATA frame larger than content-length",
);
pub(crate) const REQUEST_DATA_FRAME_FOR_ABORTED_TUNNEL: Site = Site::error(
    "src/mux_h2.c:4160",
    event::RX_FRAME | event::RX_DATA,
    "Request DATA frame for aborted tunnel",
);
pub(crate) const ES_ON_DATA_FRAME_BEFORE_CONTENT_LENGTH: Site = Site::error(
    "src/mux_h2.c:4210",
    event::RX_FRAME | event::RX_DATA,
    "ES on DATA frame before content-length",
);
pub(crate) const UNBLOCK_H2S_BLOCKED_ON_TUNNEL_ABORT: Site = Site::state(
    "src/mux_h2.c:4222",
    event::RX_FRAME | event::RX_DATA,
    "Unblock h2s blocked on tunnel abort",
);
pub(crate) const INVALID_FRAME_TYPE_FOR_IDLE_STATE: Site = Site::error(
    "src/mux_h2.c:4259",
    event::RX_FRAME | event::RX_FHDR,
    "invalid frame type for IDLE state",
);
pub(crate) const INVALID_FRAME_TYPE_FOR_IDLE_STATE_BACK: Site = Site::error(
    "src/mux_h2.c:4273",
    event::RX_FRAME | event::RX_FHDR,
    "invalid frame type for IDLE state (back)",
);
pub(crate) const INVALID_FRAME_TYPE_FOR_HREM_STATE: Site = Site::error(
    "src/mux_h2.c:4289",
    event::RX_FRAME | event::RX_FHDR,
    "invalid frame type for HREM state",
);
pub(crate) const REVERSE_CONNECTION_FAILED: Site = Site::error(
    "src/mux_h2.c:4413",
    event::H2C_WAKE,
    "reverse connection failed",
);
pub(crate) const REVERSE_CONNECTION: Site = Site::user(
    "src/mux_h2.c:4417",
    event::H2C_WAKE,
    "reverse connection",
);
pub(crate) const EXPECTING_PREFACE: Site = Site::state(
    "src/mux_h2.c:4522",
    event::RX_PREFACE,
    "expecting preface",
);
pub(crate) const FAILED_TO_RECEIVE_PREFACE: Site = Site::proto(
    "src/mux_h2.c:4536",
    event::RX_PREFACE | event::PROTO_ERR,
    "failed to receive preface",
);
pub(crate) const RECEIVED_PREFACE: Site = Site::proto(
    "src/mux_h2.c:4544",
    event::RX_PREFACE,
    "received preface",
);
pub(crate) const SWITCHING_TO_SETTINGS1: Site = Site::state(
    "src/mux_h2.c:4547",
    event::RX_PREFACE,
    "switching to SETTINGS1",
);
pub(crate) const EXPECTING_SETTINGS: Site = Site::state(
    "src/mux_h2.c:4555",
    event::RX_FRAME | event::RX_FHDR | event::RX_SETTINGS,
    "expecting settings",
);
pub(crate) const FAILED_TO_RECEIVE_SETTINGS: Site = Site::error(
    "src/mux_h2.c:4561",
    event::RX_FRAME | event::RX_FHDR | event::RX_SETTINGS | event::PROTO_ERR,
    "failed to receive settings",
);
pub(crate) const UNEXPECTED_FRAME_TYPE_OR_FLAGS: Site = Site::error(
    "src/mux_h2.c:4572",
    event::RX_FRAME | event::RX_FHDR | event::RX_SETTINGS | event::PROTO_ERR,
    "unexpected frame type or flags",
);
pub(crate) const INVALID_SETTINGS_FRAME_LENGTH: Site = Site::error(
    "src/mux_h2.c:4584",
    event::RX_FRAME | event::RX_FHDR | event::RX_SETTINGS | event::PROTO_ERR,
    "invalid settings frame length",
);
pub(crate) const END_OF_CONNECTION_REPORTED: Site = Site::state(
    "src/mux_h2.c:4625",
    event::RX_FRAME | event::RX_EOI,
    "end of connection reported",
);
pub(crate) const EXPECTING_FRAME_HEADER: Site = Site::state(
    "src/mux_h2.c:4630",
    event::RX_FRAME | event::RX_FHDR,
    "expecting H2 frame header",
);
pub(crate) const INVALID_FRAME_LENGTH: Site = Site::error(
    "src/mux_h2.c:4638",
    event::RX_FRAME | event::RX_FHDR | event::PROTO_ERR,
    "invalid H2 frame length",
);
pub(crate) const SENDING_STREAM_WINDOW_UPDATE_FRAME_ON_STREAM_SWITCH: Site = Site::proto(
    "src/mux_h2.c:4652",
    event::TX_FRAME | event::TX_WU,
    "sending stream WINDOW_UPDATE frame on stream switch",
);
pub(crate) const INVALID_PADDED_FRAME_LENGTH: Site = Site::error(
    "src/mux_h2.c:4669",
    event::RX_FRAME | event::RX_FHDR | event::PROTO_ERR,
    "invalid H2 padded frame length",
);
pub(crate) const INVALID_PADDING_LENGTH: Site = Site::error(
    "src/mux_h2.c:4687",
    event::RX_FRAME | event::RX_FHDR | event::PROTO_ERR,
    "invalid H2 padding length",
);
pub(crate) const RCVD_FRAME_HEADER_SWITCHING_TO_FRAME_P_STATE: Site = Site::state(
    "src/mux_h2.c:4713",
    event::RX_FRAME | event::RX_FHDR,
    "rcvd H2 frame header, switching to FRAME_P state",
);
pub(crate) const RECEIVED_INVALID_FRAME_HEADER: Site = Site::error(
    "src/mux_h2.c:4720",
    event::RX_FRAME | event::RX_FHDR | event::PROTO_ERR,
    "received invalid H2 frame header",
);
pub(crate) const STREAM_ERROR_REPORTED: Site = Site::proto(
    "src/mux_h2.c:4764",
    event::RX_FRAME | event::PROTO_ERR,
    "stream error reported",
);
pub(crate) const RECEIVING_SETTINGS_FRAME: Site = Site::proto(
    "src/mux_h2.c:4771",
    event::RX_FRAME | event::RX_SETTINGS,
    "receiving H2 SETTINGS frame",
);
pub(crate) const SENDING_SETTINGS_ACK_FRAME: Site = Site::proto(
    "src/mux_h2.c:4777",
    event::TX_FRAME | event::RX_SETTINGS,
    "sending H2 SETTINGS ACK frame",
);
pub(crate) const RECEIVING_PING_FRAME: Site = Site::proto(
    "src/mux_h2.c:4789",
    event::RX_FRAME | event::RX_PING,
    "receiving H2 PING frame",
);
pub(crate) const SENDING_PING_ACK_FRAME: Site = Site::proto(
    "src/mux_h2.c:4794",
    event::TX_FRAME | event::TX_SETTINGS,
    "sending H2 PING ACK frame",
);
pub(crate) const RECEIVING_WINDOW_UPDATE_FRAME: Site = Site::proto(
    "src/mux_h2.c:4801",
    event::RX_FRAME | event::RX_WU,
    "receiving H2 WINDOW_UPDATE frame",
);
pub(crate) const RECEIVED_UNEXPECTED_CONTINUATION_FRAME: Site = Site::error(
    "src/mux_h2.c:4813",
    event::RX_FRAME | event::RX_CONT | event::H2C_ERR,
    "received unexpected H2 CONTINUATION frame",
);
pub(crate) const RECEIVING_HEADERS_FRAME: Site = Site::proto(
    "src/mux_h2.c:4822",
    event::RX_FRAME | event::RX_HDR,
    "receiving H2 HEADERS frame",
);
pub(crate) const RECEIVING_DATA_FRAME: Site = Site::proto(
    "src/mux_h2.c:4837",
    event::RX_FRAME | event::RX_DATA,
    "receiving H2 DATA frame",
);
pub(crate) const RECEIVING_PRIORITY_FRAME: Site = Site::proto(
    "src/mux_h2.c:4850",
    event::RX_FRAME | event::RX_PRIO,
    "receiving H2 PRIORITY frame",
);
pub(crate) const RECEIVING_RST_STREAM_FRAME: Site = Site::proto(
    "src/mux_h2.c:4857",
    event::RX_FRAME | event::RX_RST | event::RX_EOI,
    "receiving H2 RST_STREAM frame",
);
pub(crate) const RECEIVING_GOAWAY_FRAME: Site = Site::proto(
    "src/mux_h2.c:4865",
    event::RX_FRAME | event::RX_GOAWAY,
    "receiving H2 GOAWAY frame",
);
pub(crate) const RECEIVING_IGNORED_FRAME: Site = Site::proto(
    "src/mux_h2.c:4873",
    event::RX_FRAME,
    "receiving H2 ignored frame",
);
pub(crate) const STREAM_ERROR_SWITCHING_TO_FRAME_E: Site = Site::state(
    "src/mux_h2.c:4887",
    event::RX_FRAME | event::H2S_ERR,
    "stream error, switching to FRAME_E",
);
pub(crate) const SENDING_RST_STREAM_FRAME: Site = Site::proto(
    "src/mux_h2.c:4892",
    event::TX_FRAME | event::TX_RST | event::TX_EOI,
    "sending H2 RST_STREAM frame",
);
pub(crate) const SWITCHING_TO_FRAME_H: Site = Site::state(
    "src/mux_h2.c:4908",
    event::RX_FRAME | event::RX_FHDR,
    "switching to FRAME_H",
);
pub(crate) const SENDING_STREAM_WINDOW_UPDATE_FRAME: Site = Site::proto(
    "src/mux_h2.c:4939",
    event::TX_FRAME | event::TX_WU,
    "sending stream WINDOW_UPDATE frame",
);
pub(crate) const SENDING_WINDOW_UPDATE_FRAME: Site = Site::proto(
    "src/mux_h2.c:4945",
    event::TX_FRAME | event::TX_WU,
    "sending H2 WINDOW_UPDATE frame",
);
pub(crate) const NOTIFYING_STREAMS_ABOUT_SFCTL_INCREASE: Site = Site::state(
    "src/mux_h2.c:4981",
    event::RX_FRAME | event::H2S_WAKE,
    "notifying streams about SFCTL increase",
);
pub(crate) const SENT_PING: Site = Site::user(
    "src/mux_h2.c:5095",
    event::H2C_WAKE,
    "sent ping",
);
pub(crate) const DEMUX_BUFFER_FULL: Site = Site::state(
    "src/mux_h2.c:5199",
    event::H2C_RECV | event::H2C_BLK,
    "demux buffer full",
);
pub(crate) const MORE_DATA_TO_SEND_SUBSCRIBING: Site = Site::state(
    "src/mux_h2.c:5343",
    event::H2C_SEND,
    "more data to send, subscribing",
);
pub(crate) const PROXY_STOPPED_SENDING_GOAWAY: Site = Site::state(
    "src/mux_h2.c:5543",
    event::H2C_WAKE | event::TX_FRAME,
    "proxy stopped, sending GOAWAY",
);
pub(crate) const EXPIRED_ON_IDLE_PING: Site = Site::state(
    "src/mux_h2.c:5720",
    event::H2C_WAKE,
    "expired on idle ping",
);
pub(crate) const STREAM_WANTS_TO_KILL_THE_CONNECTION: Site = Site::state(
    "src/mux_h2.c:6156",
    event::STRM_SHUT,
    "stream wants to kill the connection",
);
pub(crate) const SHUTR_USING_OPPOSITE_ENDP_CODE: Site = Site::state(
    "src/mux_h2.c:6161",
    event::STRM_SHUT,
    "shutr using opposite endp code",
);
pub(crate) const NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT: Site = Site::state(
    "src/mux_h2.c:6169",
    event::STRM_SHUT,
    "no headers sent yet, trying a retryable abort",
);
pub(crate) const STREAM_WANTS_TO_KILL_THE_CONNECTION_6245: Site = Site::state(
    "src/mux_h2.c:6245",
    event::STRM_SHUT,
    "stream wants to kill the connection",
);
pub(crate) const SHUTW_USING_OPPOSITE_ENDP_CODE: Site = Site::state(
    "src/mux_h2.c:6250",
    event::STRM_SHUT,
    "shutw using opposite endp code",
);
pub(crate) const SHUTW_BEFORE_END_OF_DATA_SENDING_CANCEL: Site = Site::state(
    "src/mux_h2.c:6257",
    event::STRM_SHUT,
    "shutw before end of data, sending CANCEL",
);
pub(crate) const NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT_6265: Site = Site::state(
    "src/mux_h2.c:6265",
    event::STRM_SHUT,
    "no headers sent yet, trying a retryable abort",
);
pub(crate) const EH_MISSING_EXPECTING_CONTINUATION_FRAME: Site = Site::state(
    "src/mux_h2.c:6458",
    event::RX_FRAME | event::RX_FHDR | event::RX_HDR,
    "EH missing, expecting continuation frame",
);
pub(crate) const NOT_A_CONTINUATION_FRAME: Site = Site::state(
    "src/mux_h2.c:6470",
    event::RX_FRAME | event::RX_FHDR | event::RX_HDR | event::RX_CONT | event::H2C_ERR | event::PROTO_ERR,
    "not a CONTINUATION frame",
);
pub(crate) const CONTINUATION_ON_DIFFERENT_STREAM_ID: Site = Site::state(
    "src/mux_h2.c:6479",
    event::RX_FRAME | event::RX_FHDR | event::RX_HDR | event::RX_CONT | event::H2C_ERR | event::PROTO_ERR,
    "CONTINUATION on different stream ID",
);
pub(crate) const TOO_LARGE_CONTINUATION_FRAME: Site = Site::state(
    "src/mux_h2.c:6488",
    event::RX_FRAME | event::RX_FHDR | event::RX_HDR | event::RX_CONT | event::H2C_ERR | event::PROTO_ERR,
    "too large CONTINUATION frame",
);
pub(crate) const WAITING_FOR_NEXT_CONTINUATION_FRAME: Site = Site::state(
    "src/mux_h2.c:6509",
    event::RX_FRAME | event::RX_FHDR | event::RX_CONT | event::RX_HDR,
    "waiting for next continuation frame",
);
pub(crate) const TOO_SHORT_PRIORITY_FRAME: Site = Site::state(
    "src/mux_h2.c:6534",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "too short PRIORITY frame",
);
pub(crate) const PRIORITY_FRAME_REFERENCING_ITSELF: Site = Site::state(
    "src/mux_h2.c:6542",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "PRIORITY frame referencing itself",
);
pub(crate) const WAITING_FOR_H2C_RXBUF_ALLOCATION: Site = Site::state(
    "src/mux_h2.c:6553",
    event::RX_FRAME | event::RX_HDR | event::H2C_BLK,
    "waiting for h2c rxbuf allocation",
);
pub(crate) const WAITING_FOR_ROOM_IN_H2C_RXBUF: Site = Site::state(
    "src/mux_h2.c:6565",
    event::RX_FRAME | event::RX_HDR | event::H2C_BLK,
    "waiting for room in h2c rxbuf",
);
pub(crate) const FAILED_TO_DECOMPRESS_HPACK: Site = Site::state(
    "src/mux_h2.c:6597",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "failed to decompress HPACK",
);
pub(crate) const DECOMPRESSED_HEADERS_TOO_LARGE_OR_INVALID: Site = Site::state(
    "src/mux_h2.c:6644",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR | event::PROTO_ERR,
    "decompressed headers too large or invalid",
);
pub(crate) const INVALID_INTERIM_RESPONSE_WITH_ES_FLAG: Site = Site::state(
    "src/mux_h2.c:6679",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "invalid interim response with ES flag",
);
pub(crate) const ES_ON_HEADERS_BEFORE_END_OF_CONTENT_LENGTH: Site = Site::state(
    "src/mux_h2.c:6688",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "ES on HEADERS before end of content-length",
);
pub(crate) const GLITCH_LIMIT_REACHED_ON_CONTINUATION_FRAME: Site = Site::state(
    "src/mux_h2.c:6732",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "glitch limit reached on CONTINUATION frame",
);
pub(crate) const RCVD_TRAILERS_ON_A_TUNNELED_STREAM: Site = Site::state(
    "src/mux_h2.c:6763",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR | event::PROTO_ERR,
    "rcvd trailers on a tunneled stream",
);
pub(crate) const MISSING_EH_ON_TRAILERS_FRAME: Site = Site::state(
    "src/mux_h2.c:6771",
    event::RX_FRAME | event::RX_HDR | event::H2C_ERR | event::PROTO_ERR,
    "missing EH on trailers frame",
);
pub(crate) const INVALID_CHARACTER_IN_TRAILER_NAME: Site = Site::state(
    "src/mux_h2.c:6783",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR,
    "invalid character in trailer name",
);
pub(crate) const INVALID_CHARACTER_IN_TRAILER_VALUE: Site = Site::state(
    "src/mux_h2.c:6787",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR,
    "invalid character in trailer value",
);
pub(crate) const PSEUDO_HEADER_FIELD_IN_TRAILERS: Site = Site::state(
    "src/mux_h2.c:6791",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR,
    "pseudo-header field in trailers",
);
pub(crate) const FORBIDDEN_TRAILER_NAME: Site = Site::state(
    "src/mux_h2.c:6795",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR,
    "forbidden trailer name",
);
pub(crate) const FAILED_TO_APPEND_HTX_TRAILERS_INTO_RXBUF: Site = Site::state(
    "src/mux_h2.c:6799",
    event::RX_FRAME | event::RX_HDR | event::H2S_ERR,
    "failed to append HTX trailers into rxbuf",
);
pub(crate) const WAITING_FOR_AN_H2S_RXBUF_SLOT: Site = Site::state(
    "src/mux_h2.c:6838",
    event::RX_FRAME | event::RX_DATA | event::H2S_BLK,
    "waiting for an h2s rxbuf slot",
);
pub(crate) const WAITING_FOR_AN_H2S_RXBUF: Site = Site::state(
    "src/mux_h2.c:6847",
    event::RX_FRAME | event::RX_DATA | event::H2S_BLK,
    "waiting for an h2s rxbuf",
);
pub(crate) const H2S_RXBUF_IS_FULL: Site = Site::state(
    "src/mux_h2.c:6869",
    event::RX_FRAME | event::RX_DATA | event::H2S_BLK,
    "h2s rxbuf is full",
);
pub(crate) const H2S_RXBUF_IS_FULL_6906: Site = Site::state(
    "src/mux_h2.c:6906",
    event::RX_FRAME | event::RX_DATA | event::H2S_BLK,
    "h2s rxbuf is full",
);
pub(crate) const TOO_MANY_HEADERS: Site = Site::error(
    "src/mux_h2.c:7010",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "too many headers",
);
pub(crate) const WILL_NOT_ENCODE_AN_INVALID_STATUS_CODE: Site = Site::error(
    "src/mux_h2.c:7027",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "will not encode an invalid status code",
);
pub(crate) const WILL_NOT_ENCODE_AN_INVALID_STATUS_CODE_7038: Site = Site::error(
    "src/mux_h2.c:7038",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "will not encode an invalid status code",
);
pub(crate) const UPGRADE_NOT_PERFORMED_BY_THE_SERVER_REJECT_THE_2XX_RESPONSE_TO_EXTENDED_CONNECT: Site = Site::error(
    "src/mux_h2.c:7045",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "upgrade not performed by the server, reject the 2xx response to Extended CONNECT",
);
pub(crate) const WILL_NOT_ENCODE_UNEXPECTED_HTX_BLOCK: Site = Site::error(
    "src/mux_h2.c:7055",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "will not encode unexpected htx block",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER: Site = Site::state(
    "src/mux_h2.c:7071",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const SENT_RESPONSE: Site = Site::user(
    "src/mux_h2.c:7168",
    event::TX_FRAME | event::TX_HDR,
    "sent H2 response ",
);
pub(crate) const SETTING_ES_ON_HEADERS_FRAME: Site = Site::proto(
    "src/mux_h2.c:7219",
    event::TX_FRAME | event::TX_HDR,
    "setting ES on HEADERS frame",
);
pub(crate) const HEADERS_TOO_LARGE_TO_FIT_IN_AN_EMPTY_BUFFER: Site = Site::error(
    "src/mux_h2.c:7235",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "headers too large to fit in an empty buffer",
);
pub(crate) const MUX_BUFFER_FULL: Site = Site::state(
    "src/mux_h2.c:7243",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "mux buffer full",
);
pub(crate) const TOO_MANY_HEADERS_7293: Site = Site::error(
    "src/mux_h2.c:7293",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "too many headers",
);
pub(crate) const CANNOT_CONVERT_UPGRADE_FOR_REQUEST_WITH_PAYLOAD: Site = Site::state(
    "src/mux_h2.c:7319",
    event::TX_FRAME | event::TX_HDR,
    "cannot convert upgrade for request with payload",
);
pub(crate) const CANNOT_CONVERT_UPGRADE_FOR_NON_GET_REQUEST: Site = Site::state(
    "src/mux_h2.c:7328",
    event::TX_FRAME | event::TX_HDR,
    "cannot convert upgrade for non-GET request",
);
pub(crate) const REJECT_UPGRADE_BECAUSE_OF_NO_RFC8441_SUPPORT: Site = Site::state(
    "src/mux_h2.c:7336",
    event::TX_FRAME | event::TX_HDR,
    "reject upgrade because of no RFC8441 support",
);
pub(crate) const CONVERT_UPGRADE_TO_EXTENDED_CONNECT_METHOD: Site = Site::state(
    "src/mux_h2.c:7340",
    event::TX_FRAME | event::TX_HDR,
    "convert upgrade to extended connect method",
);
pub(crate) const NO_URI_IN_HTX_REQUEST: Site = Site::error(
    "src/mux_h2.c:7379",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "no URI in HTX request",
);
pub(crate) const WILL_NOT_ENCODE_UNEXPECTED_HTX_BLOCK_7384: Site = Site::error(
    "src/mux_h2.c:7384",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "will not encode unexpected htx block",
);
pub(crate) const TOO_MANY_HEADERS_7398: Site = Site::error(
    "src/mux_h2.c:7398",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "too many headers",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_7415: Site = Site::state(
    "src/mux_h2.c:7415",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const SENT_REQUEST: Site = Site::user(
    "src/mux_h2.c:7655",
    event::TX_FRAME | event::TX_HDR,
    "sent H2 request  ",
);
pub(crate) const SETTING_ES_ON_HEADERS_FRAME_7702: Site = Site::proto(
    "src/mux_h2.c:7702",
    event::TX_FRAME | event::TX_HDR,
    "setting ES on HEADERS frame",
);
pub(crate) const HEADERS_TOO_LARGE_TO_FIT_IN_AN_EMPTY_BUFFER_7715: Site = Site::error(
    "src/mux_h2.c:7715",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "headers too large to fit in an empty buffer",
);
pub(crate) const MUX_BUFFER_FULL_7723: Site = Site::state(
    "src/mux_h2.c:7723",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "mux buffer full",
);
pub(crate) const REQUEST_DATA_FRAME_BLOCKED_WAITING_FOR_TUNNEL_ESTABLISHMENT: Site = Site::state(
    "src/mux_h2.c:7770",
    event::TX_FRAME | event::TX_DATA,
    "Request DATA frame blocked waiting for tunnel establishment",
);
pub(crate) const REQUEST_DATA_FRAME_BLOCKED_WAITING_END_OF_ABORTED_TUNNEL: Site = Site::state(
    "src/mux_h2.c:7780",
    event::TX_FRAME | event::TX_DATA,
    "Request DATA frame blocked waiting end of aborted tunnel",
);
pub(crate) const REQUEST_DATA_FRAME_FOR_ABORTED_TUNNEL_7784: Site = Site::error(
    "src/mux_h2.c:7784",
    event::TX_FRAME | event::TX_DATA,
    "Request DATA frame for aborted tunnel",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_7805: Site = Site::state(
    "src/mux_h2.c:7805",
    event::TX_FRAME | event::TX_DATA | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_7812: Site = Site::state(
    "src/mux_h2.c:7812",
    event::TX_FRAME | event::TX_DATA | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const SMALL_DATA_PRESENT_IN_OUTPUT_BUFFER_APPENDING: Site = Site::state(
    "src/mux_h2.c:7848",
    event::TX_FRAME | event::TX_DATA,
    "small data present in output buffer, appending",
);
pub(crate) const TOO_LARGE_DATA_PRESENT_IN_OUTPUT_BUFFER_WAITING_FOR_EMPTINESS: Site = Site::state(
    "src/mux_h2.c:7857",
    event::TX_FRAME | event::TX_DATA,
    "too large data present in output buffer, waiting for emptiness",
);
pub(crate) const SENT_DATA_FRAME_ZERO_COPY: Site = Site::proto(
    "src/mux_h2.c:7893",
    event::TX_FRAME | event::TX_DATA,
    "sent H2 DATA frame (zero-copy)",
);
pub(crate) const OUTPUT_BUFFER_FULL: Site = Site::state(
    "src/mux_h2.c:7913",
    event::TX_FRAME | event::TX_DATA,
    "output buffer full",
);
pub(crate) const STREAM_WINDOW_0_FLOW_CONTROLLED: Site = Site::state(
    "src/mux_h2.c:7939",
    event::TX_FRAME | event::TX_DATA | event::H2S_FCTL,
    "stream window <=0, flow-controlled",
);
pub(crate) const OUTPUT_BUFFER_FULL_7970: Site = Site::state(
    "src/mux_h2.c:7970",
    event::TX_FRAME | event::TX_DATA,
    "output buffer full",
);
pub(crate) const CONNECTION_WINDOW_0_STREAM_FLOW_CONTROLLED: Site = Site::state(
    "src/mux_h2.c:7977",
    event::TX_FRAME | event::TX_DATA | event::H2C_FCTL,
    "connection window <=0, stream flow-controlled",
);
pub(crate) const ES_FLAG_SET_ON_OUTGOING_FRAME: Site = Site::proto(
    "src/mux_h2.c:8027",
    event::TX_FRAME | event::TX_DATA | event::TX_EOI,
    "ES flag set on outgoing frame",
);
pub(crate) const TOO_MANY_HEADERS_8159: Site = Site::error(
    "src/mux_h2.c:8159",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "too many headers",
);
pub(crate) const WILL_NOT_ENCODE_UNEXPECTED_HTX_BLOCK_8168: Site = Site::error(
    "src/mux_h2.c:8168",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "will not encode unexpected htx block",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_8181: Site = Site::state(
    "src/mux_h2.c:8181",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const SENT_TRAILERS_HEADERS_FRAME: Site = Site::proto(
    "src/mux_h2.c:8272",
    event::TX_FRAME | event::TX_HDR | event::TX_EOI,
    "sent H2 trailers HEADERS frame",
);
pub(crate) const HEADERS_TOO_LARGE_TO_FIT_IN_AN_EMPTY_BUFFER_8309: Site = Site::error(
    "src/mux_h2.c:8309",
    event::TX_FRAME | event::TX_HDR | event::H2S_ERR,
    "headers too large to fit in an empty buffer",
);
pub(crate) const MUX_BUFFER_FULL_8317: Site = Site::state(
    "src/mux_h2.c:8317",
    event::TX_FRAME | event::TX_HDR | event::H2S_BLK,
    "mux buffer full",
);
pub(crate) const STREAM_WINDOW_0_FLOW_CONTROLLED_8798: Site = Site::state(
    "src/mux_h2.c:8798",
    event::H2S_SEND | event::H2S_FCTL,
    "stream window <=0, flow-controlled",
);
pub(crate) const CONNECTION_WINDOW_0_STREAM_FLOW_CONTROLLED_8804: Site = Site::state(
    "src/mux_h2.c:8804",
    event::H2S_SEND | event::H2C_FCTL,
    "connection window <=0, stream flow-controlled",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_8827: Site = Site::state(
    "src/mux_h2.c:8827",
    event::TX_FRAME | event::TX_DATA | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const WAITING_FOR_ROOM_IN_OUTPUT_BUFFER_8835: Site = Site::state(
    "src/mux_h2.c:8835",
    event::H2S_SEND | event::H2S_BLK,
    "waiting for room in output buffer",
);
pub(crate) const TOO_LARGE_DATA_PRESENT_IN_OUTPUT_BUFFER_WAITING_FOR_EMPTINESS_8845: Site = Site::state(
    "src/mux_h2.c:8845",
    event::H2S_SEND | event::H2S_BLK,
    "too large data present in output buffer, waiting for emptiness",
);
pub(crate) const OUTPUT_BUFFER_FULL_8861: Site = Site::state(
    "src/mux_h2.c:8861",
    event::H2S_SEND | event::H2S_BLK,
    "output buffer full",
);
pub(crate) const ES_FLAG_SET_ON_OUTGOING_FRAME_8957: Site = Site::proto(
    "src/mux_h2.c:8957",
    event::TX_FRAME | event::TX_DATA | event::TX_EOI,
    "ES flag set on outgoing frame",
);

pub(crate) const IN_INIT: Site = Site::devel(
    "src/mux_h2.c:1449",
    "h2_init",
    event::H2C_NEW,
    "entering",
);
pub(crate) const OUT_INIT: Site = Site::devel(
    "src/mux_h2.c:1624",
    "h2_init",
    event::H2C_NEW,
    "leaving",
);
pub(crate) const IN_CLOSE: Site = Site::devel(
    "src/mux_h2.c:2091",
    "h2s_close",
    event::H2S_END,
    "entering",
);
pub(crate) const OUT_CLOSE: Site = Site::devel(
    "src/mux_h2.c:2103",
    "h2s_close",
    event::H2S_END,
    "leaving",
);
pub(crate) const IN_NEW: Site = Site::devel(
    "src/mux_h2.c:2204",
    "h2s_new",
    event::H2S_NEW,
    "entering",
);
pub(crate) const OUT_NEW: Site = Site::devel(
    "src/mux_h2.c:2257",
    "h2s_new",
    event::H2S_NEW,
    "leaving",
);
pub(crate) const IN_FRT_STREAM_NEW: Site = Site::devel(
    "src/mux_h2.c:2275",
    "h2c_frt_stream_new",
    event::H2S_NEW,
    "entering",
);
pub(crate) const OUT_FRT_STREAM_NEW: Site = Site::devel(
    "src/mux_h2.c:2341",
    "h2c_frt_stream_new",
    event::H2S_NEW,
    "leaving",
);
pub(crate) const IN_SEND_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:2423",
    "h2c_send_settings",
    event::TX_FRAME | event::TX_SETTINGS,
    "entering",
);
pub(crate) const OUT_SEND_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:2514",
    "h2c_send_settings",
    event::TX_FRAME | event::TX_SETTINGS,
    "leaving",
);
pub(crate) const IN_RECV_PREFACE: Site = Site::devel(
    "src/mux_h2.c:2527",
    "h2c_frt_recv_preface",
    event::RX_FRAME | event::RX_PREFACE,
    "entering",
);
pub(crate) const OUT_RECV_PREFACE: Site = Site::devel(
    "src/mux_h2.c:2550",
    "h2c_frt_recv_preface",
    event::RX_FRAME | event::RX_PREFACE,
    "leaving",
);
pub(crate) const IN_RST_SEND: Site = Site::devel(
    "src/mux_h2.c:2787",
    "h2c_send_rst_stream",
    event::TX_FRAME | event::TX_RST,
    "entering",
);
pub(crate) const OUT_RST_SEND: Site = Site::devel(
    "src/mux_h2.c:2855",
    "h2c_send_rst_stream",
    event::TX_FRAME | event::TX_RST,
    "leaving",
);
pub(crate) const IN_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:3024",
    "h2c_handle_settings",
    event::RX_FRAME | event::RX_SETTINGS,
    "entering",
);
pub(crate) const OUT_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:3111",
    "h2c_handle_settings",
    event::RX_FRAME | event::RX_SETTINGS,
    "leaving",
);
pub(crate) const IN_ACK_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:3131",
    "h2c_ack_settings",
    event::TX_FRAME | event::TX_SETTINGS,
    "entering",
);
pub(crate) const OUT_ACK_SETTINGS: Site = Site::devel(
    "src/mux_h2.c:3160",
    "h2c_ack_settings",
    event::TX_FRAME | event::TX_SETTINGS,
    "leaving",
);
pub(crate) const IN_WINDOW_UPDATE: Site = Site::devel(
    "src/mux_h2.c:3201",
    "h2c_send_window_update",
    event::TX_FRAME | event::TX_WU,
    "entering",
);
pub(crate) const OUT_WINDOW_UPDATE: Site = Site::devel(
    "src/mux_h2.c:3230",
    "h2c_send_window_update",
    event::TX_FRAME | event::TX_WU,
    "leaving",
);
pub(crate) const IN_CONN_WU: Site = Site::devel(
    "src/mux_h2.c:3242",
    "h2c_send_conn_wu",
    event::TX_FRAME | event::TX_WU,
    "entering",
);
pub(crate) const OUT_CONN_WU: Site = Site::devel(
    "src/mux_h2.c:3261",
    "h2c_send_conn_wu",
    event::TX_FRAME | event::TX_WU,
    "leaving",
);
pub(crate) const IN_STRM_WU: Site = Site::devel(
    "src/mux_h2.c:3383",
    "h2c_send_strm_wu",
    event::TX_FRAME | event::TX_WU,
    "entering",
);
pub(crate) const OUT_STRM_WU: Site = Site::devel(
    "src/mux_h2.c:3397",
    "h2c_send_strm_wu",
    event::TX_FRAME | event::TX_WU,
    "leaving",
);
pub(crate) const IN_WU: Site = Site::devel(
    "src/mux_h2.c:3474",
    "h2c_handle_window_update",
    event::RX_FRAME | event::RX_WU,
    "entering",
);
pub(crate) const OUT_WU: Site = Site::devel(
    "src/mux_h2.c:3544",
    "h2c_handle_window_update",
    event::RX_FRAME | event::RX_WU,
    "leaving",
);
pub(crate) const IN_GOAWAY: Site = Site::devel(
    "src/mux_h2.c:3569",
    "h2c_handle_goaway",
    event::RX_FRAME | event::RX_GOAWAY,
    "entering",
);
pub(crate) const OUT_GOAWAY: Site = Site::devel(
    "src/mux_h2.c:3592",
    "h2c_handle_goaway",
    event::RX_FRAME | event::RX_GOAWAY,
    "leaving",
);
pub(crate) const IN_PRIORITY: Site = Site::devel(
    "src/mux_h2.c:3603",
    "h2c_handle_priority",
    event::RX_FRAME | event::RX_PRIO,
    "entering",
);
pub(crate) const OUT_PRIORITY: Site = Site::devel(
    "src/mux_h2.c:3625",
    "h2c_handle_priority",
    event::RX_FRAME | event::RX_PRIO,
    "leaving",
);
pub(crate) const IN_RST: Site = Site::devel(
    "src/mux_h2.c:3638",
    "h2c_handle_rst_stream",
    event::RX_FRAME | event::RX_RST | event::RX_EOI,
    "entering",
);
pub(crate) const OUT_RST: Site = Site::devel(
    "src/mux_h2.c:3684",
    "h2c_handle_rst_stream",
    event::RX_FRAME | event::RX_RST | event::RX_EOI,
    "leaving",
);
pub(crate) const IN_FRT_HEADERS: Site = Site::devel(
    "src/mux_h2.c:3703",
    "h2c_frt_handle_headers",
    event::RX_FRAME | event::RX_HDR,
    "entering",
);
pub(crate) const OUT_FRT_HEADERS: Site = Site::devel(
    "src/mux_h2.c:3919",
    "h2c_frt_handle_headers",
    event::RX_FRAME | event::RX_HDR,
    "leaving",
);
pub(crate) const IN_BCK_HEADERS: Site = Site::devel(
    "src/mux_h2.c:3977",
    "h2c_bck_handle_headers",
    event::RX_FRAME | event::RX_HDR,
    "entering",
);
pub(crate) const OUT_BCK_HEADERS: Site = Site::devel(
    "src/mux_h2.c:4085",
    "h2c_bck_handle_headers",
    event::RX_FRAME | event::RX_HDR,
    "leaving",
);
pub(crate) const IN_DEC_HDRS: Site = Site::devel(
    "src/mux_h2.c:6441",
    "h2c_dec_hdrs",
    event::RX_FRAME | event::RX_HDR,
    "entering",
);
pub(crate) const OUT_DEC_HDRS: Site = Site::devel(
    "src/mux_h2.c:6722",
    "h2c_dec_hdrs",
    event::RX_FRAME | event::RX_HDR,
    "leaving",
);
pub(crate) const IN_DATA: Site = Site::devel(
    "src/mux_h2.c:4111",
    "h2c_handle_data",
    event::RX_FRAME | event::RX_DATA,
    "entering",
);
pub(crate) const OUT_DATA: Site = Site::devel(
    "src/mux_h2.c:4226",
    "h2c_handle_data",
    event::RX_FRAME | event::RX_DATA,
    "leaving",
);
pub(crate) const IN_TRANSFER: Site = Site::devel(
    "src/mux_h2.c:6827",
    "h2_frt_transfer_data",
    event::RX_FRAME | event::RX_DATA,
    "entering",
);
pub(crate) const OUT_TRANSFER: Site = Site::devel(
    "src/mux_h2.c:6964",
    "h2_frt_transfer_data",
    event::RX_FRAME | event::RX_DATA,
    "leaving",
);
pub(crate) const IN_CHECK: Site = Site::devel(
    "src/mux_h2.c:4251",
    "h2_frame_check_vs_state",
    event::RX_FRAME | event::RX_FHDR,
    "entering",
);
pub(crate) const OUT_CHECK: Site = Site::devel(
    "src/mux_h2.c:4390",
    "h2_frame_check_vs_state",
    event::RX_FRAME | event::RX_FHDR,
    "leaving",
);
pub(crate) const IN_DEMUX: Site = Site::devel(
    "src/mux_h2.c:4515",
    "h2_process_demux",
    event::H2C_WAKE,
    "entering",
);
pub(crate) const OUT_DEMUX: Site = Site::devel(
    "src/mux_h2.c:4986",
    "h2_process_demux",
    event::H2C_WAKE,
    "leaving",
);
pub(crate) const NO_MORE_RX_DATA: Site = Site::devel(
    "src/mux_h2.c:4619",
    "h2_process_demux",
    event::RX_FRAME,
    "no more Rx data",
);
pub(crate) const SKIPPING_PAYLOAD: Site = Site::devel(
    "src/mux_h2.c:4902",
    "h2_process_demux",
    event::RX_FRAME,
    "skipping remaining frame payload",
);
pub(crate) const IN_H2C_ERROR: Site = Site::devel(
    "src/mux_h2.c:1783",
    "h2c_error",
    event::H2C_ERR,
    "in",
);
pub(crate) const IN_H2S_ERROR: Site = Site::devel(
    "src/mux_h2.c:1796",
    "h2s_error",
    event::H2S_ERR,
    "in",
);
const RECEIVED_RST_STREAM: Site = Site {
    function: Some("h2c_handle_rst_stream"),
    ..Site::state("src/mux_h2.c:3648", u64::MAX, "")
};

/// The line of a frame of type `ft` which is about to be taken.
pub(crate) fn receiving(ft: u8) -> Option<&'static Site> {
    use hap_http::h2::frame_type as ft_;
    Some(match ft {
        ft_::SETTINGS => &RECEIVING_SETTINGS_FRAME,
        ft_::PING => &RECEIVING_PING_FRAME,
        ft_::WINDOW_UPDATE => &RECEIVING_WINDOW_UPDATE_FRAME,
        ft_::HEADERS => &RECEIVING_HEADERS_FRAME,
        ft_::DATA => &RECEIVING_DATA_FRAME,
        ft_::PRIORITY => &RECEIVING_PRIORITY_FRAME,
        ft_::RST_STREAM => &RECEIVING_RST_STREAM_FRAME,
        ft_::GOAWAY => &RECEIVING_GOAWAY_FRAME,
        ft_::CONTINUATION => return None,
        _ => &RECEIVING_IGNORED_FRAME,
    })
}

/// What the functions which take a frame of type `ft` say as they are
/// entered.
pub(crate) fn entering(ft: u8, back: bool) -> &'static [&'static Site] {
    use hap_http::h2::frame_type as ft_;
    match ft {
        ft_::SETTINGS => &[&IN_SETTINGS],
        ft_::WINDOW_UPDATE => &[&IN_WU],
        ft_::PRIORITY => &[&IN_PRIORITY],
        ft_::RST_STREAM => &[&IN_RST],
        ft_::GOAWAY => &[&IN_GOAWAY],
        ft_::HEADERS if back => &[&IN_BCK_HEADERS, &IN_DEC_HDRS],
        ft_::HEADERS => &[&IN_FRT_HEADERS, &IN_DEC_HDRS],
        ft_::DATA => &[&IN_DATA, &IN_TRANSFER],
        _ => &[],
    }
}

impl Conn {
    #[inline]
    fn tracing(&self) -> Option<&Tracing> {
        self.tracing
            .as_ref()
            .filter(|t| t.shared.logs.trace.on(SOURCE))
    }

    /// Writes the line of `site`, of the stream `sid` if it is about one.
    #[inline]
    pub(crate) fn trace(&self, site: &'static Site, sid: Option<u32>) {
        if let Some(t) = self.tracing() {
            emit(t, self, site, sid, None);
        }
    }

    /// [`Self::trace`] of a line which shows the start line of `head`.
    #[inline]
    pub(crate) fn trace_head(&self, site: &'static Site, sid: Option<u32>, head: Option<&Block>) {
        if let Some(t) = self.tracing() {
            emit(t, self, site, sid, head);
        }
    }

    #[inline]
    pub(crate) fn trace_reset(&self, sid: u32, code: u32) {
        if let Some(t) = self.tracing() {
            reset_line(t, self, sid, code);
        }
    }

    /// Whether anything more than the call of [`Self::trace`] is to be worked
    /// out.
    #[inline]
    pub(crate) fn traced(&self) -> bool {
        self.tracing().is_some()
    }
}
