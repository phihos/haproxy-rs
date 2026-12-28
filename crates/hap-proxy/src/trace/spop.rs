//! The source `spop`: what the connections to the agents say of their frames
//! and streams, with the states of both from the verbosity `minimal` on.
//! C: mux_spop.c: spop_trace

use std::io::Write;
use std::sync::Arc;

use super::{Context, Place, level, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::SPOP;

/// `SPOP_VERB_MINIMAL`
const MINIMAL: usize = 2;

/// Whose connection it is.
#[derive(Clone)]
pub(crate) struct Tracing {
    pub shared: Arc<Shared>,
    /// The backend, by its index.
    pub proxy: usize,
    /// What tells the connection apart.
    pub connection: usize,
}

/// The connection and, where the line is about one, the stream.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seen {
    /// The state of the connection (`spop_conn_st_to_str`).
    pub state: &'static str,
    /// The id of the stream and its state (`spop_strm_st_to_str`).
    pub stream: Option<(u64, &'static str)>,
    /// What C shows as `VAL` at the levels above `state`.
    pub value: Option<usize>,
}

/// One `TRACE()` of `mux_spop.c`.
#[derive(Debug)]
pub(crate) struct Site {
    level: usize,
    events: u64,
    at: &'static str,
    message: &'static str,
}

impl Site {
    const fn at(level: usize, at: &'static str, events: u64, message: &'static str) -> Site {
        Site {
            level,
            events,
            at,
            message,
        }
    }

    const fn error(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::ERROR, at, events, message)
    }

    const fn proto(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::PROTO, at, events, message)
    }

    const fn state(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::STATE, at, events, message)
    }
}

/// Its events, numbered as the source lists them.
mod event {
    pub const SPOP_CONN_SEND: u64 = 1 << 2;
    pub const SPOP_CONN_ERR: u64 = 1 << 6;
    pub const RX_FHDR: u64 = 1 << 7;
    pub const RX_FRAME: u64 = 1 << 8;
    pub const RX_EOI: u64 = 1 << 9;
    pub const RX_HELLO: u64 = 1 << 10;
    pub const RX_ACK: u64 = 1 << 11;
    pub const RX_DISCO: u64 = 1 << 12;
    pub const TX_FRAME: u64 = 1 << 13;
    pub const TX_EOI: u64 = 1 << 14;
    pub const TX_HELLO: u64 = 1 << 15;
    pub const TX_NOTIFY: u64 = 1 << 16;
    pub const TX_DISCO: u64 = 1 << 17;
    pub const SPOP_STRM_BLK: u64 = 1 << 19;
    pub const SPOP_STRM_END: u64 = 1 << 20;
    pub const SPOP_STRM_ERR: u64 = 1 << 21;
    pub const STRM_WAKE: u64 = 1 << 26;
}

pub(crate) const SWITCHING_TO_ERROR: Site = Site::state(
    "src/mux_spop.c:948",
    event::SPOP_STRM_ERR,
    "switching to ERROR",
);
pub(crate) const SWITCHING_TO_CLOSED: Site = Site::state(
    "src/mux_spop.c:1133",
    event::SPOP_STRM_END,
    "switching to CLOSED",
);
pub(crate) const SWITCHING_TO_HREM: Site = Site::state(
    "src/mux_spop.c:1300",
    event::STRM_WAKE | event::SPOP_STRM_END,
    "switching to HREM",
);
pub(crate) const SWITCHING_TO_ERROR_1316: Site = Site::state(
    "src/mux_spop.c:1316",
    event::STRM_WAKE | event::SPOP_STRM_END,
    "switching to ERROR",
);
pub(crate) const HAPROXY_HELLO_FRAME_XFERRED: Site = Site::proto(
    "src/mux_spop.c:1466",
    event::TX_FRAME | event::TX_HELLO,
    "SPOP HAPROXY HELLO frame xferred",
);
pub(crate) const HAPROXY_DISCONNECT_FRAME_XFERRED: Site = Site::proto(
    "src/mux_spop.c:1566",
    event::TX_FRAME | event::TX_DISCO,
    "SPOP HAPROXY DISCONNECT frame xferred",
);
pub(crate) const AGENT_HELLO_FRAME_RCVD: Site = Site::proto(
    "src/mux_spop.c:1796",
    event::RX_FRAME | event::RX_HELLO,
    "SPOP AGENT HELLO frame rcvd",
);
pub(crate) const AGENT_DISCONNECT_FRAME_RCVD: Site = Site::proto(
    "src/mux_spop.c:1901",
    event::RX_FRAME | event::RX_DISCO,
    "SPOP AGENT DISCONNECT frame rcvd",
);
pub(crate) const AGENT_ACK_FRAME_RCVD: Site = Site::proto(
    "src/mux_spop.c:1990",
    event::RX_FRAME | event::RX_ACK,
    "SPOP AGENT ACK frame rcvd",
);
pub(crate) const RECEIVING_AGENT_HELLO_DISCONNECT_FRAME_HEADER: Site = Site::state(
    "src/mux_spop.c:2072",
    event::RX_FRAME | event::RX_FHDR,
    "receiving AGENT HELLO/DISCONNECT frame header",
);
pub(crate) const UNEXPECTED_FRAME_TYPE_AGENT_HELLO_EXPECTED: Site = Site::error(
    "src/mux_spop.c:2082",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "unexpected frame type (AGENT HELLO expected)",
);
pub(crate) const SWITCHING_TO_CLOSED_2083: Site = Site::state(
    "src/mux_spop.c:2083",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const UNEXPECTED_FRAME_META_DATA: Site = Site::error(
    "src/mux_spop.c:2089",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "unexpected frame meta-data",
);
pub(crate) const SWITCHING_TO_CLOSED_2090: Site = Site::state(
    "src/mux_spop.c:2090",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const INVALID_AGENT_HELLO_FRAME_LENGTH: Site = Site::error(
    "src/mux_spop.c:2097",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "invalid AGENT HELLO frame length",
);
pub(crate) const SWITCHING_TO_CLOSED_2098: Site = Site::state(
    "src/mux_spop.c:2098",
    event::RX_FRAME | event::RX_FHDR | event::RX_HELLO | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const END_OF_CONNECTION_REPORTED: Site = Site::state(
    "src/mux_spop.c:2117",
    event::RX_FRAME | event::RX_EOI,
    "end of connection reported",
);
pub(crate) const RECEIVING_FRAME_HEADER: Site = Site::proto(
    "src/mux_spop.c:2122",
    event::RX_FRAME | event::RX_FHDR,
    "receiving SPOP frame header",
);
pub(crate) const INVALID_FRAME_LENGTH: Site = Site::error(
    "src/mux_spop.c:2130",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame length",
);
pub(crate) const SWITCHING_TO_ERROR_2131: Site = Site::state(
    "src/mux_spop.c:2131",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to ERROR",
);
pub(crate) const FRAME_HEADER_RCVD: Site = Site::state(
    "src/mux_spop.c:2141",
    event::RX_FRAME | event::RX_FHDR,
    "SPOP frame header rcvd",
);
pub(crate) const FRAME_FRAGMENTATION_NOT_SUPPORTED: Site = Site::error(
    "src/mux_spop.c:2146",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "frame fragmentation not supported",
);
pub(crate) const SWITCHING_TO_ERROR_2147: Site = Site::state(
    "src/mux_spop.c:2147",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to ERROR",
);
pub(crate) const INVALID_FRAME_ACK_DSI_0: Site = Site::error(
    "src/mux_spop.c:2152",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame (ACK && dsi == 0)",
);
pub(crate) const SWITCHING_TO_ERROR_2153: Site = Site::state(
    "src/mux_spop.c:2153",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to ERROR",
);
pub(crate) const INVALID_FRAME_DSI_0_DFI_0: Site = Site::error(
    "src/mux_spop.c:2158",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame (dsi != 0 && dfi == 0)",
);
pub(crate) const SWITCHING_TO_ERROR_2159: Site = Site::state(
    "src/mux_spop.c:2159",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to ERROR",
);
pub(crate) const INVALID_FRAME_DSI_MAX_ID: Site = Site::error(
    "src/mux_spop.c:2182",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame (dsi > max_id)",
);
pub(crate) const SWITCHING_TO_CLOSED_2183: Site = Site::state(
    "src/mux_spop.c:2183",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const INVALID_FRAME_DSI_0: Site = Site::error(
    "src/mux_spop.c:2194",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame (dsi == 0)",
);
pub(crate) const SWITCHING_TO_CLOSED_2195: Site = Site::state(
    "src/mux_spop.c:2195",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const INVALID_FRAME_DFI_FRAME_ID: Site = Site::error(
    "src/mux_spop.c:2205",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "invalid SPOP frame (dfi > frame-id)",
);
pub(crate) const SWITCHING_TO_CLOSED_2206: Site = Site::state(
    "src/mux_spop.c:2206",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const RECEIVING_IGNORED_FRAME: Site = Site::proto(
    "src/mux_spop.c:2230",
    event::RX_FRAME,
    "receiving SPOP ignored frame",
);
pub(crate) const SENDING_HAPROXY_DISCONNECT_FRAME: Site = Site::proto(
    "src/mux_spop.c:2242",
    event::TX_FRAME | event::TX_DISCO | event::TX_EOI,
    "sending SPOP HAPROXY DISCONNECT frame",
);
pub(crate) const RESET_DSI: Site = Site::state(
    "src/mux_spop.c:2258",
    event::RX_FRAME | event::RX_FHDR,
    "reset dsi",
);
pub(crate) const TRUNCATED_DATA: Site = Site::error(
    "src/mux_spop.c:2273",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "truncated data",
);
pub(crate) const SWITCHING_TO_CLOSED_2274: Site = Site::state(
    "src/mux_spop.c:2274",
    event::RX_FRAME | event::RX_FHDR | event::SPOP_CONN_ERR,
    "switching to CLOSED",
);
pub(crate) const SENDING_HAPROXY_HELLO_FRAAME: Site = Site::proto(
    "src/mux_spop.c:2314",
    event::TX_FRAME,
    "sending SPOP HAPROXY HELLO fraame",
);
pub(crate) const WAITING_FOR_AGENT_HELLO_REPLY: Site = Site::state(
    "src/mux_spop.c:2318",
    event::TX_FRAME | event::RX_FRAME,
    "waiting for SPOP AGENT HELLO reply",
);
pub(crate) const HAPROXY_NOTIFY_FRAME_XFERRED: Site = Site::proto(
    "src/mux_spop.c:3293",
    event::TX_FRAME | event::TX_NOTIFY,
    "SPOP HAPROXY NOTIFY frame xferred",
);
pub(crate) const MBUF_RING_FULL_3312: Site = Site::state(
    "src/mux_spop.c:3312",
    event::TX_FRAME | event::TX_NOTIFY | event::SPOP_STRM_BLK,
    "mbuf ring full",
);
pub(crate) const HAPROXY_NOTIFY_FRAME_TOO_LARGE: Site = Site::error(
    "src/mux_spop.c:3317",
    event::TX_FRAME | event::TX_NOTIFY | event::SPOP_STRM_ERR,
    "SPOP HAPROXY NOTIFY frame too large",
);
pub(crate) const MORE_DATA_TO_SEND_SUBSCRIBING: Site = Site::state(
    "src/mux_spop.c:2516",
    event::SPOP_CONN_SEND,
    "more data to send, subscribing",
);

/// Writes the line of `site`, if the source is on.
#[inline]
pub(crate) fn trace(tracing: Option<&Tracing>, site: &'static Site, seen: Seen) {
    if let Some(t) = tracing
        && t.shared.logs.trace.on(SOURCE)
    {
        emit(t, site, seen);
    }
}

#[cold]
fn emit(t: &Tracing, site: &'static Site, seen: Seen) {
    let place = Place {
        source: SOURCE,
        level: site.level,
        events: site.events,
        at: site.at,
        function: None,
    };
    let stream = seen
        .stream
        .map_or(0, |(id, _)| t.connection.wrapping_add(id as usize));
    let context = Context {
        connection: t.connection,
        backend: t.proxy + 1,
        stream,
        own: stream,
        ..Context::default()
    };
    write(&t.shared, &place, &context, |shown, line| {
        line.extend_from_slice(site.message.as_bytes());
        if shown.verbosity < MINIMAL {
            return;
        }
        if shown.level > level::STATE
            && let Some(value) = seen.value
        {
            let _ = write!(line, " - VAL={value}");
        }
        let _ = write!(
            line,
            " - spop_conn={:#x}({},0x00000000)",
            t.connection, seen.state
        );
        if let Some((id, state)) = seen.stream {
            let _ = write!(line, " spop_strm={stream:#x}({id},{state},0x00000000)");
        }
    });
}
