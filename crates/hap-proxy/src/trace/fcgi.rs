//! The source `fcgi`: what the multiplexer says of its connections, with the
//! response's parser state and, from the verbosity `simple` on, the request or
//! status line.
//! C: mux_fcgi.c: trace_fcgi, fcgi_trace

use std::io::Write;
use std::sync::Arc;

use hap_http::message::Block;

use super::{Context, Place, level, source, write};
use crate::fcgi::{Conn, TraceState};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::FCGI;

/// `FCGI_VERB_MINIMAL`
const MINIMAL: usize = 2;

/// Whose connection it is.
pub(crate) struct Tracing {
    pub shared: Arc<Shared>,
    /// The backend, by its index.
    pub proxy: usize,
}

impl std::fmt::Debug for Tracing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tracing")
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

/// One `TRACE()` of `mux_fcgi.c`.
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

    const fn user(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::USER, at, events, message)
    }

    const fn proto(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::PROTO, at, events, message)
    }

    const fn state(at: &'static str, events: u64, message: &'static str) -> Site {
        Site::at(level::STATE, at, events, message)
    }
}

impl Conn {
    /// Writes the line of `site`, of the request `id` if it is about one.
    #[inline]
    pub(crate) fn trace(&self, site: &'static Site, id: Option<u16>) {
        self.trace_head(site, id, None);
    }

    /// The same with the head C has at hand there.
    #[inline]
    pub(crate) fn trace_head(&self, site: &'static Site, id: Option<u16>, head: Option<&Block>) {
        if let Some(t) = &self.tracing
            && t.shared.logs.trace.on(SOURCE)
        {
            emit(t, self.trace_state(id), site, id, head);
        }
    }

    /// The same, the parser having been at `response` then.
    pub(crate) fn trace_at(
        &self,
        site: &'static Site,
        id: Option<u16>,
        head: Option<&Block>,
        response: &'static str,
    ) {
        if let Some(t) = &self.tracing
            && t.shared.logs.trace.on(SOURCE)
        {
            let seen = TraceState {
                response,
                ..self.trace_state(id)
            };
            emit(t, seen, site, id, head);
        }
    }
}

/// The three words of a start line.
fn quoted(line: &mut Vec<u8>, words: [&[u8]; 3]) {
    line.extend_from_slice(b" - \"");
    line.extend_from_slice(&words.join(&b" "[..]));
    line.push(b'"');
}

#[cold]
fn emit(t: &Tracing, seen: TraceState, site: &'static Site, id: Option<u16>, head: Option<&Block>) {
    let place = Place {
        source: SOURCE,
        level: site.level,
        events: site.events,
        at: site.at,
        function: None,
    };
    let proxy = t.proxy + 1;
    let context = Context {
        connection: seen.connection,
        backend: proxy,
        stream: id.map_or(0, |id| seen.connection + usize::from(id)),
        own: id.map_or(0, |id| seen.connection + usize::from(id)),
        ..Context::default()
    };
    write(&t.shared, &place, &context, |shown, line| {
        line.extend_from_slice(site.message.as_bytes());
        if shown.verbosity == 0 {
            return;
        }
        if id.is_some() {
            let _ = write!(line, " [rsp:{}]", seen.response);
        }
        if shown.verbosity < MINIMAL {
            return;
        }
        if shown.verbosity > MINIMAL {
            match head {
                Some(Block::Request(l)) => quoted(line, [&l.name, &l.uri, &l.version]),
                Some(Block::Response(l)) => quoted(line, [&l.version, &l.code, &l.reason]),
                _ => {}
            }
        }
        let _ = write!(
            line,
            " - fconn={:#x}({},0x00000000)",
            seen.connection, seen.state
        );
        if let Some(id) = id {
            let stream = seen.connection + usize::from(id);
            let _ = write!(line, " fstrm={stream:#x}({id},{},0x00000000)", seen.stream);
        }
    });
}

/// Its events, numbered as the source lists them.
mod event {
    pub const FCONN_NEW: u64 = 1 << 0;
    pub const FCONN_RECV: u64 = 1 << 1;
    pub const FCONN_SEND: u64 = 1 << 2;
    pub const FCONN_BLK: u64 = 1 << 3;
    pub const FCONN_WAKE: u64 = 1 << 4;
    pub const FCONN_END: u64 = 1 << 5;
    pub const FCONN_ERR: u64 = 1 << 6;
    pub const RX_FHDR: u64 = 1 << 7;
    pub const RX_RECORD: u64 = 1 << 8;
    pub const RX_EOI: u64 = 1 << 9;
    pub const RX_GETVAL: u64 = 1 << 10;
    pub const RX_STDOUT: u64 = 1 << 11;
    pub const RX_STDERR: u64 = 1 << 12;
    pub const RX_ENDREQ: u64 = 1 << 13;
    pub const TX_RECORD: u64 = 1 << 14;
    pub const TX_EOI: u64 = 1 << 15;
    pub const TX_BEGREQ: u64 = 1 << 16;
    pub const TX_GETVAL: u64 = 1 << 17;
    pub const TX_PARAMS: u64 = 1 << 18;
    pub const TX_STDIN: u64 = 1 << 19;
    pub const TX_ABORT: u64 = 1 << 20;
    pub const RSP_DATA: u64 = 1 << 21;
    pub const RSP_EOM: u64 = 1 << 22;
    pub const RSP_HDRS: u64 = 1 << 23;
    pub const RSP_BODY: u64 = 1 << 24;
    pub const RSP_TLRS: u64 = 1 << 25;
    pub const FSTRM_NEW: u64 = 1 << 26;
    pub const FSTRM_BLK: u64 = 1 << 27;
    pub const FSTRM_END: u64 = 1 << 28;
    pub const FSTRM_ERR: u64 = 1 << 29;
    pub const STRM_NEW: u64 = 1 << 30;
    pub const STRM_RECV: u64 = 1 << 31;
    pub const STRM_SEND: u64 = 1 << 32;
    pub const STRM_FULL: u64 = 1 << 33;
    pub const STRM_WAKE: u64 = 1 << 34;
    pub const STRM_SHUT: u64 = 1 << 35;
    pub const STRM_END: u64 = 1 << 36;
    pub const STRM_ERR: u64 = 1 << 37;
}

pub(crate) const UNBLOCKING_FCONN_DBUF_ALLOCATED: Site = Site::state(
    "src/mux_fcgi.c:521",
    event::FCONN_RECV | event::FCONN_BLK | event::FCONN_WAKE,
    "unblocking fconn, dbuf allocated",
);
pub(crate) const UNBLOCKING_FCONN_MBUF_ALLOCATED: Site = Site::state(
    "src/mux_fcgi.c:528",
    event::FCONN_SEND | event::FCONN_BLK | event::FCONN_WAKE,
    "unblocking fconn, mbuf allocated",
);
pub(crate) const UNBLOCKING_FSTRM_RXBUF_ALLOCATED: Site = Site::state(
    "src/mux_fcgi.c:540",
    event::STRM_RECV | event::FSTRM_BLK | event::STRM_WAKE,
    "unblocking fstrm, rxbuf allocated",
);
pub(crate) const NO_APP_FOUND_DON_T_CREATE_FCONN: Site = Site::error(
    "src/mux_fcgi.c:651",
    event::FCONN_NEW | event::FCONN_END | event::FCONN_ERR,
    "No FCGI app found, don't create fconn",
);
pub(crate) const FCONN_ALLOCATION_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:657",
    event::FCONN_NEW | event::FCONN_END | event::FCONN_ERR,
    "fconn allocation failure",
);
pub(crate) const FCONN_TASK_ALLOCATION_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:681",
    event::FCONN_NEW | event::FCONN_END | event::FCONN_ERR,
    "fconn task allocation failure",
);
pub(crate) const SWITCHING_TO_ERROR: Site = Site::state(
    "src/mux_fcgi.c:916",
    event::FSTRM_ERR,
    "switching to ERROR",
);
pub(crate) const SWITCHING_TO_CLOSED: Site = Site::state(
    "src/mux_fcgi.c:1010",
    event::FSTRM_END,
    "switching to CLOSED",
);
pub(crate) const FSTRM_ALLOCATION_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:1085",
    event::FSTRM_NEW | event::FSTRM_ERR | event::FSTRM_END,
    "fstrm allocation failure",
);
pub(crate) const FSTRM_SHUT_TASKLET_ALLOCATION_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:1091",
    event::FSTRM_NEW | event::FSTRM_ERR | event::FSTRM_END,
    "fstrm shut tasklet allocation failure",
);
pub(crate) const STREAMS_LIMIT_REACHED: Site = Site::error(
    "src/mux_fcgi.c:1139",
    event::FSTRM_NEW | event::FSTRM_END | event::FSTRM_ERR,
    "streams_limit reached",
);
pub(crate) const STREAMS_LEFT: Site = Site::error(
    "src/mux_fcgi.c:1144",
    event::FSTRM_NEW | event::FSTRM_END | event::FSTRM_ERR,
    "!streams_left",
);
pub(crate) const FSTREAM_ALLOCATION_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:1151",
    event::FSTRM_NEW | event::FSTRM_END | event::FSTRM_ERR,
    "fstream allocation failure",
);
pub(crate) const SWITCHING_TO_HREM: Site = Site::state(
    "src/mux_fcgi.c:1191",
    event::STRM_WAKE | event::FSTRM_END,
    "switching to HREM",
);
pub(crate) const SWITCHING_TO_ERROR_1202: Site = Site::state(
    "src/mux_fcgi.c:1202",
    event::STRM_WAKE | event::FSTRM_END,
    "switching to ERROR",
);
pub(crate) const WAITING_FOR_FCONN_MBUF_RING_ALLOCATION: Site = Site::state(
    "src/mux_fcgi.c:1585",
    event::TX_RECORD | event::FCONN_BLK,
    "waiting for fconn mbuf ring allocation",
);
pub(crate) const GET_VALUES_RECORD_XFERRED: Site = Site::proto(
    "src/mux_fcgi.c:1613",
    event::TX_RECORD | event::TX_GETVAL,
    "FCGI GET_VALUES record xferred",
);
pub(crate) const GET_VALUES_RECORD_TOO_LARGE: Site = Site::error(
    "src/mux_fcgi.c:1624",
    event::TX_RECORD | event::TX_GETVAL | event::FCONN_ERR,
    "GET_VALUES record too large",
);
pub(crate) const MBUF_RING_FULL: Site = Site::state(
    "src/mux_fcgi.c:1632",
    event::TX_RECORD | event::FCONN_BLK,
    "mbuf ring full",
);
pub(crate) const SWITCHING_TO_CLOSED_1637: Site = Site::state(
    "src/mux_fcgi.c:1637",
    event::TX_RECORD | event::TX_GETVAL | event::FCONN_END,
    "switching to CLOSED",
);
pub(crate) const ERROR_DECODING_GET_VALUES_RESULT_PARAM: Site = Site::error(
    "src/mux_fcgi.c:1685",
    event::RX_RECORD | event::RX_GETVAL | event::FCONN_ERR,
    "error decoding GET_VALUES_RESULT param",
);
pub(crate) const SET_MPXS_PARAM: Site = Site::state(
    "src/mux_fcgi.c:1692",
    event::RX_RECORD | event::RX_GETVAL,
    "set mpxs param",
);
pub(crate) const SET_MPXS_PARAM_1696: Site = Site::state(
    "src/mux_fcgi.c:1696",
    event::RX_RECORD | event::RX_GETVAL,
    "set mpxs param",
);
pub(crate) const SET_STREAMS_LIMIT: Site = Site::state(
    "src/mux_fcgi.c:1702",
    event::RX_RECORD | event::RX_GETVAL,
    "set streams_limit",
);
pub(crate) const NO_MPXS_FOR_STREAMS_LIMIT_TO_1: Site = Site::state(
    "src/mux_fcgi.c:1714",
    event::RX_RECORD | event::RX_GETVAL,
    "no mpxs for streams_limit to 1",
);
pub(crate) const INVALID_GET_VALUES_RESULT_RECORD_LENGTH: Site = Site::error(
    "src/mux_fcgi.c:1721",
    event::RX_RECORD | event::RX_GETVAL | event::FCONN_ERR,
    "invalid GET_VALUES_RESULT record length",
);
pub(crate) const GET_VALUES_RESULT_RECORD_RCVD: Site = Site::proto(
    "src/mux_fcgi.c:1725",
    event::RX_RECORD | event::RX_GETVAL,
    "FCGI GET_VALUES_RESULT record rcvd",
);
pub(crate) const SWITCHING_TO_RECORD_H: Site = Site::state(
    "src/mux_fcgi.c:1731",
    event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const SWITCHING_TO_CLOSED_1736: Site = Site::state(
    "src/mux_fcgi.c:1736",
    event::RX_RECORD | event::RX_GETVAL,
    "switching to CLOSED",
);
pub(crate) const ABORTS_SENT_TO_ALL_FSTRMS: Site = Site::state(
    "src/mux_fcgi.c:1763",
    event::TX_RECORD,
    "aborts sent to all fstrms",
);
pub(crate) const WAITING_FOR_FCONN_MBUF_RING_ALLOCATION_1786: Site = Site::state(
    "src/mux_fcgi.c:1786",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "waiting for fconn mbuf ring allocation",
);
pub(crate) const KEEP_CONNECTION_OPENED: Site = Site::state(
    "src/mux_fcgi.c:1809",
    event::TX_RECORD | event::TX_BEGREQ,
    "keep connection opened",
);
pub(crate) const BEGIN_REQUEST_RECORD_XFERRED: Site = Site::proto(
    "src/mux_fcgi.c:1816",
    event::TX_RECORD | event::TX_BEGREQ,
    "FCGI BEGIN_REQUEST record xferred",
);
pub(crate) const SWITCHING_TO_OPEN: Site = Site::state(
    "src/mux_fcgi.c:1820",
    event::TX_RECORD | event::TX_BEGREQ,
    "switching to OPEN",
);
pub(crate) const MBUF_RING_FULL_1831: Site = Site::state(
    "src/mux_fcgi.c:1831",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "mbuf ring full",
);
pub(crate) const WAITING_FOR_FCONN_MBUF_RING_ALLOCATION_1853: Site = Site::state(
    "src/mux_fcgi.c:1853",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "waiting for fconn mbuf ring allocation",
);
pub(crate) const MBUF_RING_FULL_1888: Site = Site::state(
    "src/mux_fcgi.c:1888",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "mbuf ring full",
);
pub(crate) const PARAMS_RECORD_XFERRED: Site = Site::proto(
    "src/mux_fcgi.c:1905",
    event::TX_RECORD | event::TX_STDIN,
    "FCGI PARAMS record xferred",
);
pub(crate) const STDIN_RECORD_XFERRED: Site = Site::proto(
    "src/mux_fcgi.c:1921",
    event::TX_RECORD | event::TX_STDIN,
    "FCGI STDIN record xferred",
);
pub(crate) const REQUEST_FULLY_XFERRED: Site = Site::user(
    "src/mux_fcgi.c:1922",
    event::TX_RECORD | event::TX_STDIN | event::TX_EOI,
    "FCGI request fully xferred",
);
pub(crate) const STDIN_DATA_FULLY_SENT: Site = Site::state(
    "src/mux_fcgi.c:1923",
    event::TX_RECORD | event::TX_STDIN | event::TX_EOI,
    "stdin data fully sent",
);
pub(crate) const ABORT_RECORD_XFERRED: Site = Site::proto(
    "src/mux_fcgi.c:1940",
    event::TX_RECORD | event::TX_ABORT,
    "FCGI ABORT record xferred",
);
pub(crate) const REQUEST_ABORTED: Site = Site::user(
    "src/mux_fcgi.c:1941",
    event::TX_RECORD | event::TX_ABORT,
    "FCGI request aborted",
);
pub(crate) const ABORT_SENT: Site = Site::state(
    "src/mux_fcgi.c:1942",
    event::TX_RECORD | event::TX_ABORT,
    "abort sent",
);
pub(crate) const WAITING_FOR_FCONN_MBUF_RING_ALLOCATION_1969: Site = Site::state(
    "src/mux_fcgi.c:1969",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "waiting for fconn mbuf ring allocation",
);
pub(crate) const ADD_SERVER_NAME_HEADER: Site = Site::state(
    "src/mux_fcgi.c:2114",
    event::TX_RECORD | event::TX_PARAMS,
    "add server name header",
);
pub(crate) const ERROR_SETTING_DEFAULT_PARAMS: Site = Site::error(
    "src/mux_fcgi.c:2125",
    event::TX_RECORD | event::STRM_ERR,
    "error setting default params",
);
pub(crate) const PARAMS_RECORD_XFERRED_2152: Site = Site::proto(
    "src/mux_fcgi.c:2152",
    event::TX_RECORD | event::TX_PARAMS,
    "FCGI PARAMS record xferred",
);
pub(crate) const REQUEST_TOO_LARGE_TO_BE_SENT: Site = Site::error(
    "src/mux_fcgi.c:2173",
    event::TX_RECORD | event::STRM_ERR,
    "Request too large to be sent",
);
pub(crate) const MBUF_RING_FULL_2180: Site = Site::state(
    "src/mux_fcgi.c:2180",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "mbuf ring full",
);
pub(crate) const PROCESSING_ERROR_SENDING_PARAMS_RECORD: Site = Site::error(
    "src/mux_fcgi.c:2185",
    event::TX_RECORD | event::STRM_ERR,
    "processing error sending PARAMS record",
);
pub(crate) const WAITING_FOR_FCONN_MBUF_RING_ALLOCATION_2215: Site = Site::state(
    "src/mux_fcgi.c:2215",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "waiting for fconn mbuf ring allocation",
);
pub(crate) const SENDING_STDING_DATA_ZERO_COPY: Site = Site::proto(
    "src/mux_fcgi.c:2271",
    event::TX_RECORD | event::TX_STDIN,
    "sending stding data (zero-copy)",
);
pub(crate) const SENDING_STDING_DATA: Site = Site::proto(
    "src/mux_fcgi.c:2324",
    event::TX_RECORD | event::TX_STDIN,
    "sending stding data",
);
pub(crate) const STDIN_RECORD_XFERRED_2382: Site = Site::proto(
    "src/mux_fcgi.c:2382",
    event::TX_RECORD | event::TX_STDIN,
    "FCGI STDIN record xferred",
);
pub(crate) const SENDING_STDIN_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2389",
    event::TX_RECORD | event::TX_STDIN,
    "sending FCGI STDIN record",
);
pub(crate) const PROCESSING_ERROR_SENDING_EMPTY_STDIN_RECORD: Site = Site::error(
    "src/mux_fcgi.c:2393",
    event::TX_RECORD | event::STRM_ERR,
    "processing error sending empty STDIN record",
);
pub(crate) const MBUF_RING_FULL_2406: Site = Site::state(
    "src/mux_fcgi.c:2406",
    event::TX_RECORD | event::FSTRM_BLK | event::FCONN_BLK,
    "mbuf ring full",
);
pub(crate) const WAITING_FOR_FSTRM_RXBUF_ALLOCATION: Site = Site::state(
    "src/mux_fcgi.c:2435",
    event::RX_RECORD | event::FSTRM_BLK,
    "waiting for fstrm rxbuf allocation",
);
pub(crate) const STDOUT_RECORD_RCVD: Site = Site::proto(
    "src/mux_fcgi.c:2451",
    event::RX_RECORD | event::RX_STDOUT,
    "FCGI STDOUT record rcvd",
);
pub(crate) const FSTRM_RXBUF_FULL: Site = Site::state(
    "src/mux_fcgi.c:2455",
    event::RX_RECORD | event::FSTRM_BLK,
    "fstrm rxbuf full",
);
pub(crate) const SWITCHING_TO_RECORD_H_2472: Site = Site::state(
    "src/mux_fcgi.c:2472",
    event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const SWITCHING_TO_RECORD_P: Site = Site::state(
    "src/mux_fcgi.c:2497",
    event::RX_RECORD | event::RX_STDOUT,
    "switching to RECORD_P",
);
pub(crate) const STDOUT_RECORD_RCVD_2508: Site = Site::proto(
    "src/mux_fcgi.c:2508",
    event::RX_RECORD | event::RX_STDOUT,
    "FCGI STDOUT record rcvd",
);
pub(crate) const STDOUT_DATA_FULLY_SEND_SWITCHING_TO_RECORD_H: Site = Site::state(
    "src/mux_fcgi.c:2509",
    event::RX_RECORD | event::RX_FHDR | event::RX_EOI,
    "stdout data fully send, switching to RECORD_H",
);
pub(crate) const STDERR_RECORD_RCVD: Site = Site::proto(
    "src/mux_fcgi.c:2544",
    event::RX_RECORD | event::RX_STDERR,
    "FCGI STDERR record rcvd",
);
pub(crate) const SWITCHING_TO_RECORD_H_2569: Site = Site::state(
    "src/mux_fcgi.c:2569",
    event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const END_REQUEST_RECORD_TOO_LARGE: Site = Site::error(
    "src/mux_fcgi.c:2594",
    event::RX_RECORD | event::RX_ENDREQ | event::FSTRM_ERR,
    "END_REQUEST record too large",
);
pub(crate) const END_REQUEST_RECORD_DECODING_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:2611",
    event::RX_RECORD | event::RX_ENDREQ | event::FSTRM_ERR,
    "END_REQUEST record decoding failure",
);
pub(crate) const END_OF_SCRIPT_REPORTED: Site = Site::state(
    "src/mux_fcgi.c:2616",
    event::RX_RECORD | event::RX_ENDREQ | event::RX_EOI,
    "end of script reported",
);
pub(crate) const END_REQUEST_RECORD_RCVD: Site = Site::proto(
    "src/mux_fcgi.c:2617",
    event::RX_RECORD | event::RX_ENDREQ,
    "FCGI END_REQUEST record rcvd",
);
pub(crate) const SWITCHING_TO_RECORD_H_2625: Site = Site::state(
    "src/mux_fcgi.c:2625",
    event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const WAITING_GET_VALUES_TO_BE_SENT: Site = Site::state(
    "src/mux_fcgi.c:2649",
    event::RX_RECORD | event::RX_FHDR | event::RX_GETVAL,
    "waiting FCGI GET_VALUES to be sent",
);
pub(crate) const RECEIVING_RECORD_HEADER: Site = Site::state(
    "src/mux_fcgi.c:2654",
    event::RX_RECORD | event::RX_FHDR,
    "receiving FCGI record header",
);
pub(crate) const HEADER_RECORD_DECODING_FAILURE: Site = Site::error(
    "src/mux_fcgi.c:2658",
    event::RX_RECORD | event::RX_ENDREQ | event::FSTRM_ERR,
    "header record decoding failure",
);
pub(crate) const UNEXPECTED_RECORD_TYPE_OR_FLAGS: Site = Site::error(
    "src/mux_fcgi.c:2665",
    event::RX_RECORD | event::RX_FHDR | event::RX_GETVAL | event::FCONN_ERR,
    "unexpected record type or flags",
);
pub(crate) const SWITCHING_TO_CLOSED_2666: Site = Site::state(
    "src/mux_fcgi.c:2666",
    event::RX_RECORD | event::RX_FHDR | event::RX_GETVAL | event::FCONN_ERR,
    "switching to CLOSED",
);
pub(crate) const END_OF_CONNECTION_REPORTED: Site = Site::state(
    "src/mux_fcgi.c:2686",
    event::RX_RECORD | event::RX_EOI,
    "end of connection reported",
);
pub(crate) const RECEIVING_RECORD_HEADER_2691: Site = Site::proto(
    "src/mux_fcgi.c:2691",
    event::RX_RECORD | event::RX_FHDR,
    "receiving FCGI record header",
);
pub(crate) const RECORD_HEADER_RCVD_SWITCHING_TO_RECORD_D: Site = Site::state(
    "src/mux_fcgi.c:2705",
    event::RX_RECORD | event::RX_FHDR,
    "FCGI record header rcvd, switching to RECORD_D",
);
pub(crate) const APPLICATION_RECORD_WITH_SID_0: Site = Site::error(
    "src/mux_fcgi.c:2733",
    event::RX_RECORD | event::RX_FHDR | event::RX_GETVAL | event::FCONN_ERR,
    "Application record with SID 0",
);
pub(crate) const SWITCHING_TO_CLOSED_2734: Site = Site::state(
    "src/mux_fcgi.c:2734",
    event::RX_RECORD | event::RX_FHDR | event::RX_GETVAL | event::FCONN_ERR,
    "switching to CLOSED",
);
pub(crate) const RECEIVING_GET_VALUES_RESULT_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2749",
    event::RX_RECORD | event::RX_GETVAL,
    "receiving FCGI GET_VALUES_RESULT record",
);
pub(crate) const RECEIVING_STDOUT_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2757",
    event::RX_RECORD | event::RX_STDOUT,
    "receiving FCGI STDOUT record",
);
pub(crate) const RECEIVING_STDERR_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2765",
    event::RX_RECORD | event::RX_STDERR,
    "receiving FCGI STDERR record",
);
pub(crate) const RECEIVING_END_REQUEST_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2770",
    event::RX_RECORD | event::RX_ENDREQ,
    "receiving FCGI END_REQUEST record",
);
pub(crate) const RECEIVING_IGNORED_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2791",
    event::RX_RECORD,
    "receiving FCGI ignored record",
);
pub(crate) const SWITCHING_TO_RECORD_P_2792: Site = Site::state(
    "src/mux_fcgi.c:2792",
    event::RX_RECORD,
    "switching to RECORD_P",
);
pub(crate) const SWITCHING_TO_RECORD_H_2806: Site = Site::state(
    "src/mux_fcgi.c:2806",
    event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const SWITCHING_TO_RECORD_H_2887: Site = Site::state(
    "src/mux_fcgi.c:2887",
    event::TX_RECORD | event::RX_RECORD | event::RX_FHDR,
    "switching to RECORD_H",
);
pub(crate) const SENDING_GET_VALUES_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:2891",
    event::TX_RECORD | event::TX_GETVAL,
    "sending FCGI GET_VALUES record",
);
pub(crate) const SWITCHING_TO_SETTINGS: Site = Site::state(
    "src/mux_fcgi.c:2895",
    event::TX_RECORD | event::RX_RECORD | event::RX_GETVAL,
    "switching to SETTINGS",
);
pub(crate) const FCONN_MBUF_RING_NOT_FILL_ANYMORE: Site = Site::state(
    "src/mux_fcgi.c:3092",
    event::FCONN_SEND | event::FCONN_BLK,
    "fconn mbuf ring not fill anymore",
);
pub(crate) const MORE_DATA_TO_SEND_SUBSCRIBING: Site = Site::state(
    "src/mux_fcgi.c:3117",
    event::FCONN_SEND,
    "more data to send, subscribing",
);
pub(crate) const PROXY_STOPPED_SENDING_ABORT_TO_ALL_STREAMS: Site = Site::state(
    "src/mux_fcgi.c:3262",
    event::FCONN_WAKE | event::TX_RECORD,
    "proxy stopped, sending ABORT to all streams",
);
pub(crate) const PARSING_ERROR_REJECT_H1_RESPONSE: Site = Site::error(
    "src/mux_fcgi.c:3565",
    event::RSP_DATA | event::RSP_HDRS | event::FSTRM_ERR,
    "parsing error, reject H1 response",
);
pub(crate) const UNKNOWN_TRANSFER_ENCODING: Site = Site::error(
    "src/mux_fcgi.c:3580",
    event::RSP_DATA | event::RSP_HDRS | event::FSTRM_ERR,
    "Unknown transfer-encoding",
);
pub(crate) const PARSING_ERROR_REJECT_H1_RESPONSE_3604: Site = Site::error(
    "src/mux_fcgi.c:3604",
    event::RSP_DATA | event::RSP_BODY | event::FSTRM_ERR,
    "parsing error, reject H1 response",
);
pub(crate) const PARSING_ERROR_REJECT_H1_RESPONSE_3626: Site = Site::error(
    "src/mux_fcgi.c:3626",
    event::RSP_DATA | event::RSP_TLRS | event::FSTRM_ERR,
    "parsing error, reject H1 response",
);
pub(crate) const PARSING_RESPONSE_HEADERS: Site = Site::proto(
    "src/mux_fcgi.c:3659",
    event::RSP_DATA | event::RSP_HDRS,
    "parsing response headers",
);
pub(crate) const RCVD_H1_RESPONSE_HEADERS: Site = Site::user(
    "src/mux_fcgi.c:3664",
    event::RSP_DATA | event::RSP_HDRS,
    "rcvd H1 response headers",
);
pub(crate) const PARSING_RESPONSE_PAYLOAD: Site = Site::proto(
    "src/mux_fcgi.c:3667",
    event::RSP_DATA | event::RSP_BODY,
    "parsing response payload",
);
pub(crate) const H1_RESPONSE_FULLY_RCVD: Site = Site::user(
    "src/mux_fcgi.c:3676",
    event::RSP_DATA | event::RSP_EOM,
    "H1 response fully rcvd",
);
pub(crate) const RCVD_RESPONSE_PAYLOAD_DATA: Site = Site::proto(
    "src/mux_fcgi.c:3682",
    event::RSP_DATA | event::RSP_BODY,
    "rcvd response payload data",
);
pub(crate) const PARSING_RESPONSE_TRAILERS: Site = Site::proto(
    "src/mux_fcgi.c:3685",
    event::RSP_DATA | event::RSP_TLRS,
    "parsing response trailers",
);
pub(crate) const RCVD_H1_RESPONSE_TRAILERS: Site = Site::proto(
    "src/mux_fcgi.c:3690",
    event::RSP_DATA | event::RSP_TLRS,
    "rcvd H1 response trailers",
);
pub(crate) const H1_RESPONSE_FULLY_RCVD_3693: Site = Site::user(
    "src/mux_fcgi.c:3693",
    event::RSP_DATA | event::RSP_EOM,
    "H1 response fully rcvd",
);
pub(crate) const TOO_MUCH_DATA_PARSING_ERROR: Site = Site::proto(
    "src/mux_fcgi.c:3696",
    event::RSP_DATA,
    "too much data, parsing error",
);
pub(crate) const UNEXPECTED_PROCESSING_ERROR: Site = Site::error(
    "src/mux_fcgi.c:3703",
    event::RSP_DATA | event::STRM_ERR,
    "unexpected processing error",
);
pub(crate) const STREAM_WANTS_TO_KILL_THE_CONNECTION: Site = Site::state(
    "src/mux_fcgi.c:3982",
    event::STRM_SHUT,
    "stream wants to kill the connection",
);
pub(crate) const NO_HEADERS_SENT_YET_TRYING_A_RETRYABLE_ABORT: Site = Site::state(
    "src/mux_fcgi.c:3986",
    event::STRM_SHUT,
    "no headers sent yet, trying a retryable abort",
);
pub(crate) const STREAM_WANTS_TO_KILL_THE_CONNECTION_4043: Site = Site::state(
    "src/mux_fcgi.c:4043",
    event::STRM_SHUT,
    "stream wants to kill the connection",
);
pub(crate) const FSTRM_RXBUF_NOT_ALLOCATED: Site = Site::state(
    "src/mux_fcgi.c:4217",
    event::STRM_RECV | event::FSTRM_BLK,
    "fstrm rxbuf not allocated",
);
pub(crate) const OTHER_STREAMS_ALREADY_WAITING_GOING_TO_THE_QUEUE_AND_LEAVING: Site = Site::state(
    "src/mux_fcgi.c:4267",
    event::STRM_SEND | event::FSTRM_BLK,
    "other streams already waiting, going to the queue and leaving",
);
pub(crate) const CONNECTION_NOT_READY_LEAVING: Site = Site::state(
    "src/mux_fcgi.c:4273",
    event::STRM_SEND | event::FSTRM_BLK,
    "connection not ready, leaving",
);
pub(crate) const SENDING_BEGIN_REQUEST_RECORD: Site = Site::proto(
    "src/mux_fcgi.c:4312",
    event::TX_RECORD | event::TX_BEGREQ,
    "sending FCGI BEGIN_REQUEST record",
);
pub(crate) const SENDING_PARAMS_RECORD: Site = Site::user(
    "src/mux_fcgi.c:4331",
    event::TX_RECORD | event::TX_PARAMS,
    "sending FCGI PARAMS record",
);
pub(crate) const SENDING_PARAMS_RECORD_4342: Site = Site::proto(
    "src/mux_fcgi.c:4342",
    event::TX_RECORD | event::TX_PARAMS,
    "sending FCGI PARAMS record",
);
pub(crate) const SENDING_STDIN_RECORD_4348: Site = Site::proto(
    "src/mux_fcgi.c:4348",
    event::TX_RECORD | event::TX_STDIN,
    "sending FCGI STDIN record",
);
pub(crate) const SENDING_STDIN_RECORD_4356: Site = Site::proto(
    "src/mux_fcgi.c:4356",
    event::TX_RECORD | event::TX_STDIN,
    "sending FCGI STDIN record",
);
pub(crate) const SENDING_STDIN_RECORD_4375: Site = Site::proto(
    "src/mux_fcgi.c:4375",
    event::TX_RECORD | event::TX_STDIN,
    "sending FCGI STDIN record",
);
