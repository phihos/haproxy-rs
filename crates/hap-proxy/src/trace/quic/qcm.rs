//! The source `qcm`, the multiplexer of QUIC and QMux (`qcm_trace.c` and the calls of `mux_quic.c`).

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::rc::Rc;

use hap_quic::streams::{Mux, State, Step, Watch};

use super::Ids;
use crate::runtime::Shared;
use crate::trace::{self, Place, level, source};

pub(crate) const SOURCE: usize = source::QCM;

const QCC_NEW: u64 = 1 << 0;
const QCC_RECV: u64 = 1 << 1;
const QCC_SEND: u64 = 1 << 2;
const QCC_WAKE: u64 = 1 << 3;
const QCC_END: u64 = 1 << 4;
const NO_QCS: u64 = 1 << 5;
const QCS_NEW: u64 = 1 << 6;
const QCS_RECV: u64 = 1 << 7;
const QCS_SEND: u64 = 1 << 8;
const QCS_END: u64 = 1 << 9;
const STRM_RECV: u64 = 1 << 10;
const STRM_SEND: u64 = 1 << 11;
const STRM_END: u64 = 1 << 14;
const PROTO_ERR: u64 = 1 << 18;
const RECV: u64 = QCC_RECV | QCS_RECV;

/// `.st=` of a connection.
pub(crate) const APP_NULL: u8 = 0;
pub(crate) const APP_INIT: u8 = 1;
pub(crate) const APP_SHUT: u8 = 2;

/// A line: its level, events, place and text.
pub(crate) type Line = (usize, u64, &'static str, &'static str);

macro_rules! lines {
    ($($name:ident = $level:ident, $events:expr, $at:literal, $text:literal;)*) => {
        $(pub(crate) const $name: Line =
            (level::$level, $events, concat!("src/mux_quic.c:", $at), $text);)*
    };
}

lines! {
    NO_BIDI = ERROR, QCC_NEW, 4321, "peer does not allow any bidi stream, not yet supported";
    INSTALLED = PROTO, QCC_NEW, 1964, "application layer installed";
    INIT = USER, QCC_NEW, 4355, "init mux";
    END_OF_INPUT = STATE, STRM_RECV, 1127, "report end-of-input";
    DETACHING = STATE, STRM_END, 4458, "remaining data, detaching qcs";
    REPORT_EOI = STATE, STRM_RECV, 4592, "report end-of-input";
    FIN = STATE, STRM_SEND, 4705, "reached stream fin";
    GRACEFUL = STATE, QCC_END, 3764, "perform graceful shutdown";
    APP_RELEASED = PROTO, QCC_END, 3866, "application layer released";
    RELEASE = USER, QCC_END, 3880, "release mux";
    DEAD = STATE, QCC_WAKE, 4897, "releasing dead connection";
    GLITCHED = ERROR, QCS_RECV, 1525, "glitch level counter hit";
    DECODE_FAILED = ERROR, QCS_RECV, 1532, "decoding error";
    FINALIZE_FAILED = ERROR, QCC_NEW, 3722, "app ops finalize error";
}

/// A function of C whose beginning and end ours has too.
#[derive(Clone, Copy)]
pub(crate) struct Fun {
    name: &'static str,
    events: u64,
    enter: &'static str,
    leave: &'static str,
}

macro_rules! functions {
    ($($name:ident = $function:literal, $events:expr, $enter:literal, $leave:literal;)*) => {
        $(pub(crate) const $name: Fun = Fun {
            name: $function,
            events: $events,
            enter: concat!("src/mux_quic.c:", $enter),
            leave: concat!("src/mux_quic.c:", $leave),
        };)*
    };
}

functions! {
    F_STREAM_FREE = "qcs_free", QCS_END, 90, 140;
    F_STREAM_NEW = "qcs_new", QCS_NEW, 148, 253;
    F_APP_INIT = "qcc_app_init", QCC_NEW, 3717, 3735;
    F_APP_SHUTDOWN = "qcc_app_shutdown", QCC_END, 3749, 3796;
    F_RELEASE = "qcc_release", QCC_END, 3806, 3896;
    F_INIT = "qcm_init", QCC_NEW, 4117, 4356;
    F_ATTACH = "qcm_strm_attach", STRM_RECV, 4400, 4431;
    F_DETACH = "qcm_strm_detach", STRM_END, 4442, 4466;
}

fn step_of(shared: &Shared, conn: &Conn, mux: &Mux, fun: Fun, at: &'static str, id: Option<u64>) {
    let place = Place {
        source: SOURCE,
        level: level::DEVELOPER,
        events: fun.events,
        at,
        function: Some(fun.name),
    };
    let text = if at == fun.enter {
        "entering"
    } else {
        "leaving"
    };
    trace::write(shared, &place, &conn.ids.context(), |shown, line| {
        let mut out = String::from(text);
        if shown.verbosity >= 2 {
            describe(&mut out, conn, mux, fun.events, id);
        }
        line.extend_from_slice(out.as_bytes());
    });
}

/// The beginning of `fun`.
pub(crate) fn entered(shared: &Shared, conn: &Conn, mux: &Mux, fun: Fun, id: Option<u64>) {
    step_of(shared, conn, mux, fun, fun.enter, id);
}

/// ... and its end.
pub(crate) fn left(shared: &Shared, conn: &Conn, mux: &Mux, fun: Fun, id: Option<u64>) {
    step_of(shared, conn, mux, fun, fun.leave, id);
}

fn line_of(step: Step) -> Line {
    macro_rules! at {
        ($level:ident, $events:expr, $at:literal, $text:literal) => {
            (
                level::$level,
                $events,
                concat!("src/mux_quic.c:", $at),
                $text,
            )
        };
    }
    const NEW: u64 = QCS_NEW;
    const ERR: u64 = RECV | PROTO_ERR;
    const ID: u64 = QCC_RECV | NO_QCS | PROTO_ERR;
    const PURGE: &str = "add stream in purg_list";
    match step {
        Step::Created => at!(STATE, NEW, 252, "created new QUIC stream"),
        Step::Releasing => at!(STATE, QCS_END, 91, "releasing QUIC stream"),
        Step::InitRemote => at!(PROTO, NEW, 1029, "initializing remote stream"),
        Step::InitIntermediary => {
            at!(PROTO, NEW, 1029, "initializing intermediary remote stream")
        }
        Step::OpenLocal => at!(PROTO, NEW, 961, "opening local stream"),
        Step::Opening => at!(STATE, NEW, 464, "opening stream"),
        Step::ClosingLocal => at!(STATE, QCS_SEND, 472, "closing stream locally"),
        Step::ClosingRemote => at!(STATE, QCS_RECV, 504, "closing stream remotely"),
        Step::PurgeReceived => (level::STATE, QCS_RECV, "src/mux_quic.c:543", PURGE),
        Step::PurgeSent => (level::STATE, QCS_SEND, "src/mux_quic.c:767", PURGE),
        Step::PurgeReset => (level::STATE, RECV, "src/mux_quic.c:2497", PURGE),
        Step::PurgeEnds => (
            level::STATE,
            QCC_SEND | QCS_SEND,
            "src/mux_quic.c:3211",
            PURGE,
        ),
        Step::Purging => at!(STATE, QCC_WAKE, 3612, "purging stream"),
        Step::SentDone => at!(STATE, QCS_SEND, 741, "stream sent done"),
        Step::ConnectionFull => at!(STATE, QCS_SEND, 715, "connection flow-control reached"),
        Step::StreamFull => at!(STATE, QCS_SEND, 721, "stream flow-control reached"),
        Step::ResettingFrames => at!(STATE, QCC_SEND, 1599, "resetting STREAM frames list"),
        Step::ResetStream => at!(STATE, QCS_END, 1836, "reset stream"),
        Step::AbortRead => at!(STATE, QCS_END, 1915, "abort stream read"),
        Step::Receiving => at!(PROTO, RECV, 2098, "receiving STREAM"),
        Step::MaxData => at!(PROTO, QCC_RECV, 2254, "receiving MAX_DATA"),
        Step::MaxStreamData => at!(PROTO, RECV, 2308, "receiving MAX_STREAM_DATA"),
        Step::MaxStreams => at!(PROTO, QCC_RECV, 2368, "receiving MAX_STREAMS"),
        Step::ReceiveReset => at!(PROTO, RECV, 2430, "receiving RESET_STREAM"),
        Step::ReceiveStopSending => at!(PROTO, RECV, 2550, "receiving STOP_SENDING"),
        Step::IgnoreStopSending => at!(STATE, RECV, 2568, "ignoring STOP_SENDING"),
        Step::Sending => at!(PROTO, QCS_SEND, 2825, "sending STREAM frame"),
        Step::InvalidMaxStreams => at!(ERROR, QCC_RECV, 2362, "invalid MAX_STREAMS value"),
        Step::ResetSendOnly => at!(
            ERROR,
            RECV,
            2416,
            "RESET_STREAM for send-only stream received"
        ),
        Step::ReceiveOnly => at!(ERROR, ID, 1197, "receive-only stream not allowed"),
        Step::SendOnly => at!(ERROR, ID, 1204, "send-only stream not allowed"),
        Step::LocalNotCreated => {
            at!(ERROR, ID, 1237, "locally initiated stream not yet created")
        }
        Step::StreamLimit => at!(ERROR, NEW | PROTO_ERR, 1005, "flow control error"),
        Step::FinalSize => at!(ERROR, ERR, 2081, "final size error"),
        Step::FlowControl => at!(ERROR, ERR, 2114, "flow control error"),
        Step::Overlap => at!(ERROR, ERR, 2176, "overlapping data rejected"),
        Step::ResetRejected => at!(ERROR, RECV, 2436, "closure rejected by app layer"),
        Step::ResetFinalSize => {
            at!(ERROR, ERR, 2443, "final size error on RESET_STREAM")
        }
        Step::ResetFlowControl => at!(
            ERROR,
            ERR,
            2456,
            "flow control violation on RESET_STREAM final size"
        ),
        Step::StopRejected => at!(ERROR, RECV, 2576, "closure rejected by app layer"),
    }
}

/// What the lines of a connection say which its mux does not know.
#[derive(Default)]
pub(crate) struct Facts {
    pub(crate) state: Cell<u8>,
    /// The connection is one of the proxy's now.
    pub(crate) accepted: Cell<bool>,
    /// "application layer installed" and "init mux" have been said.
    started: Cell<bool>,
    /// The streams which a task has, and how many there are of them now.
    pub(crate) sessions: RefCell<BTreeSet<u64>>,
    pub(crate) attached: Cell<u32>,
    /// The peer's control stream.
    pub(crate) control: Cell<Option<u64>>,
}

/// A connection, as its lines need it.
#[derive(Clone)]
pub(crate) struct Conn {
    pub(crate) ids: Ids,
    pub(crate) facts: Rc<Facts>,
    /// To a server.
    pub(crate) back: bool,
    /// Over QUIC, not QMux.
    pub(crate) quic: bool,
}

#[inline]
pub(crate) fn on(shared: &Shared) -> bool {
    shared.logs.trace.on(SOURCE)
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Idle => "IDL",
        State::Open => "OPN",
        State::HalfClosedLocal => "HCL",
        State::HalfClosedRemote => "HCR",
        State::Closed => "CLO",
    }
}

/// `qcm_dump_qcc_info()`
fn dump_connection(out: &mut String, conn: &Conn, mux: &Mux) {
    let ids = &conn.ids;
    let side = if conn.back { 'B' } else { 'F' };
    let _ = write!(out, " qcc=0x{:x}({side})", ids.qcc());
    if conn.quic {
        let _ = write!(out, " qc=0x{:x}", ids.qc());
    }
    let state = match conn.facts.state.get() {
        APP_NULL => "NULL",
        APP_INIT => "INIT",
        _ => "SHUT",
    };
    let [soft, real, limit, buffered, window] = mux.totals();
    let flags = u32::from(mux.error().is_some()) | u32::from(conn.back) << 2;
    // The request streams which are there (`nb_hreq`).
    let requests = if conn.back {
        0
    } else {
        mux.dump_streams().iter().filter(|s| s.id & 3 == 0).count()
    };
    let _ = write!(
        out,
        " .st={state} .sc={} .hreq={requests} .flg=0x{flags:04x} .evts= .tx={soft} {real}/{limit}",
        conn.facts.attached.get(),
    );
    if conn.quic {
        let _ = write!(out, " bwnd={buffered}/{window}");
    }
}

/// `qcm_dump_qcs_info()`
fn dump_stream(out: &mut String, conn: &Conn, mux: &Mux, id: u64) {
    let Some(stream) = mux.dump_stream(id) else {
        return;
    };
    let at = conn.ids.qcs(id);
    let _ = write!(
        out,
        " qcs=0x{at:x} .id={id} .st={} .flg=0x{:04x}",
        state_name(stream.state),
        stream.flags
    );
    if conn.facts.sessions.borrow().contains(&id) {
        let _ = write!(out, " .sd=0x{:x}(.flg=0x00000000 .evts=)", at + 1);
    }
    let received = stream.received.map_or((0, 0, 0, 0), |r| {
        (r.highest, r.limit, r.buffers.count, r.buffers.most)
    });
    let (highest, limit, count, most) = received;
    let _ = write!(out, " .rx={highest}/{limit} rxb={count}({most})");
    let sent = stream.sent.map_or((0, 0, 0), |s| (s.soft, s.real, s.limit));
    let _ = write!(out, " .tx={} {}/{}", sent.0, sent.1, sent.2);
    if conn.quic
        && let Some(buffers) = stream.sent.and_then(|s| s.buffers)
    {
        let _ = write!(
            out,
            "  buf={}({})/{}",
            buffers.count, buffers.most, buffers.bytes
        );
    }
    out.push_str(" .ti=0/0/0");
}

/// Writes `line` about `conn` and, with `id`, one of its streams.
pub(crate) fn line(shared: &Shared, conn: &Conn, mux: &Mux, line: Line, id: Option<u64>) {
    started(shared, conn, mux);
    write(shared, conn, mux, line, id);
}

/// C says these before the mux has anything.
fn started(shared: &Shared, conn: &Conn, mux: &Mux) {
    if !conn.facts.started.replace(true) {
        entered(shared, conn, mux, F_INIT, None);
        write(shared, conn, mux, INSTALLED, None);
        write(shared, conn, mux, INIT, None);
        left(shared, conn, mux, F_INIT, None);
    }
}

fn write(shared: &Shared, conn: &Conn, mux: &Mux, line: Line, id: Option<u64>) {
    let (level, events, at, text) = line;
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function: None,
    };
    trace::write(shared, &place, &conn.ids.context(), |shown, line| {
        let mut out = String::from(text);
        // Verbosity clean says no more.
        if shown.verbosity >= 2 {
            describe(&mut out, conn, mux, events, id);
        }
        line.extend_from_slice(out.as_bytes());
    });
}

fn describe(out: &mut String, conn: &Conn, mux: &Mux, events: u64, id: Option<u64>) {
    dump_connection(out, conn, mux);
    match id {
        Some(id) if events & NO_QCS != 0 => {
            let _ = write!(out, " id={id}");
        }
        Some(id) => dump_stream(out, conn, mux, id),
        None => {}
    }
}

/// Tells of what the mux does.
pub(crate) fn watch(shared: &std::sync::Arc<Shared>, conn: Conn) -> Watch {
    let shared = shared.clone();
    Rc::new(move |mux, step, id| {
        // These are given the connection only.
        let id = id.filter(|_| step != Step::ResettingFrames);
        let around = match step {
            Step::Created => Some(F_STREAM_NEW),
            Step::Releasing => Some(F_STREAM_FREE),
            _ => None,
        };
        if let Some(fun) = around {
            started(&shared, &conn, mux);
            entered(&shared, &conn, mux, fun, id);
        }
        if matches!(step, Step::ResetRejected | Step::StopRejected)
            && let Some(id) = id
        {
            // Ours is a control stream: we open no other one.
            let local = (id & 1 == 1) == (conn.ids.server == 0);
            let about = super::h3::About {
                ids: conn.ids,
                stream: Some(id),
                frame: None,
            };
            super::h3::critical(
                &shared,
                &about,
                local || conn.facts.control.get() == Some(id),
            );
        }
        line(&shared, &conn, mux, line_of(step), id);
        if let Some(fun) = around {
            left(&shared, &conn, mux, fun, id);
        }
        if step == Step::Releasing
            && let Some(id) = id
        {
            conn.facts.sessions.borrow_mut().remove(&id);
        }
    })
}
