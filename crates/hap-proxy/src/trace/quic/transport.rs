//! The source `quic`, the connections below the streams (`quic_trace.c` and the calls of the `quic_*.c` files).

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use hap_quic::Cid;
use hap_quic::Version;
use hap_quic::connection::{Failure, Note, State, Timers, Watch};
use hap_quic::frame::{AckFault, Frame};
use hap_quic::packet::PacketType;
use hap_quic::recovery::Space;
use hap_quic::token::TokenError;
use hap_quic::transport_params::TransportParameters;

use super::Ids;
use super::qcm::{self, Facts};
use crate::runtime::Shared;
use crate::trace::{self, Place, level, source};
use hap_quic::connection::MigrationRefused;
use hap_quic::recovery::{CcEvent, CcState, CcStep, PathNote, Phase, Rtt, TimerView};
use std::fmt::Write as _;

pub(crate) const SOURCE: usize = source::QUIC;

const INIT: u64 = 1 << 1;
const LPKT: u64 = 1 << 6;
const RXPKT: u64 = 1 << 22;
const TXPKT: u64 = 1 << 9;
const IO_CB: u64 = 1 << 12;
const PRSHPKT: u64 = 1 << 14;
const PHPKTS: u64 = 1 << 19;
const IDLE_TIMER: u64 = 1 << 45;
const BFRM: u64 = 1 << 18;
const PSTRM: u64 = 1 << 28;
const SPPKTS: u64 = 1 << 31;
const TRANSP_PARAMS: u64 = 1 << 44;
const PKTLOSS: u64 = 1 << 32;
const FREED: u64 = 1 << 39;
const CLOSE: u64 = 1 << 40;
const RMHP: u64 = 1 << 13;
const PRSFRM: u64 = 1 << 16;
const PRSAFRM: u64 = 1 << 17;
const TRMHP: u64 = 1 << 20;
const SSLALERT: u64 = 1 << 27;
const RCV: u64 = 1 << 48;
const STIMER: u64 = 1 << 33;
const PTIMER: u64 = 1 << 34;
const CC: u64 = 1 << 30;
const RTTUPDT: u64 = 1 << 29;
const STATELESS_RST: u64 = 1 << 43;
const SPTO: u64 = 1 << 35;

/// The packet whose protection came off last, and what the path was like
/// when the last one was built.
#[derive(Default)]
struct Last {
    packet: Cell<(char, u64)>,
    /// `pto_count`, `cwnd`, `in_flight`
    path: Cell<(u32, u64, u64)>,
    /// The Initial space had packets in flight when the loss timer expired.
    initial_in_flight: Cell<bool>,
}

fn level_char(packet_type: PacketType) -> char {
    match packet_type {
        PacketType::Initial => 'I',
        PacketType::ZeroRtt => 'e',
        PacketType::Handshake => 'H',
        _ => 'A',
    }
}

/// What the lines of the idle timer end with.
fn timer_values(out: &mut String, timers: Timers) {
    let names = ["ack_expire", "idle_expire", "expire"];
    for (name, left) in names.iter().zip([timers.ack, timers.idle, timers.task]) {
        if let Some(left) = left {
            let _ = write!(out, " {name}={left}ms");
        }
    }
}

/// Where and as what a refusal is told.
fn refusal(why: Failure) -> (u64, &'static str, &'static str) {
    match why {
        Failure::HeaderProtection => (RMHP, "src/quic_rx.c:99", "HP removing failed"),
        Failure::AeadLimit => (RXPKT, "src/quic_rx.c:200", "AEAD integrity limit reached"),
        Failure::CryptoTooLarge => (PRSHPKT, "src/quic_rx.c:771", "CRYPTO frame too large"),
        Failure::Unauthorized => (PRSFRM, "src/quic_rx.c:971", "unauthorized frame"),
        Failure::MalformedType => (PRSFRM, "src/quic_frame.c:1241", "malformed frame type"),
        Failure::NewTokenFromClient => (
            PRSHPKT,
            "src/quic_rx.c:1034",
            "reject NEW_TOKEN frame emitted by client",
        ),
        Failure::HandshakeDoneFromClient => (
            PRSHPKT,
            "src/quic_rx.c:1271",
            "non accepted QUIC_FT_HANDSHAKE_DONE frame",
        ),
        Failure::Ack(AckFault::Gap) => (PRSAFRM, "src/quic_rx.c:583", "quic_dec_int(gap) failed"),
        Failure::Ack(AckFault::Range) => (
            PRSAFRM,
            "src/quic_rx.c:595",
            "quic_dec_int(ack_range) failed",
        ),
        Failure::Ack(AckFault::Ecn) => (
            PRSAFRM,
            "src/quic_rx.c:620",
            "error on parsing ACK ECN fields",
        ),
        Failure::NotParsed => (
            RXPKT,
            "src/quic_rx.c:1479",
            "packet parsing failed -> dropped",
        ),
        Failure::StopSending => (
            PRSHPKT,
            "src/quic_rx.c:1022",
            "qcc_recv_stop_sending() failed",
        ),
        Failure::Stream => (PRSHPKT, "src/quic_rx.c:1118", "qc_handle_strm_frm() failed"),
        Failure::MaxStreamData => (
            PRSHPKT,
            "src/quic_rx.c:1135",
            "qcc_recv_max_stream_data() failed",
        ),
        Failure::MaxStreams => (
            PRSHPKT,
            "src/quic_rx.c:1156",
            "qcc_recv_max_streams() failed",
        ),
        Failure::ParametersMalformed => (
            TRANSP_PARAMS,
            "src/quic_tp.c:778",
            "error on transport parameters decoding",
        ),
        Failure::ParametersInvalid => (
            TRANSP_PARAMS,
            "src/quic_tp.c:783",
            "invalid transport parameter value",
        ),
        Failure::NoAlpn => (IO_CB, "src/quic_ssl.c:902", "No negotiated ALPN"),
        Failure::RetransmissionLimit => (
            PRSAFRM,
            "src/quic_rx.c:438",
            "retransmission limit reached, closing the connection",
        ),
    }
}

#[inline]
pub(crate) fn on(shared: &Shared) -> bool {
    shared.logs.trace.on(SOURCE)
}

/// What the callbacks of `quic_cc_newreno.c` and `quic_cc_cubic.c` say
/// before and after an event, by the state which takes it.
fn congestion(shared: &Shared, ids: Ids, start: &str, step: &CcStep) {
    let since = |at: u32| step.now.wrapping_sub(at) as i32;
    let cubic = step.before.cubic;
    let [enter, leave] = match (cubic, step.before.phase) {
        (true, Phase::SlowStart) => ["src/quic_cc_cubic.c:448", "src/quic_cc_cubic.c:486"],
        (true, Phase::Avoidance) => ["src/quic_cc_cubic.c:496", "src/quic_cc_cubic.c:523"],
        (true, Phase::Conservative) => ["src/quic_cc_cubic.c:533", "src/quic_cc_cubic.c:585"],
        (true, Phase::Recovery) => ["src/quic_cc_cubic.c:595", "src/quic_cc_cubic.c:620"],
        (false, Phase::SlowStart) => ["src/quic_cc_newreno.c:85", "src/quic_cc_newreno.c:103"],
        (false, Phase::Recovery) => ["src/quic_cc_newreno.c:150", "src/quic_cc_newreno.c:176"],
        (false, _) => ["src/quic_cc_newreno.c:114", "src/quic_cc_newreno.c:139"],
    };
    let name = if cubic { "CC cubic" } else { "CC reno" };
    let event = match step.event {
        CcEvent::Ack { acked, time_sent } => {
            format!(" event=ack acked={acked} time_sent:{}ms", since(time_sent))
        }
        CcEvent::Loss { time_sent } => format!(" event=loss time_sent={}ms", since(time_sent)),
    };
    let state = |s: &CcState| {
        let started = match s.recovery_start {
            0 => -1,
            at => since(at),
        };
        // newreno prints the threshold unsigned, cubic as an `int`.
        let ssthresh = if s.cubic {
            i64::from(s.ssthresh as i32)
        } else {
            i64::from(s.ssthresh)
        };
        let mut out = format!(
            " state={} cwnd={} cwnd_last_max={} ssthresh={ssthresh} rpst={started}ms",
            s.phase.name(),
            s.cwnd,
            s.cwnd_last_max,
        );
        if !s.cubic {
            let _ = write!(out, " pktloss={}", step.lost_packets);
        }
        out
    };
    let line = |at, text: String| write(shared, ids, level::PROTO, CC, at, &text);
    let recovering = step.before.phase == Phase::Recovery;
    let mut first = format!("{name}{start}{event}");
    // One line of C has both.
    if cubic && recovering {
        first.push_str(&state(&step.before));
    }
    line(enter, first);
    // Acknowledged, but sent before the recovery period began.
    if recovering
        && matches!(step.event, CcEvent::Ack { .. })
        && step.after.phase == Phase::Recovery
    {
        let (at, what) = if cubic {
            (
                "src/quic_cc_cubic.c:604",
                "CC cubic (still in recov. period)",
            )
        } else {
            (
                "src/quic_cc_newreno.c:159",
                "CC reno (still in recovery period)",
            )
        };
        let event = if cubic { "" } else { event.as_str() };
        line(at, format!("{what}{start}{event}"));
    }
    // The last line of newreno's recovery repeats the event.
    let last = if !cubic && recovering {
        event.clone()
    } else {
        state(&step.after)
    };
    line(leave, format!("{name}{start}{last}"));
}

/// What `quic_loss_pktns()` and `quic_pto_pktns()` say when the timer has
/// expired.
fn timer_spaces(shared: &Shared, ids: Ids, start: &str, view: &TimerView, now: u32) {
    for space in 0..3 {
        let s = &view.spaces[space];
        if s.in_flight == 0 {
            continue;
        }
        let tole = s.last_eliciting.wrapping_sub(now) as i32;
        let text = format!(
            "TX loss pktns{start} pktns={} pp={} if={} tole={tole}ms",
            ['I', 'H', 'A'][space],
            s.probes,
            s.in_flight
        );
        write(shared, ids, level::PROTO, SPTO, "src/quic_loss.c:65", &text);
    }
}

/// What `qc_set_timer()`, `quic_loss_pktns()` and `quic_pto_pktns()` say.
/// `before` is what the timer held until now.
fn set_timer(
    shared: &Shared,
    ids: Ids,
    start: &str,
    view: &TimerView,
    listed: [bool; 3],
    [before, now]: [u32; 2],
) {
    // A timer which is not set is the tick 0, and `now_ms` of C starts 20 s
    // before its ticks wrap.
    let unset = 20_000u32.wrapping_sub(shared.started.elapsed().as_millis() as u32) as i32;
    let left = |at: u32| match at {
        0 => unset,
        at => at.wrapping_sub(now) as i32,
    };
    let proto = |events, at, what: &str, fields: String| {
        let text = format!("{what}{start}{fields}");
        write(shared, ids, level::PROTO, events, at, &text);
    };
    // The fields of a packet number space, with what the two sources of the
    // lines add to them.
    let fields = |space: usize, pto: bool, duration: Option<u32>| {
        let s = &view.spaces[space];
        let mut out = format!(" pktns={} pp={}", ['I', 'H', 'A'][space], s.probes);
        if s.in_flight != 0 {
            let _ = write!(out, " if={}", s.in_flight);
        }
        if s.loss_time != 0 {
            let _ = write!(out, " loss_time={}ms", left(s.loss_time));
        }
        if pto {
            if s.last_eliciting != 0 {
                let _ = write!(out, " tole={}ms", left(s.last_eliciting));
            }
            if let Some(duration) = duration {
                let _ = write!(out, " dur={}ms", duration as i32);
            }
        }
        out
    };
    let fields_of = |space: usize| fields(space, false, None);
    let ifae = view.ifae_packets;
    let text = format!(" ifae_pkts={ifae} expire={}ms", left(before));
    proto(STIMER, "src/quic_conn.c:188", "set timer", text);
    let first = listed.iter().position(|&l| l).unwrap_or(2);
    for space in (0..3).filter(|&s| listed[s]) {
        let at = "src/quic_loss.c:65";
        proto(SPTO, at, "TX loss pktns", fields(space, true, None));
    }
    let expire = format!(" expire={}ms", left(view.timer));
    let chosen = if let Some(space) = view.loss {
        Some(space as usize)
    } else if view.limited {
        let at = "src/quic_conn.c:207";
        proto(STIMER, at, "anti-amplification reached", expire.clone());
        Some(first)
    } else if view.cancelled {
        let at = "src/quic_conn.c:213";
        proto(STIMER, at, "timer cancellation", expire.clone());
        Some(first)
    } else {
        for space in (0..3).filter(|&s| view.weighed[s]) {
            let at = "src/quic_loss.c:138";
            proto(SPTO, at, "TX PTO", fields(space, true, None));
        }
        let chosen = view.probe.map_or(first, |space| space as usize);
        let at = "src/quic_loss.c:147";
        let text = fields(chosen, true, Some(view.duration));
        proto(SPTO, at, "TX PTO", text);
        Some(chosen)
    };
    let fields = chosen.map(fields_of).unwrap_or_default();
    let text = format!("{fields}{expire}");
    proto(STIMER, "src/quic_conn.c:236", "set timer", text);
}

fn write(shared: &Shared, ids: Ids, level: usize, events: u64, at: &'static str, text: &str) {
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function: None,
    };
    trace::write(shared, &place, &ids.context(), |_, line| {
        line.extend_from_slice(text.as_bytes());
    });
}

/// [`about`] a connection of a listener which has no idle timer yet.
fn unarmed(ids: Ids, facts: &Facts) -> String {
    let timer = format!("idle_timer_task@0x{:x}", ids.qc() + 1);
    about(ids, facts, false).replace(&timer, "idle_timer_task@(nil)")
}

/// `quic_transport_params_dump()`, after the line's own text and the
/// connection.
fn parameters(out: &mut String, p: &TransportParameters) {
    let hex = |out: &mut String, name: &str, cid: &[u8]| {
        out.push_str(name);
        for byte in cid {
            let _ = write!(out, "{byte:02x}");
        }
    };
    if let Some(cid) = p.original_destination_connection_id
        && !cid.is_empty()
    {
        hex(out, " odcid=", &cid);
    }
    let source = p.initial_source_connection_id;
    hex(out, " iscid=", source.as_ref().map_or(&[], |cid| cid));
    if !p.retry_source_connection_id.is_empty() {
        hex(out, "  rscid=", &p.retry_source_connection_id);
    }
    let _ = write!(
        out,
        "\n    midle_timeout={}ms mudp_payload_sz={} ack_delay_exp={} mack_delay={}ms \
         act_cid_limit={}\n    md={} msd_bidi_l={} msd_bidi_r={} msd_uni={} ms_bidi={} ms_uni={}\n",
        p.max_idle_timeout,
        p.max_udp_payload_size,
        p.ack_delay_exponent,
        p.max_ack_delay,
        p.active_connection_id_limit,
        p.initial_max_data,
        p.initial_max_stream_data_bidi_local,
        p.initial_max_stream_data_bidi_remote,
        p.initial_max_stream_data_uni,
        p.initial_max_streams_bidi,
        p.initial_max_streams_uni,
    );
    let flags = [
        (p.disable_active_migration, "no_act_migr"),
        (p.stateless_reset_token.is_some(), "stless_rst_tok"),
    ];
    let set: Vec<&str> = flags.iter().filter(|f| f.0).map(|f| f.1).collect();
    if !set.is_empty() {
        let _ = write!(out, "    ({})", set.join(","));
    }
    if p.chosen_version != 0 {
        let _ = write!(out, "    versions:chosen=0x{:08x}", p.chosen_version);
        if let Some(version) = p.negotiated_version {
            let _ = write!(out, ",negotiated=0x{:08x}", version.wire());
        }
    }
}

/// The parameters one side of a connection has told.
pub(crate) fn local_parameters(
    shared: &Shared,
    ids: Ids,
    facts: &Facts,
    params: &TransportParameters,
) {
    let mut text = format!("\nRX(local) transp. params.{}", unarmed(ids, facts));
    parameters(&mut text, params);
    let at = "src/quic_tp.c:903";
    write(shared, ids, level::PROTO, TRANSP_PARAMS, at, &text);
}

/// A connection of a listener gets a socket of its own (`qc_new_conn()`).
pub(crate) fn own_socket(shared: &Shared, ids: Ids, facts: &Facts, cids: [Cid; 3]) {
    let about = unarmed(ids, facts);
    let mut text = format!("Allocate a socket for QUIC connection{about}");
    for (name, cid) in ["\n  odcid", "\n   dcid", "\n   scid"].iter().zip(cids) {
        let bytes: &[u8] = &cid;
        let _ = write!(text, "{name}({}", bytes.len());
        if !bytes.is_empty() {
            text.push(',');
        }
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text.push(')');
    }
    write(
        shared,
        ids,
        level::USER,
        INIT,
        "src/quic_conn.c:1312",
        &text,
    );
}

/// A `quic-initial` rule has the datagram of a new client dropped.
pub(crate) fn dropped_by_rules(shared: &Shared, ids: Ids, version: Version) {
    let text = format!(
        "drop datagram on quic-initial rules ver=0x{:08x}",
        version.wire()
    );
    write(shared, ids, level::USER, LPKT, "src/quic_rx.c:1977", &text);
}

/// ` : qc@...`, which every line about a connection goes on with.
fn about(ids: Ids, facts: &Facts, back: bool) -> String {
    let side = if back { 'B' } else { 'F' };
    let mut out = format!(
        " : qc@0x{:x}({side}) idle_timer_task@0x{:x} flags=0x0",
        ids.qc(),
        ids.qc() + 1
    );
    // Once the connection is one of the proxy's.
    if facts.accepted.get() {
        let _ = write!(out, " conn@0x{:x}(err_code=0 flags=0x0)", ids.qcc());
    }
    out
}

fn kind(packet_type: PacketType) -> (u8, &'static str) {
    match packet_type {
        PacketType::Initial => (0, "long"),
        PacketType::ZeroRtt => (1, "long"),
        PacketType::Handshake => (2, "long"),
        PacketType::Retry => (3, "long"),
        PacketType::OneRtt => (4, "short"),
    }
}

fn state_name(state: State, back: bool) -> &'static str {
    match (state, back) {
        (State::Initial, false) => "SI",
        (State::Initial, true) => "CI",
        (State::Handshake, false) => "SH",
        (State::Handshake, true) => "CH",
        (State::Complete, _) => "HCP",
        (State::Confirmed, _) => "HCF",
    }
}

fn space_char(space: Space) -> char {
    match space {
        Space::Initial => 'I',
        Space::Handshake => 'H',
        Space::Application => 'A',
    }
}

/// `chunk_frm_appendf()`: the name of a frame and, with `fields`, what it says.
fn frame(out: &mut String, frame: &Frame<'_>, fields: bool) {
    let name = match frame {
        Frame::Padding { .. } => "PADDING",
        Frame::Ping => "PING",
        Frame::Ack(_) => "ACK",
        Frame::ResetStream { .. } => "RESET_STREAM",
        Frame::StopSending { .. } => "STOP_SENDING",
        Frame::Crypto { .. } => "CRYPTO",
        Frame::NewToken { .. } => "NEW_TOKEN",
        Frame::Stream(_) => "STREAM",
        Frame::MaxData { .. } => "MAX_DATA",
        Frame::MaxStreamData { .. } => "MAX_STREAM_DATA",
        Frame::MaxStreams {
            bidirectional: true,
            ..
        } => "MAX_STREAMS_BIDI",
        Frame::MaxStreams { .. } => "MAX_STREAMS_UNI",
        Frame::DataBlocked { .. } => "DATA_BLOCKED",
        Frame::StreamDataBlocked { .. } => "STREAM_DATA_BLOCKED",
        Frame::StreamsBlocked {
            bidirectional: true,
            ..
        } => "STREAMS_BLOCKED_BIDI",
        Frame::StreamsBlocked { .. } => "STREAMS_BLOCKED_UNI",
        Frame::NewConnectionId(_) => "NEW_CONNECTION_ID",
        Frame::RetireConnectionId { .. } => "RETIRE_CONNECTION_ID",
        Frame::PathChallenge(_) => "PATH_CHALLENGE",
        Frame::PathResponse(_) => "PATH_RESPONSE",
        Frame::ConnectionClose { .. } => "CONNECTION_CLOSE",
        Frame::ConnectionCloseApp { .. } => "CONNECTION_CLOSE_APP",
        Frame::HandshakeDone => "HANDSHAKE_DONE",
        Frame::QxTransportParameters(_) => "UNKNOWN",
    };
    out.push(' ');
    out.push_str(name);
    // The last hex digit of a STREAM type says which fields it has.
    if let Frame::Stream(_) = frame {
        let _ = write!(out, "_{:X}", frame.frame_type());
    }
    if !fields {
        return;
    }
    let _ = match frame {
        Frame::Crypto { offset, data } => write!(out, " cfoff={offset} cflen={}", data.len()),
        Frame::ResetStream {
            id,
            code,
            final_size,
        } => write!(
            out,
            " id={id} app_error_code={code} final_size={final_size}"
        ),
        Frame::StopSending { id, code } => write!(out, " id={id} app_error_code={code}"),
        Frame::Stream(s) => write!(
            out,
            " uni={} fin={} id={} off={} len={}",
            u8::from(s.id & 2 != 0),
            u8::from(s.fin),
            s.id,
            s.offset,
            s.data.len()
        ),
        Frame::MaxData { max } => write!(out, " max_data={max}"),
        Frame::MaxStreamData { id, max } => write!(out, " id={id} max_stream_data={max}"),
        Frame::MaxStreams { max, .. } => write!(out, " max_streams={max}"),
        Frame::DataBlocked { limit } | Frame::StreamsBlocked { limit, .. } => {
            write!(out, " limit={limit}")
        }
        Frame::StreamDataBlocked { id, limit } => write!(out, " id={id} limit={limit}"),
        Frame::RetireConnectionId { sequence } => write!(out, " seq_num={sequence}"),
        Frame::ConnectionClose {
            code,
            frame_type,
            reason,
        } => write!(
            out,
            " error_code={code} frame_type={frame_type} reason_phrase_len={}",
            reason.len()
        ),
        Frame::ConnectionCloseApp { code, reason } => {
            write!(out, " error_code={code} reason_phrase_len={}", reason.len())
        }
        _ => Ok(()),
    };
}

/// Tells of what a connection does. `back`: it is one to a server.
pub(crate) fn watch(shared: &Arc<Shared>, ids: Ids, facts: Rc<Facts>, back: bool) -> Watch {
    let shared = shared.clone();
    // The frames of the packets which are built and not sent.
    let built: RefCell<Vec<(Space, u64, String)>> = RefCell::default();
    let last = Last::default();
    let state = Cell::new(State::Initial);
    let closing = Cell::new(false);
    // TLS has failed and the alert is not set yet.
    let failed = Cell::new(false);
    // What `qc->timer` held when it was last told of.
    let expire = Cell::new(0);
    Rc::new(move |note| {
        let shared = &shared;
        let start = || about(ids, &facts, back);
        match note {
            Note::Arrived {
                packet_type,
                version,
            } => {
                let (number, form) = kind(packet_type);
                let mut parsed = format!(" pkt@0x{:x} type=0x{number:02x} {form}", ids.qc() + 2);
                if let Some(version) = version {
                    let _ = write!(parsed, " ver=0x{:08x}", version.wire());
                }
                let (header, at) = match packet_type {
                    PacketType::OneRtt => ("RX short header packet", "src/quic_rx.c:2355"),
                    _ => ("long header packet received", "src/quic_rx.c:2131"),
                };
                write(shared, ids, level::PROTO, LPKT, at, header);
                let text = format!("RX pkt parsed{parsed}");
                write(shared, ids, level::PROTO, LPKT, "src/quic_rx.c:2381", &text);
                let text = format!("RX pkt{}{parsed}", start());
                write(shared, ids, level::PROTO, LPKT, "src/quic_rx.c:2485", &text);
            }
            Note::Discarded(space) => {
                let (text, events, at) = match space {
                    Space::Initial => ("discarding Initial pktns", PRSHPKT, "src/quic_conn.c:951"),
                    Space::Handshake => {
                        ("discarding Handshake pktns", PHPKTS, "src/quic_conn.c:865")
                    }
                    Space::Application => return,
                };
                let text = format!("{text}{}", start());
                write(shared, ids, level::PROTO, events, at, &text);
            }
            Note::TimedOut => {
                let text = format!("idle timer task running{}", start());
                let at = "src/quic_conn.c:1845";
                write(shared, ids, level::PROTO, IDLE_TIMER, at, &text);
            }
            Note::Undecryptable {
                packet_type,
                number: pn,
            } => {
                let el = match packet_type {
                    PacketType::Initial => 'I',
                    PacketType::Handshake => 'H',
                    _ => 'A',
                };
                let text = format!(
                    "packet decryption failed -> dropped{} pkt@0x{:x} el={el} pn={pn}",
                    start(),
                    ids.qc() + 2
                );
                let failed = format!("quic_tls_decrypt() failed{}", start());
                let at = "src/quic_rx.c:188";
                write(shared, ids, level::ERROR, RXPKT, at, &failed);
                let at = "src/quic_rx.c:1473";
                write(shared, ids, level::ERROR, RXPKT, at, &text);
            }
            Note::Failed(why) => {
                let (events, at, text) = refusal(why);
                let mut text = format!("{text}{}", start());
                let (el, pn) = last.packet.get();
                let pkt = ids.qc() + 2;
                match why {
                    Failure::HeaderProtection => {
                        let _ = write!(text, " pkt@0x{pkt:x}");
                    }
                    Failure::NotParsed => {
                        let _ = write!(text, " pkt@0x{pkt:x} el={el} pn={pn}");
                    }
                    Failure::NoAlpn => {
                        let _ = write!(text, " state={}", state_name(state.get(), back));
                    }
                    _ => {}
                }
                write(shared, ids, level::ERROR, events, at, &text);
                if why == Failure::HeaderProtection {
                    // The caller of `qc_do_rm_hp()` says so too.
                    let text = format!("RX hp removing error{} pkt@0x{pkt:x}", start());
                    let at = "src/quic_rx.c:1389";
                    write(shared, ids, level::ERROR, RMHP, at, &text);
                }
            }
            Note::HpRemoved {
                packet_type,
                number_length,
                number: pn,
                header_length,
                length,
                key_phase,
            } => {
                let el = level_char(packet_type);
                last.packet.set((el, pn));
                let kp = key_phase.map_or(String::new(), |kp| format!(" kp={}", u8::from(kp)));
                let text = format!(
                    "RX hp removed{} pkt@0x{:x}{kp} el={el} pnl={number_length} pn={pn} \
                     aadlen={header_length} flags=0x0 len={length}",
                    start(),
                    ids.qc() + 2
                );
                let at = "src/quic_rx.c:1699";
                write(shared, ids, level::PROTO, TRMHP, at, &text);
            }
            Note::Building {
                space,
                probes,
                window,
                in_flight,
                space_in_flight,
                probing,
                ack_due,
            } => {
                last.path.set((probes, window, in_flight));
                let el = match space {
                    Space::Initial => 'I',
                    Space::Handshake => 'H',
                    Space::Application => 'A',
                };
                // C's flags of the space and the offset of what has arrived
                // of CRYPTO data are not there.
                let text = format!(
                    "TX prep pkts{} qel={el} flags=0x0 state={} ack?{} pto_count={probes} \
                     cwnd={window} ppif={in_flight} pif={in_flight} if={space_in_flight} \
                     pp={probing}",
                    start(),
                    state_name(state.get(), back),
                    u8::from(ack_due)
                );
                let at = "src/quic_tx.c:722";
                write(shared, ids, level::PROTO, PHPKTS, at, &text);
                let text = format!(
                    "TX pkt build{} qel={el} flags=0x0 pto_count={probes} cwnd={window} \
                     ppif={in_flight} pif={in_flight} if={space_in_flight} pp={probing}",
                    start()
                );
                let at = "src/quic_tx.c:2389";
                write(shared, ids, level::PROTO, TXPKT, at, &text);
            }
            Note::Datagram => {
                let (probes, window, in_flight) = last.path.get();
                let text = format!(
                    "TX dgram{} pto_count={probes} cwnd={window} ppif={in_flight} pif={in_flight}",
                    start()
                );
                let at = "src/quic_tx.c:364";
                write(shared, ids, level::PROTO, SPPKTS, at, &text);
            }
            Note::Migration(refused) => {
                let (level, at, what) = match refused {
                    Some(MigrationRefused::Disabled) => (
                        level::ERROR,
                        "src/quic_conn.c:1465",
                        "Active migration was disabled, datagram dropped",
                    ),
                    Some(MigrationRefused::Handshake) => (
                        level::STATE,
                        "src/quic_conn.c:1477",
                        "Connection migration during handshake rejected",
                    ),
                    None => (
                        level::STATE,
                        "src/quic_conn.c:1494",
                        "Connection migration detected, allocate a new connection socket",
                    ),
                };
                let text = format!("{what}{}", start());
                write(shared, ids, level, LPKT, at, &text);
                if refused.is_some() {
                    let text = format!(
                        "error during connection migration, datagram dropped{}",
                        start()
                    );
                    let at = "src/quic_rx.c:2699";
                    write(shared, ids, level::ERROR, LPKT, at, &text);
                }
            }
            Note::Path(PathNote::Congestion(step)) => congestion(shared, ids, &start(), &step),
            Note::Path(PathNote::Rtt {
                sample,
                ack_delay,
                before,
                after,
            }) => {
                let start = start();
                let known = |r: &Rtt| {
                    format!(
                        " srtt={}ms rttvar={}ms min_rtt={}ms",
                        r.smoothed, r.variation, r.min
                    )
                };
                let text = format!(
                    "TX loss srtt update{start} rtt_sample={sample}ms ack_delay={ack_delay}ms{}",
                    known(&before)
                );
                write(
                    shared,
                    ids,
                    level::PROTO,
                    RTTUPDT,
                    "src/quic_loss.c:24",
                    &text,
                );
                let text = format!("TX loss srtt update{start}{}", known(&after));
                write(
                    shared,
                    ids,
                    level::PROTO,
                    RTTUPDT,
                    "src/quic_loss.c:47",
                    &text,
                );
            }
            Note::TimerFired { view, now } => {
                let ifae = view.ifae_packets;
                let text = format!("process timer{} ifae_pkts={ifae}", start());
                write(
                    shared,
                    ids,
                    level::PROTO,
                    PTIMER,
                    "src/quic_conn.c:996",
                    &text,
                );
                timer_spaces(shared, ids, &start(), &view, now);
                last.initial_in_flight.set(view.spaces[0].in_flight != 0);
            }
            Note::TimerServed {
                space,
                probes,
                probe,
                initial_allowed,
            } => {
                let start = start();
                let initial_in_flight = last.initial_in_flight.get();
                let state_line = |at, what: &str| {
                    let text = format!("{what}{start}");
                    write(shared, ids, level::STATE, TXPKT, at, &text);
                };
                let initial = "needs to probe Initial packet number space";
                let handshake = "needs to probe Handshake packet number space";
                let one_rtt = "needs to probe 01RTT packet number space";
                let cannot = "Cannot probe Initial packet number space";
                // The space which is due comes first.
                if space == Some(Space::Handshake) {
                    if probe[1] {
                        state_line("src/quic_conn.c:1041", handshake);
                    }
                    if probe[0] {
                        state_line("src/quic_conn.c:1047", initial);
                    } else if probe[1] && initial_in_flight && !initial_allowed {
                        state_line("src/quic_conn.c:1050", cannot);
                    }
                } else {
                    if probe[0] {
                        state_line("src/quic_conn.c:1029", initial);
                    } else if space == Some(Space::Initial) && !initial_allowed {
                        state_line("src/quic_conn.c:1032", cannot);
                    }
                    if probe[1] {
                        state_line("src/quic_conn.c:1037", handshake);
                    }
                }
                if probe[2] {
                    state_line("src/quic_conn.c:1058", one_rtt);
                }
                let mut text = format!("process timer{start}");
                if let Some(space) = space {
                    let letter = ['I', 'H', 'A'][space as usize];
                    let _ = write!(text, " pktns={letter} pp={probes}");
                }
                write(
                    shared,
                    ids,
                    level::PROTO,
                    PTIMER,
                    "src/quic_conn.c:1075",
                    &text,
                );
            }
            Note::Retransmitting => {
                let text = format!("retransmission needed{}", start());
                write(
                    shared,
                    ids,
                    level::STATE,
                    IO_CB,
                    "src/quic_conn.c:591",
                    &text,
                );
            }
            Note::Probed(space) => {
                let (name, at) = match space {
                    Space::Initial => ("Initial", "src/quic_tx.c:1214"),
                    Space::Handshake => ("Handshake", "src/quic_tx.c:1240"),
                    Space::Application => ("01RTT", "src/quic_tx.c:1273"),
                };
                let text = format!(
                    "no more need to probe {name} packet number space{}",
                    start()
                );
                write(shared, ids, level::STATE, TXPKT, at, &text);
            }
            Note::Duplicating {
                space,
                number,
                probes,
                window,
                in_flight,
                acknowledges,
                length,
                received,
                built,
            } => {
                // Initial and Handshake packets are taken by the other of
                // the two functions, whose lines say less.
                let letter = ['I', 'H', 'A'][space as usize];
                let one_rtt = space == Space::Application;
                let (at, text) = if one_rtt {
                    let text = format!("qc_prep_fast_retrans(): --> pn={number} (0 0 0)");
                    ("src/quic_retransmit.c:165", text)
                } else {
                    let text = format!("qc_prep_hdshk_fast_retrans(): --> pn={number} (0 0)");
                    ("src/quic_retransmit.c:224", text)
                };
                write(shared, ids, level::PROTO, SPPKTS, at, &text);
                if one_rtt {
                    // What the packet held is not said.
                    let ack = if acknowledges { " ack" } else { "" };
                    let text = format!(
                        "duplicating packet{} pto_count={probes} cwnd={window} ppif={in_flight} \
                         pif={in_flight}{ack} pn={number}({letter}) iflen={length} \
                         bytes.rx={received} bytes.tx={built}",
                        start()
                    );
                    let at = "src/quic_retransmit.c:188";
                    write(shared, ids, level::PROTO, SPPKTS, at, &text);
                } else {
                    let text = format!("duplicating packet{} {number}", start());
                    let at = "src/quic_retransmit.c:267";
                    write(shared, ids, level::PROTO, PRSAFRM, at, &text);
                }
            }
            Note::SetTimer { view, listed, now } => {
                let before = expire.replace(view.timer);
                set_timer(shared, ids, &start(), &view, listed, [before, now]);
            }
            Note::Arming { probe, after } => {
                // `TRACE_PRINTF`, which says nothing of the connection.
                let text = format!("qc_idle_timer_do_rearm(): quic_pto={probe} expire={after}");
                let at = "src/quic_conn.c:1770";
                write(shared, ids, level::PROTO, IDLE_TIMER, at, &text);
            }
            Note::PeerRefused {
                probes,
                window,
                in_flight,
            } => {
                let text = "qc_rcv_buf(): UDP recv failure errno=111 (Connection refused)";
                write(shared, ids, level::USER, RCV, "src/quic_sock.c:921", text);
                let text = format!(
                    "recvmsg fatal error{} pto_count={probes} cwnd={window} ppif={in_flight} \
                     pif={in_flight}",
                    // The mux has let go of a connection which is closing.
                    if facts.state.get() == qcm::APP_NULL {
                        about(ids, &Facts::default(), back)
                    } else {
                        start()
                    }
                );
                // Whichever of the three I/O callbacks runs the connection.
                let (at, events) = if closing.get() {
                    ("src/quic_conn.c:670", IO_CB)
                } else if state.get() < State::Complete {
                    ("src/quic_conn.c:825", IO_CB)
                } else {
                    ("src/quic_conn.c:575", SPPKTS)
                };
                write(shared, ids, level::ERROR, events, at, &text);
            }
            Note::Armed { ack, armed, timers } => {
                let line = match (ack, armed) {
                    (true, true) => ("src/quic_conn.c:1783", "ack timer armed"),
                    (true, false) => return,
                    (false, _) => ("src/quic_conn.c:1791", "idle timer armed"),
                };
                let mut text = format!("{}{}", line.1, start());
                timer_values(&mut text, timers);
                write(shared, ids, level::PROTO, IDLE_TIMER, line.0, &text);
            }
            Note::AckRange { largest, smallest } => {
                let text = format!("RX ack range{} {largest}..{smallest}", start());
                let at = "src/quic_rx.c:572";
                write(shared, ids, level::PROTO, PRSAFRM, at, &text);
            }
            Note::PeerParameters(params) => {
                let mut text = format!("\nTX(remote) transp. params.{}", start());
                parameters(&mut text, params);
                let at = "src/quic_tp.c:840";
                write(shared, ids, level::PROTO, TRANSP_PARAMS, at, &text);
            }
            Note::AlertSet => {
                let text = format!("Alert set{}", start());
                let at = "src/quic_conn.c:265";
                write(shared, ids, level::STATE, SSLALERT, at, &text);
                // What `qc_ssl_do_hanshake()` then says of the failure.
                if failed.take() {
                    let (at, text) = if state.get() < State::Complete {
                        let name = state_name(state.get(), back);
                        let text =
                            format!("SSL handshake error{} state={name}  ssl_err=1", start());
                        ("src/quic_ssl.c:837", text)
                    } else {
                        let text = format!("SSL post handshake error{}", start());
                        ("src/quic_ssl.c:983", text)
                    };
                    write(shared, ids, level::ERROR, IO_CB, at, &text);
                }
            }
            Note::TlsAlert { alert, state } => {
                failed.set(true);
                let el = match state {
                    State::Initial => 'I',
                    State::Handshake => 'H',
                    _ => 'A',
                };
                let text = format!("Received TLS alert{} alert=0x{alert:02x} el={el}", start());
                let at = "src/quic_ssl.c:166";
                write(shared, ids, level::PROTO, SSLALERT, at, &text);
            }
            Note::Taken {
                packet_type,
                version,
                number: pn,
            } => {
                let (number, form) = kind(packet_type);
                let mut text = format!(
                    "RX pkt{} pkt@0x{:x} type=0x{number:02x} {form} pn={pn}",
                    start(),
                    ids.qc() + 2
                );
                if let Some(version) = version {
                    let _ = write!(text, " ver=0x{:08x}", version.wire());
                }
                write(shared, ids, level::PROTO, LPKT, "src/quic_rx.c:2559", &text);
            }
            Note::Received(f) => {
                // C's parser does not tell of padding.
                if matches!(f, Frame::Padding { .. }) {
                    return;
                }
                let mut text = format!("RX frm{}", start());
                frame(&mut text, f, true);
                write(
                    shared,
                    ids,
                    level::PROTO,
                    PSTRM,
                    "src/quic_frame.c:1291",
                    &text,
                );
            }
            Note::State(now) => {
                state.set(now);
                let state = now;
                let name = state_name(state, back);
                let text = format!("connection state{} state={name}", start());
                write(
                    shared,
                    ids,
                    level::PROTO,
                    IO_CB,
                    "src/quic_conn.c:799",
                    &text,
                );
                if state >= State::Complete {
                    let text = format!("SSL handshake OK{} state={name}", start());
                    write(
                        shared,
                        ids,
                        level::PROTO,
                        IO_CB,
                        "src/quic_ssl.c:896",
                        &text,
                    );
                }
                let text = format!("connection handshake state{} state={name}", start());
                write(
                    shared,
                    ids,
                    level::STATE,
                    IO_CB,
                    "src/quic_conn.c:572",
                    &text,
                );
            }
            Note::Built {
                space,
                number,
                frames,
            } => {
                let mut list = String::new();
                for (at, f) in frames.enumerate() {
                    if matches!(f, Frame::Padding { .. }) {
                        continue;
                    }
                    let mut text = format!("TX frm{}", start());
                    frame(&mut text, &f, false);
                    write(
                        shared,
                        ids,
                        level::PROTO,
                        BFRM,
                        "src/quic_frame.c:1320",
                        &text,
                    );
                    // The packet keeps no ACK frame.
                    if !matches!(f, Frame::Ack(_)) {
                        let _ = write!(list, " frm@0x{:x}", ids.qc() + 3 + at);
                        frame(&mut list, &f, true);
                    }
                }
                let text = format!("TX pkt built{} pn={number}{list}", start());
                write(
                    shared,
                    ids,
                    level::PROTO,
                    TXPKT,
                    "src/quic_tx.c:2473",
                    &text,
                );
                let mut built = built.borrow_mut();
                if built.len() >= 16 {
                    built.remove(0);
                }
                built.push((space, number, list));
            }
            Note::Sent {
                space,
                number,
                length,
                ack,
                probes,
                window,
                in_flight,
                sent_bytes,
                received_bytes,
            } => {
                let mut built = built.borrow_mut();
                let list = built
                    .iter()
                    .position(|b| (b.0, b.1) == (space, number))
                    .map(|at| built.remove(at).2)
                    .unwrap_or_default();
                let ack = if ack { " ack" } else { "" };
                let text = format!(
                    "TX pkt{} pto_count={probes} cwnd={window} ppif={in_flight} pif={in_flight}{ack} \
                     pn={number}({}) iflen={length} bytes.rx={received_bytes} \
                     bytes.tx={sent_bytes}{list}",
                    start(),
                    space_char(space),
                );
                write(
                    shared,
                    ids,
                    level::PROTO,
                    SPPKTS,
                    "src/quic_tx.c:500",
                    &text,
                );
            }
            Note::Lost { space, number } => {
                let text = format!(
                    "TX loss{} pktns={} lost_pkts: {number}",
                    start(),
                    space_char(space)
                );
                write(
                    shared,
                    ids,
                    level::PROTO,
                    PKTLOSS,
                    "src/quic_loss.c:248",
                    &text,
                );
            }
            Note::Closing => {
                closing.set(true);
                let text = format!("setting immediate close{}", start());
                write(
                    shared,
                    ids,
                    level::STATE,
                    CLOSE,
                    "src/quic_conn.c:249",
                    &text,
                );
            }
            Note::Draining => {
                let text = format!("Entering draining state{}", start());
                write(
                    shared,
                    ids,
                    level::STATE,
                    PRSHPKT,
                    "src/quic_rx.c:1253",
                    &text,
                );
            }
        }
    })
}

/// The connection has had its turn (`quic_conn_io_cb()`).
pub(crate) fn ssl_status(shared: &Shared, ids: Ids, facts: &Facts, back: bool, state: State) {
    let text = format!(
        "ssl status{} state={}",
        about(ids, facts, back),
        state_name(state, back)
    );
    write(
        shared,
        ids,
        level::PROTO,
        IO_CB,
        "src/quic_conn.c:984",
        &text,
    );
}

/// An Initial packet of a client which has no connection yet, with a token
/// or without (`qc_rx_pkt_handle()`'s listener part). C names no connection.
pub(crate) fn initial(shared: &Shared, version: Version, token: bool) {
    let (at, text) = if token {
        ("src/quic_rx.c:1953", "Initial with token")
    } else {
        ("src/quic_rx.c:1973", "Initial without token")
    };
    let text = format!("{text} ver=0x{:08x}", version.wire());
    write(shared, Ids::new(), level::PROTO, LPKT, at, &text);
}

/// What `quic_packet_read_long_header()` and `qc_parse_hd_form()` refuse in
/// a datagram of no connection.
pub(crate) fn bad_header(shared: &Shared, datagram: &[u8]) {
    // An Initial packet in a datagram which a client has not padded.
    if let [first, a, b, c, d, ..] = datagram
        && first & 0x80 != 0
        && datagram.len() < 1200
        && let Some(version) = Version::from_wire(u32::from_be_bytes([*a, *b, *c, *d]))
        && (first >> 4) & 0x3 == u8::from(version == Version::V2)
    {
        let text = "RX too short datagram with an Initial packet";
        write(
            shared,
            Ids::new(),
            level::PROTO,
            LPKT,
            "src/quic_rx.c:2299",
            text,
        );
    }
    let Some((at, text)) = header_fault(datagram) else {
        return;
    };
    write(shared, Ids::new(), level::ERROR, RXPKT, at, text);
}

fn header_fault(datagram: &[u8]) -> Option<(&'static str, &'static str)> {
    // The longest connection ID and, in a short header of ours, the only one.
    const LONGEST: usize = 20;
    const OURS: usize = 8;
    let (&first, rest) = datagram.split_first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let Some((version, rest)) = rest.split_first_chunk::<4>() else {
        return Some(("src/quic_rx.c:1774", "could not read the packet version"));
    };
    let Some((&length, rest)) = rest.split_first() else {
        return Some(("src/quic_rx.c:1583", "buffer data consumed"));
    };
    let length = usize::from(length);
    if length > LONGEST || rest.len() < length + 1 {
        return Some(("src/quic_rx.c:1591", "too long DCID"));
    }
    // Initial and 0-RTT packets name a connection ID of the client's choice.
    let version = u32::from_be_bytes(*version);
    let kind = (first >> 4) & 0x3;
    let first_flight = match version {
        0x6b33_43cf => kind == 1 || kind == 2,
        _ => kind == 0 || kind == 1,
    };
    if length != 0 && length != OURS && !first_flight && Version::from_wire(version).is_some() {
        return Some(("src/quic_rx.c:1603", "wrong DCID length"));
    }
    let (&other, rest) = rest.get(length..)?.split_first()?;
    let other = usize::from(other);
    (other > LONGEST || rest.len() < other).then_some(("src/quic_rx.c:1616", "too long SCID"))
}

/// A datagram could not be sent: what `qc_snd_buf()` and `qc_send_ppkts()`
/// say, or `quic_conn_closed_io_cb()` of a closing connection.
pub(crate) fn send_failed(shared: &Shared, ids: Ids, closing: bool, error: &std::io::Error) {
    let errno = error.raw_os_error().unwrap_or(0);
    let text = format!(
        "qc_snd_buf(): UDP send failure errno={errno} ({})",
        crate::checks::strerror(errno)
    );
    write(
        shared,
        ids,
        level::USER,
        SPPKTS,
        "src/quic_sock.c:810",
        &text,
    );
    let (at, events) = if closing {
        ("src/quic_conn.c:683", IO_CB)
    } else {
        ("src/quic_tx.c:389", SPPKTS)
    };
    let text = format!("sendto fatal error{}", about(ids, &Facts::default(), false));
    write(shared, ids, level::ERROR, events, at, &text);
}

/// An answer without a connection could not be sent.
pub(crate) fn answer_lost(shared: &Shared, retry: bool, reset: bool) {
    let lines: &[(&str, &str)] = if retry {
        &[
            ("src/quic_tx.c:1520", "Retry emission failed"),
            ("src/quic_rx.c:1992", "Error during Retry generation"),
        ]
    } else if reset {
        &[("src/quic_rx.c:2063", "stateless reset not sent")]
    } else {
        &[("src/quic_rx.c:2166", "VN packet not sent")]
    };
    for &(at, text) in lines {
        write(shared, Ids::new(), level::ERROR, TXPKT, at, text);
    }
}

/// What `quic_dgram_read()` answers without a connection: a Retry, or a
/// Stateless Reset for a packet which is not an Initial one. `version` is the
/// one in a long header.
pub(crate) fn answered(shared: &Shared, retry: bool, version: u32) {
    let (at, text) = if retry {
        ("src/quic_rx.c:1987", "Initial without token, sending retry")
    } else {
        (
            "src/quic_rx.c:2060",
            "RX non Initial pkt without connection",
        )
    };
    let mut text = text.to_owned();
    // A short header has no version.
    if version != 0 {
        let _ = write!(text, " ver=0x{version:08x}");
    }
    write(shared, Ids::new(), level::PROTO, LPKT, at, &text);
}

/// The Stateless Reset which answers `datagram` has left
/// (`send_stateless_reset()`). It names the connection ID of the packet.
pub(crate) fn reset_sent(shared: &Shared, datagram: &[u8]) {
    let dcid = match datagram {
        [first, _, _, _, _, length, rest @ ..] if first & 0x80 != 0 => {
            rest.get(..usize::from(*length))
        }
        [_, rest @ ..] => rest.get(..8),
        [] => None,
    };
    let Some(dcid) = dcid else {
        return;
    };
    let mut text = format!("stateless reset sent({},", dcid.len());
    for byte in dcid {
        let _ = write!(text, "{byte:02x}");
    }
    text.push(')');
    let at = "src/quic_tx.c:1431";
    write(shared, Ids::new(), level::PROTO, STATELESS_RST, at, &text);
}

/// What `quic_token_check()` and `quic_retry_token_check()` say of a token
/// they do not take.
pub(crate) fn token_refused(shared: &Shared, why: TokenError) {
    let parsing = ("src/quic_retry.c:308", "Error during Initial token parsing");
    let lines: &[(&str, &str)] = match why {
        TokenError::RetryLength => &[("src/quic_retry.c:282", "invalid token length")],
        TokenError::RetryDecrypt => &[("src/quic_retry.c:303", "Could not decrypt retry token")],
        TokenError::RetryContent => &[parsing],
        TokenError::RetryExpired => &[("src/quic_retry.c:210", "token has expired"), parsing],
        TokenError::NewLength => &[("src/quic_token.c:131", "invalid token length")],
        TokenError::NewDecrypt => &[("src/quic_token.c:152", "Could not decrypt token")],
        TokenError::NewExpired => &[("src/quic_token.c:158", "expired token")],
    };
    for (at, text) in lines {
        write(shared, Ids::new(), level::ERROR, LPKT, at, text);
    }
}

/// The connection is gone (`quic_conn_release()`).
pub(crate) fn freed(shared: &Shared, ids: Ids) {
    write(
        shared,
        ids,
        level::PROTO,
        FREED,
        "src/quic_conn.c:1698",
        "QUIC conn. freed",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_named_as_c_names_them() {
        let mut out = String::new();
        frame(&mut out, &Frame::MaxData { max: 7 }, true);
        frame(&mut out, &Frame::Ping, false);
        assert_eq!(out, " MAX_DATA max_data=7 PING");
    }
}
