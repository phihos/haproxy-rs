//! The source `quic`, the connections below the streams (`quic_trace.c` and the calls of the `quic_*.c` files).

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::Arc;

use hap_quic::Cid;
use hap_quic::Version;
use hap_quic::connection::{Note, State, Watch};
use hap_quic::frame::Frame;
use hap_quic::packet::PacketType;
use hap_quic::recovery::Space;
use hap_quic::transport_params::TransportParameters;

use super::Ids;
use super::qcm::Facts;
use crate::runtime::Shared;
use crate::trace::{self, Place, level, source};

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

#[inline]
pub(crate) fn on(shared: &Shared) -> bool {
    shared.logs.trace.on(SOURCE)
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
                let at = "src/quic_rx.c:1473";
                write(shared, ids, level::ERROR, RXPKT, at, &text);
            }
            Note::PeerParameters(params) => {
                let mut text = format!("\nTX(remote) transp. params.{}", start());
                parameters(&mut text, params);
                let at = "src/quic_tp.c:840";
                write(shared, ids, level::PROTO, TRANSP_PARAMS, at, &text);
            }
            Note::TlsFailed(state) => {
                let text = format!(
                    "SSL handshake error{} state={}  ssl_err=1 early_data_status=NOT_SENT",
                    start(),
                    state_name(state, back)
                );
                write(
                    shared,
                    ids,
                    level::ERROR,
                    IO_CB,
                    "src/quic_ssl.c:837",
                    &text,
                );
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
            Note::State(state) => {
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
