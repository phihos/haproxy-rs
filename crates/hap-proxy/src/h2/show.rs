//! What `show sess` and `show fd` say of an HTTP/2 connection and one of its
//! streams.
//! C: mux_h2.c: h2_dump_h2c_info, h2_dump_h2s_info

use std::cell::RefCell;
use std::fmt::Write as _;

use hap_core::time::human_time;
use hap_http::h2::frame_type;
use tokio::time::Instant;

use super::conn::{Conn, H2s, Phase, State};
use crate::cli::muxes::{Carrier, Shown, Which};
use crate::stream::registry::Mux;

impl Carrier for RefCell<Conn> {
    fn shown(&self, which: Which) -> Option<Shown> {
        let conn = self.try_borrow().ok()?;
        let stream = match which {
            Which::Id(id) => {
                let id = u32::try_from(id).ok()?;
                conn.streams.get_key_value(&id)
            }
            Which::OfFd => conn.streams.iter().next_back(),
        };
        Some(Shown {
            mux: Mux::H2,
            fd: -1,
            of: (0, stream.map_or(0, |(&id, _)| id.into())),
            stream: stream.map(|(&id, stream)| line(&conn, id, stream)),
            connection: connection(&conn, std::ptr::from_ref(self).addr()),
        })
    }
}

/// A buffer as C shows one (`%u@%p+%u/%u`): data, address, head and size.
fn buffer(out: &mut String, held: usize, at: usize, size: usize) {
    if held == 0 {
        out.push_str("0@(nil)+0/0");
    } else {
        let _ = write!(out, "{}@{at:#x}+0/{size}", held.min(size));
    }
}

/// `H2_SF_*`
fn stream_flags(conn: &Conn, stream: &H2s) -> u32 {
    let (flags, back) = (&stream.flags, conn.config.back);
    // A stream to a server is there once its request is out, one of a client
    // once its head is in.
    let sent = back || flags.headers_sent;
    let heard = !back || flags.headers_received;
    [
        (flags.end_received, 0x1),
        (flags.end_sent, 0x2),
        (flags.reset_received, 0x4),
        (flags.reset_sent, 0x8),
        (flags.content_length, 0x100),
        (flags.bodyless_response, 0x200),
        (flags.tunnel, 0x400),
        (sent, 0x1000),
        (sent, 0x2000),
        (heard, 0x4000),
        (back && flags.extended_connect, 0x0004_0000),
        (!back && flags.extended_connect, 0x0008_0000),
        (flags.tunnel_aborted, 0x0010_0000),
        (flags.more_data, 0x0020_0000),
        (flags.receiving, 0x0040_0000),
    ]
    .iter()
    .fold(0, |all, &(set, flag)| all | if set { flag } else { 0 })
}

fn line(conn: &Conn, id: u32, stream: &H2s) -> String {
    let state = match stream.state {
        State::Open => "OPN",
        State::HalfClosedLocal => "HCL",
        State::HalfClosedRemote => "HCR",
        State::Error => "ERR",
        State::Closed => "CLO",
    };
    let held = stream.rx.length;
    let size = conn.config.bufsize;
    let buffers = held.div_ceil((conn.config.buffer_payload as usize).max(1));
    let at = std::ptr::from_ref(stream).addr();
    let mut out = format!(
        "h2s.id={id} .st={state} .flg=0x{:04x} .rxwin={} .rxbuf.c={buffers} .t=",
        stream_flags(conn, stream),
        stream.advertised.saturating_sub(stream.received_offset),
    );
    buffer(
        &mut out,
        held.saturating_sub(size * buffers.saturating_sub(1)),
        at,
        size,
    );
    out.push_str(" .h=");
    buffer(&mut out, held, at, size);
    out
}

/// `H2_CF_*`
fn connection_flags(conn: &Conn) -> u32 {
    let back = conn.config.back;
    let sending = conn.streams.values().any(|s| back || s.flags.headers_sent);
    [
        // Frames have been taken until none was left.
        (
            conn.preface_seen || back && conn.phase > Phase::Preface,
            0x200,
        ),
        // Nothing clears it behind a HEADERS or DATA frame.
        (
            conn.in_frame || matches!(conn.current_type, frame_type::HEADERS | frame_type::DATA),
            0x400,
        ),
        (sending, 0x800),
        (conn.goaway_sent, 0x1000),
        (conn.goaway_failed, 0x2000),
        (back, 0x8000),
        (conn.window_opened, 0x0001_0000),
        (!back && conn.phase < Phase::Open, 0x0008_0000),
        (conn.peer_connect, 0x0010_0000),
        (conn.table_size_update, 0x0020_0000),
        (conn.table_size_said, 0x0040_0000),
        (conn.err_pending, 0x0080_0000),
        (conn.broken, 0x0100_0000),
    ]
    .iter()
    .fold(0, |all, &(set, flag)| all | if set { flag } else { 0 })
}

fn connection(conn: &Conn, at: usize) -> Vec<String> {
    let begun = conn.phase > Phase::Preface;
    let state = match conn.phase {
        Phase::Preface => "PRF",
        Phase::Settings => "STG",
        Phase::Open if conn.in_frame => "FRP",
        Phase::Open => "FRH",
        Phase::Error => "ERR",
        Phase::Failed => "ER2",
    };
    let mut events = String::new();
    conn.term.write_to(&mut events);
    let first = format!(
        "h2c.st0={state} .err={} .maxid={} .lastid={} .flg=0x{:04x} .nbst={} .nbsc={} .nbrcv={} \
         .glitches={} .evts={events}",
        conn.error as u32,
        if begun { i64::from(conn.max_id) } else { -1 },
        conn.last_sid.map_or(-1, i64::from),
        connection_flags(conn),
        conn.open,
        conn.attached,
        conn.receiving,
        conn.glitches.load(std::sync::atomic::Ordering::Relaxed),
    );
    // Those whose own window is all they wait for are in neither list of C's.
    let (flow, send) = match conn.window > 0 {
        true => (0, conn.senders.len()),
        false => (conn.senders.len(), 0),
    };
    let size = conn.config.bufsize;
    let waiting = conn.pending();
    let mut second = format!(
        ".fctl_cnt={flow} .send_cnt={send} .tree_cnt={} .orph_cnt={} .sub={} .dsi={} .dbuf=",
        conn.streams.len(),
        conn.streams.len().saturating_sub(conn.attached as usize),
        1 | if waiting > 0 { 2 } else { 0 },
        if begun { i64::from(conn.current) } else { -1 },
    );
    buffer(&mut second, conn.unread, at, size);
    // The first of C's output buffers is the second of its ring.
    let buffers = waiting.div_ceil(size.max(1)).clamp(1, 31);
    let mut third = format!(".mbuf=[1..{buffers}|32],h=[");
    buffer(&mut third, waiting, at, size);
    third.push_str("],t=[");
    buffer(
        &mut third,
        waiting.saturating_sub(size * (buffers - 1)),
        at,
        size,
    );
    let _ = write!(third, "] .task={at:#x} .exp={}", left(conn.expires));
    vec![first, second, third]
}

/// What is left of the connection's own timer.
pub(crate) fn left(expires: Option<Instant>) -> String {
    match expires.map(|at| at.saturating_duration_since(Instant::now())) {
        None => "<NEVER>".to_owned(),
        Some(left) if left.is_zero() => "<PAST>".to_owned(),
        Some(left) => human_time(i32::try_from(left.as_millis()).unwrap_or(i32::MAX), 1000),
    }
}
