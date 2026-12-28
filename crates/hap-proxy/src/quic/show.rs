//! `show quic`: the connections of the process and what each says of itself.
//! C: quic_cli.c, quic_tp.h: quic_transport_params_dump(), mux_quic.c: qcc_show_quic()
//!
//! A connection belongs to its task, so the command asks each of them for its text.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;

use hap_core::time::human_time;
use hap_quic::Cid;
use hap_quic::connection::{Phase, Snapshot, State as Handshake};
use hap_quic::streams::{Buffers, Descriptor, Mux, State, StreamDump};
use hap_quic::transport_params::TransportParameters;
use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};

/// What of a connection is shown in full.
pub(crate) mod field {
    pub(crate) const TP: u8 = 1;
    pub(crate) const SOCK: u8 = 2;
    pub(crate) const PKTNS: u8 = 4;
    pub(crate) const CC: u8 = 8;
    pub(crate) const MUX: u8 = 16;
    pub(crate) const ALL: u8 = 31;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Format {
    Oneline,
    Stream,
    Full(u8),
}

/// The list of its thread a connection is in (`quic_conns_fe`, `_be`, `_clo`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum List {
    Frontend,
    Backend,
    Closing,
}

/// Which connections are asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Which {
    One(List),
    All,
    /// The one of this number, wherever it is.
    Number(u64),
}

struct Ask {
    format: Format,
    reply: oneshot::Sender<String>,
}

struct Entry {
    thread: usize,
    list: List,
    /// What it is called: the address of this.
    number: Arc<u8>,
    asks: mpsc::UnboundedSender<Ask>,
}

/// The connections, in the order they came into their lists.
#[derive(Default)]
pub(crate) struct Registry {
    entries: Mutex<(u64, BTreeMap<u64, Entry>)>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registry")
    }
}

impl Registry {
    fn insert(&self, entry: Entry) -> u64 {
        let mut entries = self.entries.lock();
        entries.0 += 1;
        let at = entries.0;
        entries.1.insert(at, entry);
        at
    }

    /// The text of `which`, as `format` shows them.
    pub(crate) async fn dump(&self, which: Which, format: Format) -> Vec<u8> {
        let mut asked: Vec<(usize, List, u64, mpsc::UnboundedSender<Ask>)> = self
            .entries
            .lock()
            .1
            .iter()
            .filter(|(_, e)| match which {
                Which::One(list) => e.list == list,
                Which::All => true,
                Which::Number(n) => Arc::as_ptr(&e.number) as u64 == n,
            })
            .map(|(&at, e)| (e.thread, e.list, at, e.asks.clone()))
            .collect();
        asked.sort_by_key(|&(thread, list, at, _)| (thread, list, at));
        let mut out = Vec::new();
        if format == Format::Oneline {
            out.extend_from_slice(
                b"# conn/frontend                     state   in_flight infl_p lost_p         \
                  Local Address           Foreign Address      local & remote CIDs\n",
            );
        }
        for (_, _, _, asks) in asked {
            let (reply, text) = oneshot::channel();
            if asks.send(Ask { format, reply }).is_ok()
                && let Ok(text) = text.await
            {
                out.extend_from_slice(text.as_bytes());
            }
        }
        out
    }
}

/// A connection's place among the others, which it leaves when dropped.
pub(super) struct Membership {
    shared: Arc<crate::runtime::Shared>,
    thread: usize,
    number: Arc<u8>,
    sender: mpsc::UnboundedSender<Ask>,
    at: Option<(u64, List)>,
}

/// What the connection's task answers.
pub(super) struct Asks(mpsc::UnboundedReceiver<Ask>);

/// What a connection is shown as.
pub(super) struct View<'a> {
    pub(super) back: bool,
    /// The frontend, or the server's number.
    pub(super) owner: &'a [u8],
    pub(super) snapshot: Snapshot,
    /// The socket of its own, or -1.
    pub(super) descriptor: i32,
    pub(super) local: Option<SocketAddr>,
    pub(super) mux: MuxView<'a>,
}

pub(super) enum MuxView<'a> {
    /// The connection is not accepted yet.
    None,
    Released,
    Ready {
        streams: &'a Mux,
        /// The streams the application holds.
        attached: usize,
        /// If the sending is paced, the turns the pacing has cut short and
        /// the datagrams of the last one.
        paced: Option<(u32, usize)>,
        /// The peer has sent a GOAWAY.
        shut: bool,
    },
}

impl Membership {
    pub(super) fn new(shared: &Arc<crate::runtime::Shared>, thread: usize) -> (Membership, Asks) {
        let (sender, asks) = mpsc::unbounded_channel();
        let membership = Membership {
            shared: shared.clone(),
            thread,
            number: Arc::new(0),
            sender,
            at: None,
        };
        (membership, Asks(asks))
    }

    /// Moves it to `list`, at its end, or out of all.
    pub(super) fn belong(&mut self, list: Option<List>) {
        if self.at.map(|(_, l)| l) == list {
            return;
        }
        if let Some((at, _)) = self.at.take() {
            self.shared.quic.listed.entries.lock().1.remove(&at);
        }
        self.at = list.map(|list| {
            let entry = Entry {
                thread: self.thread,
                list,
                number: self.number.clone(),
                asks: self.sender.clone(),
            };
            (self.shared.quic.listed.insert(entry), list)
        });
    }

    fn thread(&self) -> usize {
        self.thread
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.belong(None);
    }
}

impl Asks {
    /// Waits for a command to ask. Never ends while the connection is listed.
    pub(super) async fn next(&mut self) -> Question {
        match self.0.recv().await {
            Some(ask) => Question(ask),
            None => std::future::pending().await,
        }
    }
}

pub(super) struct Question(Ask);

impl Question {
    pub(super) fn answer(self, membership: &Membership, view: &View<'_>, now_ms: u32) {
        let number = Arc::as_ptr(&membership.number) as usize;
        let thread = membership.thread();
        let text = match self.0.format {
            Format::Oneline => oneline(number, thread, view),
            Format::Stream => stream(number, view, now_ms),
            Format::Full(fields) => full(number, thread, view, fields),
        };
        let _ = self.0.reply.send(text);
    }
}

fn hex(out: &mut String, cid: &Cid) {
    for byte in cid.iter() {
        let _ = write!(out, "{byte:02x}");
    }
}

fn oneline(number: usize, thread: usize, view: &View<'_>) -> String {
    let s = &view.snapshot;
    let back = if view.back { "(B)" } else { "" };
    let owner = &view.owner[..view.owner.len().min(12)];
    let mut out = format!(
        "{number:#x}[{thread:02}]{back}/{} ",
        String::from_utf8_lossy(owner)
    );
    let pad = 36usize.abs_diff(out.len()).max(1);
    let _ = write!(out, "{:pad$}", "");
    let state = match s.phase {
        Phase::Closing => "CLOSE   ",
        Phase::Draining => "DRAIN   ",
        _ if matches!(s.state, Handshake::Initial | Handshake::Handshake) => "HDSHK   ",
        _ => "ESTAB   ",
    };
    let _ = write!(
        out,
        "{state}{:9} {:6} {:6}   ",
        s.in_flight, s.in_flight_packets, s.lost_packets
    );
    if let Some(local) = view.local {
        for address in [local, s.peer] {
            let _ = write!(out, "{:>15}:{:<5}", address.ip(), address.port());
            out.push_str("   ");
        }
        out.truncate(out.len() - 2);
    }
    hex(&mut out, &s.scid);
    out.push(' ');
    hex(&mut out, &s.dcid);
    out.push('\n');
    out
}

fn parameters(out: &mut String, p: &TransportParameters, local: bool) {
    if let Some(odcid) = p
        .original_destination_connection_id
        .filter(|c| !c.is_empty())
    {
        out.push_str(" odcid=");
        hex(out, &odcid);
    }
    out.push_str(" iscid=");
    if let Some(iscid) = p.initial_source_connection_id {
        hex(out, &iscid);
    }
    if !p.retry_source_connection_id.is_empty() {
        out.push_str("  rscid=");
        hex(out, &p.retry_source_connection_id);
    }
    let _ = write!(
        out,
        "\n    midle_timeout={}ms mudp_payload_sz={} ack_delay_exp={} mack_delay={}ms act_cid_limit={}\n\
         \x20   md={} msd_bidi_l={} msd_bidi_r={} msd_uni={} ms_bidi={} ms_uni={}\n",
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
    let flags: Vec<&str> = [
        (p.disable_active_migration, "no_act_migr"),
        (p.stateless_reset_token.is_some(), "stless_rst_tok"),
    ]
    .iter()
    .filter_map(|&(set, name)| set.then_some(name))
    .collect();
    if !flags.is_empty() {
        let _ = write!(out, "    ({})", flags.join(","));
    }
    if let Some(preferred) = &p.preferred_address {
        let _ = write!(
            out,
            "    pref_addr={}:{} [{}]:{} ",
            preferred.v4.ip(),
            preferred.v4.port(),
            preferred.v6.ip(),
            preferred.v6.port()
        );
        hex(out, &preferred.cid);
        out.push('\n');
    }
    if !local && p.chosen_version != 0 {
        let _ = write!(out, "    versions:chosen=0x{:08x}", p.chosen_version);
        if let Some(negotiated) = p.negotiated_version {
            let _ = write!(out, ",negotiated=0x{:08x}", negotiated.wire());
        }
    }
}

fn full(number: usize, thread: usize, view: &View<'_>, fields: u8) -> String {
    let s = &view.snapshot;
    let back = if view.back { "(B)" } else { "" };
    let mut out = format!("* {number:#x}[{thread:02}]{back}: scid=");
    for (name, cid) in [("", &s.scid), (" dcid=", &s.dcid)] {
        out.push_str(name);
        hex(&mut out, cid);
        for _ in cid.len()..20 {
            out.push_str("..");
        }
    }
    out.push('\n');
    if fields & field::TP != 0 {
        out.push_str("  loc. TPs:");
        parameters(&mut out, &s.local, true);
        out.push_str("\n  rem. TPs:");
        parameters(&mut out, &s.remote, false);
        out.push('\n');
    }
    out.push_str(match s.phase {
        Phase::Closing => "  st=closing          ",
        Phase::Draining => "  st=draining         ",
        _ if s.state != Handshake::Confirmed => "  st=handshake        ",
        _ => "  st=opened           ",
    });
    out.push_str(match view.mux {
        MuxView::None => "mux=null                                      ",
        MuxView::Ready { .. } => "mux=ready                                     ",
        MuxView::Released => "mux=released                                  ",
    });
    if let Some(expire) = s.expires_in {
        let _ = write!(out, "expire={:02}s ", expire / 1000);
    }
    out.push('\n');
    if fields & field::SOCK != 0 {
        let _ = write!(out, "  fd={}", view.descriptor);
        if let Some(local) = view.local {
            let _ = write!(
                out,
                "               local_addr={}:{} foreign_addr={}:{}",
                local.ip(),
                local.port(),
                s.peer.ip(),
                s.peer.port()
            );
        }
        out.push('\n');
    }
    if fields & field::PKTNS != 0 {
        for (name, space) in ["initl", "hndshk", "01rtt"].iter().zip(s.spaces) {
            if let Some(space) = space {
                let percent = space.in_flight * 100 / s.cwnd.max(1);
                let _ = writeln!(
                    out,
                    "  [{name}] rx.ackrng={:<6} tx.inflight={:<6}({percent}%)",
                    space.ack_ranges, space.in_flight
                );
            }
        }
    }
    if fields & field::CC != 0 {
        out.push_str(&s.controller);
        let _ = write!(
            out,
            "  srtt={:<4}  rttvar={:<4} rttmin={:<4} ptoc={:<4}\n\
             \x20 cwnd={:<6}            cwnd_last_max={:<6}\n\
             \x20 sentbytes={:<12} sentbytesgso={:<12} sentpkts={:<6}\n\
             \x20 lostpkts={:<6}        reorderedpkts={:<6}\n",
            s.srtt,
            s.rtt_variation,
            s.rtt_min,
            s.pto_count,
            s.cwnd,
            s.cwnd_last_max,
            s.counters.sent_bytes,
            s.counters.segmented_bytes,
            s.counters.sent_packets,
            s.lost_packets,
            s.reordered_packets
        );
    }
    let c = &s.counters;
    let mut some = false;
    for (name, value) in [
        ("droppkts", c.dropped_packets),
        ("dropbuff", c.dropped_buffer),
        ("droppars", c.dropped_parsing),
        ("datablocked", c.data_blocked),
        ("sdatablocked", c.stream_data_blocked),
        ("sblockebidi", c.streams_blocked_bidi),
        ("sblockeduni", c.streams_blocked_uni),
    ] {
        if value != 0 {
            let _ = write!(out, " {name}={value:<6}");
            some = true;
        }
    }
    if some {
        out.push('\n');
    }
    if fields & field::MUX != 0
        && let MuxView::Ready {
            streams,
            attached,
            paced,
            shut,
        } = view.mux
    {
        mux(&mut out, number, view, streams, attached, paced, shut);
    }
    out.push('\n');
    out
}

/// What C shows of one of its structures, told apart from the others of the connection.
fn address(number: usize, kind: usize, id: u64) -> usize {
    number
        .wrapping_add(kind << 32)
        .wrapping_add((id as usize).wrapping_mul(0x100))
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

/// `QC_SF_HREQ_RECV`
const REQUEST_RECEIVED: u32 = 0x100;

fn flags(view: &View<'_>, stream: &StreamDump) -> u32 {
    let request = !view.back && stream.id & 3 == 0 && stream.attached;
    stream.flags | if request { REQUEST_RECEIVED } else { 0 }
}

fn count(out: &mut String, prefix: &str, b: Buffers) {
    let _ = write!(out, " {prefix}{}({})/{}", b.count, b.most, b.bytes);
}

fn mux(
    out: &mut String,
    number: usize,
    view: &View<'_>,
    streams: &Mux,
    attached: usize,
    paced: Option<(u32, usize)>,
    shut: bool,
) {
    // `QC_CF_IS_BACK`, `QC_CF_CONN_FULL`, `QC_CF_CONN_SHUT` and, of a
    // connection served with early data, `QC_CF_WAIT_HS`.
    let early = !view.back && view.snapshot.state != Handshake::Confirmed;
    let state = (u32::from(view.back) << 2)
        | (u32::from(streams.window_full()) << 3)
        | (u32::from(shut) << 4)
        | (u32::from(early) << 6);
    let _ = writeln!(
        out,
        "  qcc=0x{:#x} flags={:#x} sc={attached} hreq={attached} bwnd={}/{}",
        address(number, 1, 0),
        state,
        streams.buffered(),
        view.snapshot.cwnd
    );
    if let Some((interrupted, last)) = paced {
        let _ = writeln!(out, "  pacing int_sent={interrupted} last_sent={last}");
    }
    for stream in streams.dump_streams() {
        let _ = write!(
            out,
            "    qcs=0x{:#x} id={} flags={:#x} st={}",
            address(number, 2, stream.id),
            stream.id,
            flags(view, &stream),
            state_name(stream.state)
        );
        if let Some(received) = stream.received {
            let _ = write!(
                out,
                " rxb={}({}) rxoff={}",
                received.buffers.count, received.buffers.most, received.offset
            );
        }
        if let Some(sent) = stream.sent {
            if let Some(buffers) = sent.buffers {
                count(out, "txb=", buffers);
            }
            let _ = write!(
                out,
                " txoff={}({}) msd={}",
                sent.real,
                sent.soft.wrapping_sub(sent.real),
                sent.limit
            );
        }
        out.push('\n');
    }
}

fn stream(number: usize, view: &View<'_>, now_ms: u32) -> String {
    let mut out = String::new();
    let MuxView::Ready { streams, .. } = view.mux else {
        return out;
    };
    for desc in streams.dump_descriptors() {
        descriptor(&mut out, number, view, &desc, now_ms);
    }
    out
}

fn descriptor(out: &mut String, number: usize, view: &View<'_>, desc: &Descriptor, now_ms: u32) {
    let age = (now_ms / 1000).saturating_sub(desc.born / 1000);
    let _ = write!(
        out,
        "{number:#x}.{:04}: 0x{:02x} age={}",
        desc.id,
        desc.flags,
        human_time(age as i32, 1)
    );
    count(out, "tx=[", desc.buffers);
    match &desc.stream {
        Some(stream) => {
            let real = stream.sent.map_or(0, |s| s.real);
            let _ = write!(out, ",{real}]");
            if let Some(received) = stream.received {
                let _ = write!(
                    out,
                    " rxb={}({})/{}",
                    received.buffers.count, received.buffers.most, received.offset
                );
            }
            let _ = write!(
                out,
                " qcs[0x{:08x},sd={:#x}]",
                flags(view, stream),
                address(number, 3, desc.id)
            );
        }
        None => out.push_str("/- rxb=-/- -- released --"),
    }
    out.push('\n');
}
