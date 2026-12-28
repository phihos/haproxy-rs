//! Loss detection and congestion control, RFC 9002, as C has them in
//! `quic_loss.c`, `quic_cc*.c`, `quic_pacing.c` and the parts of `quic_rx.c`,
//! `quic_tx.c` and `quic_conn.c` around them. No I/O and no clock: every call
//! which needs the time takes it.
//!
//! [`Recovery`] is the state of one network path, with the sent packets of the
//! three packet number spaces. What a packet carries is the caller's type `F`;
//! it comes back when the packet is acknowledged or lost ([`Owner`]).
//!
//! Times are [`Time`]: `ms` is C's `now_ms`, a tick which wraps and is never 0,
//! and `ns` the monotonic clock of the current task (`task_mono_time()`), never
//! 0 either.
//!
//! # Sending
//!
//! - Before building, [`Recovery::room`] is what the window still takes. A
//!   probe ([`Recovery::probes`] not 0) and a CONNECTION_CLOSE ignore it. A
//!   probe with no frame to carry is a PING, and a probe carries no ACK.
//! - [`Recovery::next_packet_number`] numbers the packet and
//!   [`Recovery::largest_acknowledged`] sizes the number.
//! - [`Recovery::on_packet_built`] consumes the number, counts the bytes as
//!   prepared and one probe as served.
//! - [`Recovery::on_packet_sent`] when the datagram has left: the packet is in
//!   flight from now, and the timer is set.
//! - With pacing ([`Recovery::pacing`]), [`Recovery::pace`] gives the
//!   datagrams which may leave now; report them with [`Recovery::paced`]. If it
//!   gives none, wait [`Recovery::pacing_delay_ms`].
//!
//! # Receiving and waiting
//!
//! - [`Recovery::on_ack`] for every ACK frame, after the parser has checked it.
//! - [`Recovery::timer`] is when to call [`Recovery::on_timeout`], which says
//!   what needs to be sent again ([`Timeout`]). Not to be called once closing
//!   or draining. [`Recovery::set_timer`] after a change of [`Path`].
//! - [`Recovery::discard`] when the keys of a space go. A client drops the
//!   Initial space as soon as it has sent its first Handshake packet.
//!
//! # What stays with the connection
//!
//! The frames, and with them the limit of retransmissions of one
//! (`tune.quic.*.cc.max-frame-loss`), which [`Owner::lost`] reports; the ACKs
//! it owes and their timer; the amplification limit
//! ([`crate::amplification`]); building the probes from the packets which
//! [`Recovery::probe_packets`] picks.

mod ack;
mod bbr;
mod controller;
mod cubic;
mod drs;
mod filter;
mod hystart;
mod newreno;
mod pacing;
mod probe;
mod rtt;
#[cfg(test)]
mod tests;
mod timer;
mod window;

use std::collections::BTreeMap;
use std::rc::Rc;

pub use ack::{AckError, Closing};
pub use controller::Algorithm;
pub use rtt::Rtt;
pub use timer::{Probing, SpaceTimer, Timeout, TimerView};
pub use window::{TxMemory, Window};

/// What newreno or cubic was told of, for a trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CcEvent {
    Ack { acked: u64, time_sent: u32 },
    Loss { time_sent: u32 },
}

/// The state of newreno or cubic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CcState {
    pub cubic: bool,
    pub phase: Phase,
    pub cwnd: u64,
    pub cwnd_last_max: u64,
    pub ssthresh: u32,
    /// When the recovery period began, 0 outside one.
    pub recovery_start: u32,
}

/// One event of the congestion controller and the state around it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CcStep {
    pub event: CcEvent,
    pub before: CcState,
    pub after: CcState,
    pub lost_packets: u64,
    pub now: u32,
}

/// What the path's watcher is told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathNote {
    Congestion(CcStep),
    /// A round trip sample, and what was known around it.
    Rtt {
        sample: u32,
        ack_delay: u32,
        before: Rtt,
        after: Rtt,
    },
}

pub type CcWatch = std::rc::Rc<dyn Fn(PathNote)>;

#[derive(Default)]
struct CcWatcher(Option<CcWatch>);

impl std::fmt::Debug for CcWatcher {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(if self.0.is_some() {
            "watched"
        } else {
            "unwatched"
        })
    }
}

use controller::Controller;
use drs::Snapshot;
use pacing::Pacer;

use crate::Side;

/// The largest datagram over IPv4 and IPv6.
pub const MTU_IPV4: u64 = 1252;
pub const MTU_IPV6: u64 = 1232;

/// Probe datagrams of the application space (`QUIC_MAX_NB_PTO_DGRAMS`).
pub const PROBE_DATAGRAMS: u32 = 2;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Time {
    pub ms: u32,
    pub ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Space {
    Initial,
    Handshake,
    /// 0-RTT and 1-RTT packets.
    Application,
}

impl Space {
    pub const ALL: [Space; 3] = [Space::Initial, Space::Handshake, Space::Application];
}

/// Where NewReno and CUBIC are (`enum quic_cc_algo_state_type`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    SlowStart,
    /// The conservative slow start of HyStart++.
    Conservative,
    Avoidance,
    Recovery,
}

impl Phase {
    /// `quic_cc_state_str()`.
    pub fn name(self) -> &'static str {
        match self {
            Phase::SlowStart => "ss",
            Phase::Conservative => "unknown",
            Phase::Avoidance => "ca",
            Phase::Recovery => "rp",
        }
    }
}

/// The settings of a path, from the `bind` or `server` line and the
/// `tune.quic.fe.` or `tune.quic.be.` keywords of its side.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub algorithm: Algorithm,
    /// The window of `quic-cc-algo name(window)`, otherwise
    /// `cc.max-win-size`.
    pub max_window: u64,
    /// `cc.initial-rtt`, milliseconds.
    pub initial_rtt: u32,
    /// `cc.reorder-ratio`, percent.
    pub reorder_ratio: u32,
    /// `cc.cubic-min-losses` less one, as it is stored.
    pub cubic_min_losses: u32,
    /// `cc.hystart`
    pub hystart: bool,
    /// `tx.pacing`
    pub pacing: bool,
    /// `ha_random32()`, for when BBR probes.
    pub random: fn() -> u32,
}

/// What the connection knows of the path and the handshake. Set the fields as
/// things happen.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Path {
    /// The peer's address is validated; true from the start on a backend.
    pub validated: bool,
    /// The last packet built reached the amplification limit; false again when
    /// the peer sends.
    pub amplification_reached: bool,
    /// The TLS handshake is complete.
    pub complete: bool,
    /// HANDSHAKE_DONE was sent or received.
    pub confirmed: bool,
    /// The peer's `max_ack_delay`, 0 before its transport parameters.
    pub max_ack_delay: u32,
}

/// A packet which was sent, until it is acknowledged or lost.
#[derive(Debug)]
pub struct SentPacket<F> {
    pub pn: u64,
    /// The bytes of the whole packet.
    pub len: u32,
    pub ack_eliciting: bool,
    /// Counts against the window: ack-eliciting or padded.
    pub in_flight: bool,
    /// Not the first packet of its datagram.
    pub coalesced: bool,
    /// The number of the Handshake packet after this Initial one in the same
    /// datagram.
    pub followed_by: Option<u64>,
    /// The largest packet number of the ACK frame it carries.
    pub largest_acked: Option<u64>,
    pub frames: F,
    time: Time,
    rate: Snapshot,
}

impl<F> SentPacket<F> {
    /// An ack-eliciting packet, first and alone in its datagram.
    pub fn new(pn: u64, len: u32, frames: F) -> Self {
        Self {
            pn,
            len,
            ack_eliciting: true,
            in_flight: true,
            coalesced: false,
            followed_by: None,
            largest_acked: None,
            frames,
            time: Time::default(),
            rate: Snapshot::default(),
        }
    }

    /// When it was sent.
    pub fn time(&self) -> Time {
        self.time
    }

    pub(crate) fn in_flight_len(&self) -> u64 {
        if self.in_flight {
            u64::from(self.len)
        } else {
            0
        }
    }
}

/// The caller's side of the frames.
pub trait Owner<F> {
    /// The peer has the packet: release its frames and, with `largest_acked`,
    /// forget the ranges its ACK reported ([`crate::ack::AckRanges`]). `false`
    /// closes the connection.
    fn acked(&mut self, space: Space, packet: &mut SentPacket<F>) -> bool;

    /// The packet is lost: queue what has to be sent again. `false` closes the
    /// connection (a frame was lost too often).
    fn lost(&mut self, space: Space, packet: SentPacket<F>) -> bool;
}

#[derive(Debug)]
struct NumberSpace<F> {
    sent: BTreeMap<u64, SentPacket<F>>,
    next_pn: u64,
    largest_acked: Option<u64>,
    /// When the last ack-eliciting packet was sent.
    last_eliciting: u32,
    /// When the next packet counts as lost, 0 for none.
    loss_time: u32,
    probes: u32,
    in_flight: u64,
}

impl<F> Default for NumberSpace<F> {
    fn default() -> Self {
        Self {
            sent: BTreeMap::new(),
            next_pn: 0,
            largest_acked: None,
            last_eliciting: 0,
            loss_time: 0,
            probes: 0,
            in_flight: 0,
        }
    }
}

/// Loss detection and congestion control of one path.
#[derive(Debug)]
pub struct Recovery<F> {
    /// Told of each event of newreno and cubic, while a trace is on.
    watch: CcWatcher,
    pub path: Path,
    side: Side,
    settings: Settings,
    window: Window,
    rtt: Rtt,
    controller: Controller,
    spaces: [NumberSpace<F>; 3],
    pacer: Pacer,
    /// Turns the pacing has cut short (`paced_sent_ctr`).
    interruptions: u32,
    /// `qc->timer`: keeps its value when there is no new one.
    timer: u32,
    /// The expiry of the timer task, which may be earlier than `timer`.
    armed: u32,
    /// Since when the timer task has been woken.
    woken: Option<u32>,
    pto_count: u32,
    lost_packets: u64,
    reordered_packets: u64,
}

impl<F> Recovery<F> {
    /// A new path (`quic_cc_path_init()`).
    pub fn new(settings: &Settings, side: Side, mtu: u64, memory: Rc<TxMemory>, now: Time) -> Self {
        let rtt = Rtt::new(settings.initial_rtt);
        let mut window = Window::new(mtu, settings.max_window, memory);
        let controller = Controller::new(settings, &mut window, &rtt, now.ms);
        Self {
            path: Path {
                validated: side == Side::Client,
                ..Path::default()
            },
            side,
            settings: *settings,
            window,
            rtt,
            controller,
            spaces: Default::default(),
            pacer: Pacer::default(),
            interruptions: 0,
            timer: 0,
            armed: 0,
            woken: None,
            watch: CcWatcher::default(),
            pto_count: 0,
            lost_packets: 0,
            reordered_packets: 0,
        }
    }

    pub fn window(&self) -> &Window {
        &self.window
    }

    pub fn rtt(&self) -> &Rtt {
        &self.rtt
    }

    /// Probe timeouts since the last progress.
    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    pub fn lost_packets(&self) -> u64 {
        self.lost_packets
    }

    /// Lost packets which the reordering threshold found.
    pub fn reordered_packets(&self) -> u64 {
        self.reordered_packets
    }

    /// Has `watch` told of the controller's events from now.
    pub fn watch(&mut self, watch: Option<CcWatch>) {
        self.watch.0 = watch;
    }

    /// The state before an event, if anybody asks for it.
    #[inline]
    fn cc_before(&self) -> Option<CcState> {
        self.watch
            .0
            .as_ref()
            .and(self.controller.state(&self.window))
    }

    #[cold]
    fn cc_told(&self, before: CcState, event: CcEvent, now: u32) {
        if let (Some(watch), Some(after)) = (&self.watch.0, self.controller.state(&self.window)) {
            watch(PathNote::Congestion(CcStep {
                event,
                before,
                after,
                lost_packets: self.lost_packets,
                now,
            }));
        }
    }

    /// The controller's line of `show quic`, empty for newreno and nocc.
    pub fn cli_line(&self) -> String {
        self.controller.cli_line(&self.window)
    }

    pub fn phase(&self) -> Option<Phase> {
        self.controller.phase()
    }

    /// The probe timeout, for the idle and closing timers (`quic_pto()`).
    pub fn pto(&self) -> u32 {
        let ack_delay = if self.path.complete {
            self.path.max_ack_delay
        } else {
            0
        };
        self.rtt.timeout().wrapping_add(ack_delay)
    }

    /// The congestion window.
    pub fn cwnd(&self) -> u64 {
        self.window.cwnd
    }

    /// The bytes of new packets which the window takes
    /// (`quic_cc_path_prep_data()`).
    pub fn room(&self) -> u64 {
        self.window.cwnd.saturating_sub(self.window.prepared)
    }

    pub fn next_packet_number(&self, space: Space) -> u64 {
        self.spaces[space as usize].next_pn
    }

    /// The largest packet number of which an ack-eliciting packet was
    /// acknowledged.
    pub fn largest_acknowledged(&self, space: Space) -> Option<u64> {
        self.spaces[space as usize].largest_acked
    }

    /// The packets of the space in flight or awaiting their fate, oldest first.
    pub fn sent_packets(&self, space: Space) -> impl Iterator<Item = &SentPacket<F>> {
        self.spaces[space as usize].sent.values()
    }

    pub fn bytes_in_flight(&self, space: Space) -> u64 {
        self.spaces[space as usize].in_flight
    }

    /// Ack-eliciting probes still to be sent.
    pub fn probes(&self, space: Space) -> u32 {
        self.spaces[space as usize].probes
    }

    pub fn set_probes(&mut self, space: Space, probes: u32) {
        self.spaces[space as usize].probes = probes;
    }

    /// The packet with [`Self::next_packet_number`] has been built.
    pub fn on_packet_built(
        &mut self,
        space: Space,
        len: u32,
        in_flight: bool,
        ack_eliciting: bool,
    ) {
        let s = &mut self.spaces[space as usize];
        s.next_pn += 1;
        if ack_eliciting {
            s.probes = s.probes.saturating_sub(1);
        }
        if in_flight {
            self.window.prepared = self.window.prepared.wrapping_add(u64::from(len));
        }
    }

    /// The datagram with the packet has left (`qc_send_ppkts()`).
    pub fn on_packet_sent(&mut self, space: Space, mut packet: SentPacket<F>, now: Time) {
        packet.time = now;
        let len = packet.in_flight_len();
        if packet.ack_eliciting {
            self.spaces[space as usize].last_eliciting = now.ms;
            self.window.eliciting_in_flight += 1;
            if let Controller::Bbr(bbr) = &mut self.controller {
                bbr.on_transmit(&mut self.window, now.ms);
                packet.rate = bbr.drs.on_sent(&self.window, packet.len, now.ns);
            }
        }
        self.window.in_flight = self.window.in_flight.wrapping_add(len);
        self.spaces[space as usize].in_flight += len;
        if self.settings.hystart && space == Space::Application {
            self.controller.start_round(packet.pn);
        }
        if len != 0 {
            self.set_timer(now.ms);
        }
        self.spaces[space as usize].sent.insert(packet.pn, packet);
    }

    /// The keys of the space are gone: its packets are forgotten and no longer
    /// count (`quic_pktns_discard()`). They are returned, as a client sends the
    /// Initial ones again after a Retry.
    pub fn discard(&mut self, space: Space, now: Time) -> Vec<SentPacket<F>> {
        let s = &mut self.spaces[space as usize];
        self.window.in_flight = self.window.in_flight.wrapping_sub(s.in_flight);
        self.window.prepared = self.window.prepared.wrapping_sub(s.in_flight);
        self.pto_count = 0;
        s.last_eliciting = 0;
        s.loss_time = 0;
        s.probes = 0;
        s.in_flight = 0;
        let packets: Vec<_> = std::mem::take(&mut s.sent).into_values().collect();
        for packet in &packets {
            if packet.ack_eliciting {
                self.window.eliciting_in_flight -= 1;
            }
        }
        self.set_timer(now.ms);
        packets
    }

    /// Whether emissions are paced.
    pub fn pacing(&self) -> bool {
        self.settings.pacing
    }

    /// Datagrams which may leave now (`quic_pacing_reload()`). `loop_us` is the
    /// thread's average loop time.
    pub fn pace(&mut self, now: Time, loop_us: u32) -> u32 {
        let burst = self.controller.pacing_burst(&self.window, &self.rtt);
        self.pacer.reload(now.ns, burst, loop_us)
    }

    /// Nanoseconds between two datagrams.
    pub fn pacing_interval(&self) -> u64 {
        self.controller.pacing_interval(&self.window, &self.rtt)
    }

    /// How long to sleep when the credit is used up (`qcc_wakeup_pacing()`).
    pub fn pacing_delay_ms(&self) -> u32 {
        (self.pacing_interval().wrapping_add(999_999) / 1_000_000).max(1) as u32
    }

    /// Notes that the pacing has cut a turn of sending short: how long to
    /// wait for it to go on (`qcc_wakeup_pacing()`).
    pub fn interrupt_pacing(&mut self) -> u32 {
        self.interruptions = self.interruptions.wrapping_add(1);
        self.pacing_delay_ms()
    }

    /// How often [`Self::interrupt_pacing`] was called (`show quic`).
    pub fn pacing_interruptions(&self) -> u32 {
        self.interruptions
    }

    /// `sent` of the datagrams which [`Self::pace`] allowed have left.
    /// Call it for every paced emission, also when nothing was sent.
    pub fn paced(&mut self, sent: u32) {
        if let Controller::Bbr(bbr) = &mut self.controller {
            bbr.check_app_limited(&self.window, sent);
        }
        self.pacer.sent(sent);
    }
}
