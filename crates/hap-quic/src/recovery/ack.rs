//! What an ACK frame does (`qc_parse_ack_frm()`), and finding and releasing
//! lost packets (`quic_loss.c`).

use std::ops::RangeInclusive;

use hap_core::freq::tick;
use smallvec::SmallVec;

use super::bbr::Acked;
use super::controller::Controller;
use super::{Owner, Recovery, SentPacket, Space, Time};

/// Packets this far behind the newest acknowledged one are lost
/// (`QUIC_LOSS_PACKET_THRESHOLD`).
const PACKET_THRESHOLD: u64 = 3;

/// The packets one ACK frame acknowledges.
pub(super) type Newly<F> = SmallVec<[SentPacket<F>; 2]>;

/// The connection is to be closed with INTERNAL_ERROR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Closing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckError {
    /// A packet number which was not sent: the packet is in error.
    NotSent,
    /// [`Owner`] said no.
    Closing,
}

impl From<Closing> for AckError {
    fn from(_: Closing) -> Self {
        AckError::Closing
    }
}

impl<F> Recovery<F> {
    /// An ACK frame of the space: its ranges, the highest one first
    /// ([`crate::frame::Ack::ranges`]), and its delay
    /// ([`crate::frame::Ack::delay_ms`]).
    pub fn on_ack(
        &mut self,
        space: Space,
        ranges: impl IntoIterator<Item = RangeInclusive<u64>>,
        ack_delay_ms: u32,
        now: Time,
        owner: &mut impl Owner<F>,
    ) -> Result<(), AckError> {
        let mut ranges = ranges.into_iter().peekable();
        let Some(largest) = ranges.peek().map(|r| *r.end()) else {
            return Ok(());
        };
        let s = &mut self.spaces[space as usize];
        // C compares with the last number sent, which lets everything pass
        // before the first packet.
        if s.next_pn.checked_sub(1).is_some_and(|last| largest > last) {
            return Err(AckError::NotSent);
        }
        let new_largest = s.largest_acked.is_none_or(|acked| largest > acked);

        // The newly acknowledged packets: range by range, each upwards.
        // Mostly one or two, which need no list on the heap.
        let mut newly: Newly<F> = SmallVec::new();
        for range in ranges {
            s.sent.take_range(range, &mut newly);
        }
        if newly.is_empty() {
            return Ok(());
        }
        let largest_sent_at = newly
            .iter()
            .find(|p| new_largest && p.pn == largest)
            .map(|p| p.time.ms);
        let mut eliciting = false;
        for packet in &mut newly {
            eliciting |= packet.ack_eliciting;
            if !owner.acked(space, packet) {
                return Err(AckError::Closing);
            }
        }
        let sample = largest_sent_at.filter(|_| eliciting).map(|sent| {
            self.spaces[space as usize].largest_acked = Some(largest);
            tick::remain(sent, now.ms) as u32
        });

        let mut lost_bytes = 0;
        if !self.spaces[space as usize].sent.is_empty() {
            let lost = self.detect_lost(space, now.ms);
            lost_bytes = lost.iter().fold(0u32, |sum, p| sum.wrapping_add(p.len));
            self.release_lost(space, lost, now.ms, owner)?;
        }
        self.count_acked(space, newly, sample, lost_bytes, now);
        if self.path.validated {
            self.pto_count = 0;
        }
        self.set_timer(now.ms);

        if let Some(rtt) = sample {
            let delay = match space {
                Space::Initial | Space::Handshake => 0,
                Space::Application if self.path.confirmed => {
                    ack_delay_ms.min(self.path.max_ack_delay)
                }
                Space::Application => ack_delay_ms,
            };
            let before = self.rtt;
            self.rtt.update(rtt, delay);
            if let Some(watch) = &self.watch.0 {
                watch(super::PathNote::Rtt {
                    sample: rtt,
                    ack_delay: delay,
                    before,
                    after: self.rtt,
                });
            }
        }
        Ok(())
    }

    /// Tells the controller about newly acknowledged packets
    /// (`qc_notify_cc_of_newly_acked_pkts()`).
    fn count_acked(
        &mut self,
        space: Space,
        newly: Newly<F>,
        rtt: Option<u32>,
        lost: u32,
        now: Time,
    ) {
        let mut ack = Acked {
            bytes: 0,
            delivered: 0,
            rtt,
            lost,
        };
        for packet in newly {
            let len = packet.in_flight_len();
            self.spaces[space as usize].in_flight -= len;
            self.window.prepared = self.window.prepared.wrapping_sub(len);
            if packet.ack_eliciting {
                self.window.eliciting_in_flight -= 1;
                ack.delivered = packet.rate.delivered as u32;
            }
            ack.bytes = ack.bytes.wrapping_add(packet.len);
            let before = self.cc_before();
            self.controller.on_packet_acked(
                &mut self.window,
                &self.rtt,
                len,
                packet.pn,
                packet.time.ms,
                now.ms,
            );
            if let Some(before) = before {
                let acked = len;
                let time_sent = packet.time.ms;
                self.cc_told(before, super::CcEvent::Ack { acked, time_sent }, now.ms);
            }
            self.window.in_flight = self.window.in_flight.wrapping_sub(len);
            if let Controller::Bbr(bbr) = &mut self.controller
                && packet.ack_eliciting
            {
                bbr.drs
                    .on_packet_acked(&packet.rate, packet.len, packet.time.ns, now.ns);
            }
        }
        if let Controller::Bbr(bbr) = &mut self.controller {
            bbr.drs.lost = bbr.drs.lost.wrapping_add(u64::from(lost));
            bbr.drs
                .on_ack(&mut self.window, &self.rtt, u64::from(ack.delivered));
        }
        self.controller.on_ack(&mut self.window, ack, now.ms);
    }

    /// Takes the lost packets out of the space and sets its loss time
    /// (`qc_packet_loss_lookup()`). The space has packets.
    pub(super) fn detect_lost(&mut self, space: Space, now: u32) -> Vec<SentPacket<F>> {
        let mut lost = Vec::new();
        let delay = self
            .rtt
            .latest
            .max(self.rtt.smoothed)
            .max(1)
            .wrapping_mul(9)
            / 8;
        let s = &mut self.spaces[space as usize];
        s.loss_time = 0;
        let Some(oldest) = s.sent.first().map(|p| p.pn) else {
            return lost;
        };
        // The threshold grows with the span of the packets in flight. With
        // only the last one, the difference wraps as it does in C.
        let threshold = s
            .next_pn
            .wrapping_sub(2)
            .wrapping_sub(oldest)
            .wrapping_mul(u64::from(self.settings.reorder_ratio))
            / 100
            + PACKET_THRESHOLD;
        let Some(largest) = s.largest_acked else {
            return lost;
        };
        while let Some(first) = s.sent.first() {
            let pn = first.pn;
            if pn > largest {
                break;
            }
            let limit = tick::add(first.time.ms, delay);
            let reordered = largest >= pn.wrapping_add(threshold);
            if reordered {
                self.reordered_packets += 1;
            }
            if tick::is_before(now, limit) && !reordered {
                s.loss_time = limit;
                break;
            }
            let Some(packet) = s.sent.pop_first() else {
                break;
            };
            if let Controller::Bbr(bbr) = &mut self.controller
                && packet.ack_eliciting
            {
                bbr.on_packet_lost(&self.window, packet.len, &packet.rate, now);
            }
            self.lost_packets += 1;
            lost.push(packet);
        }
        lost
    }

    /// Gives the lost packets back and reacts to the loss
    /// (`qc_release_lost_pkts()`).
    pub(super) fn release_lost(
        &mut self,
        space: Space,
        lost: Vec<SentPacket<F>>,
        now: u32,
        owner: &mut impl Owner<F>,
    ) -> Result<(), Closing> {
        let (Some(oldest), Some(newest)) = (lost.first(), lost.last()) else {
            return Ok(());
        };
        let (oldest, newest) = (oldest.time.ms, newest.time.ms);
        let count = lost.len() as u32;
        let mut close = false;
        for packet in lost {
            let len = packet.in_flight_len();
            self.spaces[space as usize].in_flight -= len;
            self.window.prepared = self.window.prepared.wrapping_sub(len);
            self.window.in_flight = self.window.in_flight.wrapping_sub(len);
            if packet.ack_eliciting {
                self.window.eliciting_in_flight -= 1;
            }
            close |= !owner.lost(space, packet);
        }
        if close {
            return Err(Closing);
        }
        let before = self.cc_before();
        self.controller
            .on_loss(&mut self.window, count, newest, now);
        if let Some(before) = before {
            let time_sent = newest;
            self.cc_told(before, super::CcEvent::Loss { time_sent }, now);
        }
        if self.rtt.min != 0
            && count > 1
            && self
                .rtt
                .is_persistent_congestion(newest.wrapping_sub(oldest), self.path.max_ack_delay)
        {
            self.controller.on_persistent_congestion(&mut self.window);
        }
        Ok(())
    }
}
