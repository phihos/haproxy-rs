//! Delivery rate sampling for BBR (`quic_cc_drs.c`). Times in nanoseconds.

use super::rtt::Rtt;
use super::window::Window;

/// What a sent packet remembers of the connection (`pkt->rs`).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Snapshot {
    pub(super) delivered: u64,
    pub(super) tx_in_flight: u64,
    pub(super) lost: u64,
    end_seq: u64,
    delivered_time: u64,
    first_sent_time: u64,
    pub(super) app_limited: bool,
}

/// The sample of the last ACKs (`struct quic_cc_rs`).
#[derive(Clone, Copy, Debug)]
pub(super) struct Sample {
    pub(super) delivered: u64,
    pub(super) prior_delivered: u64,
    pub(super) tx_in_flight: u64,
    pub(super) lost: u64,
    prior_lost: u64,
    last_end_seq: u64,
    prior_time: u64,
    interval_us: u32,
    send_elapsed_us: u32,
    ack_elapsed_us: u32,
    pub(super) app_limited: bool,
}

#[derive(Debug)]
pub(super) struct RateSampler {
    pub(super) sample: Sample,
    round_count: u64,
    next_round_delivered: u64,
    pub(super) delivered: u64,
    pub(super) lost: u64,
    last_seq: u64,
    delivered_time: u64,
    first_sent_time: u64,
    pub(super) cwnd_limited: bool,
    /// The `delivered` at which the application stops being the limit, 0 if
    /// it is none. An `int` in C.
    pub(super) app_limited: i32,
}

impl RateSampler {
    pub(super) fn new() -> Self {
        Self {
            sample: Sample {
                delivered: 0,
                prior_delivered: 0,
                tx_in_flight: 0,
                lost: 0,
                prior_lost: 0,
                last_end_seq: u64::MAX,
                prior_time: 0,
                interval_us: u32::MAX,
                send_elapsed_us: 0,
                ack_elapsed_us: 0,
                app_limited: false,
            },
            round_count: 0,
            next_round_delivered: 0,
            delivered: 0,
            lost: 0,
            last_seq: u64::MAX,
            delivered_time: 0,
            first_sent_time: 0,
            cwnd_limited: false,
            app_limited: 0,
        }
    }

    /// Marks the connection as limited by the application until what is now
    /// in flight is delivered.
    pub(super) fn set_app_limited(&mut self, path: &Window) {
        let until = self.delivered.wrapping_add(path.in_flight);
        self.app_limited = if until != 0 { until } else { path.mtu } as i32;
    }

    /// An ack-eliciting packet of `len` bytes was sent at `time`; `path` does
    /// not count it yet.
    pub(super) fn on_sent(&mut self, path: &Window, len: u32, time: u64) -> Snapshot {
        if path.in_flight == 0 {
            self.first_sent_time = time;
            self.delivered_time = time;
        }
        self.last_seq = self.last_seq.wrapping_add(1);
        Snapshot {
            delivered: self.delivered,
            tx_in_flight: path.in_flight.wrapping_add(u64::from(len)),
            lost: self.lost,
            end_seq: self.last_seq,
            delivered_time: self.delivered_time,
            first_sent_time: self.first_sent_time,
            app_limited: self.app_limited != 0,
        }
    }

    /// One newly acknowledged ack-eliciting packet
    /// (`quic_cc_drs_update_rate_sample()`).
    pub(super) fn on_packet_acked(&mut self, packet: &Snapshot, len: u32, sent: u64, now: u64) {
        if packet.delivered_time == 0 {
            return;
        }
        self.delivered = self.delivered.wrapping_add(u64::from(len));
        self.delivered_time = now;
        let s = &mut self.sample;
        let newer = self.first_sent_time < sent
            || (sent == self.first_sent_time && packet.end_seq > s.last_end_seq);
        if s.prior_time != 0 && !newer {
            return;
        }
        s.prior_delivered = packet.delivered;
        s.prior_time = packet.delivered_time;
        s.app_limited = packet.app_limited;
        s.send_elapsed_us = (sent.wrapping_sub(packet.first_sent_time) / 1000) as u32;
        s.ack_elapsed_us = (now.wrapping_sub(packet.delivered_time) / 1000) as u32;
        s.tx_in_flight = packet.tx_in_flight;
        s.prior_lost = packet.lost;
        s.last_end_seq = packet.end_seq;
        self.first_sent_time = sent;
    }

    /// The end of an ACK frame (`quic_cc_drs_on_ack_recv()`).
    pub(super) fn on_ack(&mut self, path: &mut Window, rtt: &Rtt, packet_delivered: u64) {
        if self.app_limited != 0 && self.delivered > i64::from(self.app_limited) as u64 {
            self.app_limited = 0;
        }
        if packet_delivered >= self.next_round_delivered {
            self.next_round_delivered = packet_delivered;
            self.round_count += 1;
        }
        let s = &mut self.sample;
        if s.prior_time == 0 {
            return;
        }
        s.interval_us = s.send_elapsed_us.max(s.ack_elapsed_us);
        s.delivered = self.delivered.wrapping_sub(s.prior_delivered);
        s.lost = self.lost.wrapping_sub(s.prior_lost);
        if s.interval_us < rtt.min.wrapping_mul(1000) {
            s.interval_us = u32::MAX;
            return;
        }
        if s.interval_us != 0 {
            path.delivery_rate = s.delivered.wrapping_mul(1_000_000) / u64::from(s.interval_us);
        }
    }
}
