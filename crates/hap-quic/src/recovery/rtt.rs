//! Round trip times (`quic_loss.c`, `quic_loss_init()`). All in milliseconds,
//! in the 32 bits which C computes them in.

/// What is known about the round trip time of a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rtt {
    pub latest: u32,
    pub smoothed: u32,
    pub variation: u32,
    /// 0 until the first sample.
    pub min: u32,
}

impl Rtt {
    /// Before the first sample: `tune.quic.*.cc.initial-rtt`.
    pub fn new(initial: u32) -> Self {
        Self {
            latest: 0,
            smoothed: initial,
            variation: initial / 2,
            min: 0,
        }
    }

    /// A sample, and the peer's ACK delay which may be taken off it
    /// (`quic_loss_srtt_update()`).
    pub fn update(&mut self, mut rtt: u32, ack_delay: u32) {
        self.latest = rtt;
        if self.min == 0 {
            self.smoothed = rtt;
            self.variation = rtt / 2;
            self.min = rtt;
            return;
        }
        self.min = self.min.min(rtt);
        if ack_delay != 0 && rtt >= self.min.wrapping_add(ack_delay) {
            rtt -= ack_delay;
        }
        let diff = (self.smoothed.wrapping_sub(rtt) as i32).unsigned_abs();
        self.variation = self.variation.wrapping_mul(3).wrapping_add(diff) / 4;
        self.smoothed = self.smoothed.wrapping_mul(7).wrapping_add(rtt) / 8;
    }

    /// Four times the variation, at least the timer's granularity.
    pub(super) fn margin(&self) -> u32 {
        self.variation.wrapping_mul(4).max(1)
    }

    /// The probe timeout without its backoff (`quic_pto()` without the peer's
    /// ACK delay).
    pub(super) fn timeout(&self) -> u32 {
        self.smoothed.wrapping_add(self.margin())
    }

    /// Whether packets lost over `period` show persistent congestion
    /// (`quic_loss_persistent_congestion()`).
    pub(super) fn is_persistent_congestion(&self, period: u32, max_ack_delay: u32) -> bool {
        period != 0 && period >= self.timeout().wrapping_add(max_ack_delay).wrapping_mul(3)
    }
}
