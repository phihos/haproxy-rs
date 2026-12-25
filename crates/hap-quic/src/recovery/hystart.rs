//! HyStart++, RFC 9406 (`quic_cc_hystart.h`).

const N_RTT_SAMPLE: u32 = 8;
/// Rounds of conservative slow start.
pub(super) const CSS_ROUNDS: u32 = 5;
pub(super) const CSS_GROWTH_DIVISOR: u64 = 4;
/// Segments by which one ACK may grow the window.
pub(super) const LIMIT: u64 = 8;

#[derive(Debug)]
pub(super) struct Hystart {
    current_min_rtt: u32,
    last_min_rtt: u32,
    baseline_min_rtt: u32,
    samples: u32,
    pub(super) css_rounds: u32,
    /// The packet number which ends the round, `u64::MAX` between rounds.
    pub(super) window_end: u64,
}

impl Default for Hystart {
    fn default() -> Self {
        Self {
            current_min_rtt: u32::MAX,
            last_min_rtt: u32::MAX,
            baseline_min_rtt: u32::MAX,
            samples: 0,
            css_rounds: 0,
            window_end: u64::MAX,
        }
    }
}

impl Hystart {
    pub(super) fn track(&mut self, latest_rtt: u32) {
        if self.window_end != u64::MAX {
            self.current_min_rtt = self.current_min_rtt.min(latest_rtt);
            self.samples = self.samples.wrapping_add(1);
        }
    }

    pub(super) fn start_round(&mut self, pn: u64) {
        if self.window_end == u64::MAX {
            self.window_end = pn;
            self.last_min_rtt = self.current_min_rtt;
            self.samples = 0;
        }
    }

    /// Whether the delay has grown enough to leave slow start.
    pub(super) fn may_enter_conservative(&mut self) -> bool {
        if self.samples < N_RTT_SAMPLE
            || self.current_min_rtt == u32::MAX
            || self.last_min_rtt == u32::MAX
        {
            return false;
        }
        let threshold = (self.last_min_rtt / 8).clamp(4, 16);
        if self.current_min_rtt.wrapping_add(threshold) < self.last_min_rtt {
            return false;
        }
        self.baseline_min_rtt = self.current_min_rtt;
        self.samples = 0;
        true
    }

    /// Whether leaving slow start was spurious.
    pub(super) fn may_resume_slow_start(&mut self) -> bool {
        if self.samples < N_RTT_SAMPLE {
            return false;
        }
        self.css_rounds += 1;
        self.samples = 0;
        if self.current_min_rtt >= self.baseline_min_rtt {
            return false;
        }
        self.baseline_min_rtt = u32::MAX;
        true
    }
}

#[cfg(test)]
impl Hystart {
    pub(super) fn dump(&self, out: &mut String) {
        use std::fmt::Write as _;
        write!(
            out,
            " hs {} {} {} {} {} {}",
            self.current_min_rtt,
            self.last_min_rtt,
            self.baseline_min_rtt,
            self.samples,
            self.css_rounds,
            self.window_end
        )
        .unwrap();
    }
}
