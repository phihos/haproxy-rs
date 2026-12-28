//! CUBIC, RFC 9438, in C's integer arithmetic (`quic_cc_cubic.c`): windows in
//! bytes, times in milliseconds.

use super::Phase;
use super::hystart::{self, Hystart};
use super::rtt::Rtt;
use super::window::Window;

/// beta_cubic 0.7 and C 0.4, both times 1024.
const BETA: u64 = 717;
const C: u64 = 410;
/// The longest time which is cubed.
const TIME_LIMIT: u64 = 355_535;

#[derive(Debug)]
pub(super) struct Cubic {
    pub(super) phase: Phase,
    pub(super) ssthresh: u32,
    remaining_inc: u32,
    epoch_start: u32,
    target: u32,
    pub(super) k: u32,
    pub(super) last_w_max: u32,
    reno_window: u32,
    remaining_reno_inc: u32,
    pub(super) recovery_start: u32,
    /// `Some` with `tune.quic.*.cc.hystart on`.
    hystart: Option<Hystart>,
    /// Losses since the last ACK, up to which they are tolerated in congestion
    /// avoidance (`tune.quic.*.cc.cubic-min-losses`).
    losses: u32,
    min_losses: u32,
}

/// The integer cube root of the kernel.
fn cubic_root(val: u64) -> u32 {
    const V: [u8; 64] = [
        0, 54, 54, 54, 118, 118, 118, 118, 123, 129, 134, 138, 143, 147, 151, 156, 157, 161, 164,
        168, 170, 173, 176, 179, 181, 185, 187, 190, 192, 194, 197, 199, 200, 202, 204, 206, 209,
        211, 213, 215, 217, 219, 221, 222, 224, 225, 227, 229, 231, 232, 234, 236, 237, 239, 240,
        242, 244, 245, 246, 248, 250, 251, 252, 254,
    ];
    let bits = 64 - val.leading_zeros();
    if bits < 7 {
        return (u32::from(V[val as usize & 63]) + 35) >> 6;
    }
    let b = ((bits * 84) >> 8) - 1;
    let shift = (val >> (b * 3)) as u32;
    let x = (u32::from(V[shift as usize & 63]) + 10).wrapping_shl(b) >> 6;
    let square = u64::from(x).wrapping_mul(u64::from(x).wrapping_sub(1));
    // `square` is 0 only for a root of 1, which values of 7 bits do not have.
    let x = x
        .wrapping_mul(2)
        .wrapping_add(val.checked_div(square).unwrap_or(0) as u32);
    x.wrapping_mul(341) >> 10
}

impl Cubic {
    pub(super) fn new(hystart: bool, min_losses: u32) -> Self {
        Self {
            phase: Phase::SlowStart,
            ssthresh: u32::MAX,
            remaining_inc: 0,
            epoch_start: 0,
            target: 0,
            k: 0,
            last_w_max: 0,
            reno_window: 0,
            remaining_reno_inc: 0,
            recovery_start: 0,
            hystart: hystart.then(Hystart::default),
            losses: 0,
            min_losses,
        }
    }

    fn reset(&mut self) {
        *self = Self {
            losses: self.losses,
            ..Self::new(self.hystart.is_some(), self.min_losses)
        };
    }

    /// After persistent congestion.
    pub(super) fn slow_start(&mut self, path: &mut Window) {
        path.reset();
        self.reset();
    }

    /// An ack-eliciting or other packet `pn` of the application space was sent.
    pub(super) fn start_round(&mut self, pn: u64) {
        if let (Phase::SlowStart | Phase::Conservative, Some(h)) = (self.phase, &mut self.hystart) {
            h.start_round(pn);
        }
    }

    fn enter_recovery(&mut self, path: &mut Window, now: u32) {
        self.epoch_start = 0;
        self.recovery_start = now;
        // Fast convergence.
        self.last_w_max = if path.cwnd < u64::from(self.last_w_max) {
            ((path.cwnd.wrapping_mul(1024 + BETA) / 2) >> 10) as u32
        } else {
            path.cwnd as u32
        };
        self.ssthresh = (BETA.wrapping_mul(path.cwnd) >> 10) as u32;
        path.set(u64::from(self.ssthresh));
        self.phase = Phase::Recovery;
    }

    pub(super) fn on_loss(&mut self, path: &mut Window, count: u32, now: u32) {
        match self.phase {
            Phase::Recovery => {}
            Phase::Avoidance => {
                self.losses = self.losses.wrapping_add(count);
                if self.losses > self.min_losses {
                    self.enter_recovery(path, now);
                }
            }
            Phase::SlowStart | Phase::Conservative => self.enter_recovery(path, now),
        }
    }

    pub(super) fn on_ack(
        &mut self,
        path: &mut Window,
        rtt: &Rtt,
        acked: u64,
        pn: u64,
        time_sent: u32,
        now: u32,
    ) {
        // `QUIC_CC_INFINITE_SSTHESH - acked`
        let near_infinite = |acked: u64| u64::from(u32::MAX).wrapping_sub(acked);
        match self.phase {
            Phase::SlowStart => {
                if let Some(h) = &mut self.hystart {
                    let acked = u64::from(acked.min(hystart::LIMIT * path.mtu) as u32);
                    if path.cwnd >= u64::from(u32::MAX.wrapping_sub(acked as u32)) {
                        return;
                    }
                    path.grow(acked);
                    h.track(rtt.latest);
                    if pn >= h.window_end {
                        h.window_end = u64::MAX;
                    }
                    if h.may_enter_conservative() {
                        self.phase = Phase::Conservative;
                        return;
                    }
                } else if path.cwnd < near_infinite(acked) {
                    path.grow(acked);
                }
                if path.cwnd >= u64::from(self.ssthresh) {
                    self.phase = Phase::Avoidance;
                }
            }
            Phase::Conservative => {
                // Only HyStart++ leads here.
                let Some(h) = &mut self.hystart else { return };
                let acked =
                    (acked.min(hystart::LIMIT * path.mtu) / hystart::CSS_GROWTH_DIVISOR) as u32;
                if path.cwnd >= u64::from(u32::MAX.wrapping_sub(acked)) {
                    return;
                }
                path.grow(u64::from(acked));
                h.track(rtt.latest);
                if h.may_resume_slow_start() {
                    self.phase = Phase::SlowStart;
                } else if h.css_rounds >= hystart::CSS_ROUNDS {
                    self.last_w_max = path.cwnd as u32;
                    self.epoch_start = 0;
                    self.phase = Phase::Avoidance;
                }
            }
            Phase::Avoidance => {
                self.losses = 0;
                self.update(path, rtt, acked as u32, now);
            }
            Phase::Recovery => {
                if time_sent.wrapping_sub(self.recovery_start) as i32 <= 0 {
                    return;
                }
                self.phase = Phase::Avoidance;
                self.recovery_start = 0;
                self.losses = 0;
            }
        }
    }

    /// Congestion avoidance (`quic_cubic_update()`).
    fn update(&mut self, path: &mut Window, rtt: &Rtt, acked: u32, now: u32) {
        let cwnd = path.cwnd;
        let mtu = path.mtu;
        if self.epoch_start == 0 {
            self.epoch_start = now;
            if u64::from(self.last_w_max) <= cwnd {
                self.k = 0;
                self.target = cwnd as u32;
            } else {
                // K in milliseconds: 8000 * 125000 = 1000^3.
                let diff = (u64::from(self.last_w_max) - cwnd) << 10;
                let diff = diff.wrapping_mul(8000) / C.wrapping_mul(mtu);
                self.k = cubic_root(diff.wrapping_mul(125_000));
                self.target = self.last_w_max;
            }
            self.reno_window = cwnd as u32;
            self.remaining_inc = 0;
            self.remaining_reno_inc = 0;
        }

        let elapsed = now.wrapping_add(rtt.min).wrapping_sub(self.epoch_start);
        let t = u64::from(self.k.abs_diff(elapsed));
        if t > TIME_LIMIT {
            self.reset();
            return;
        }
        let mut delta = C.wrapping_mul(mtu);
        for _ in 0..3 {
            delta = delta.wrapping_mul(t) / 1000;
        }
        delta >>= 10;
        let target = if elapsed < self.k {
            u64::from(self.target).wrapping_sub(delta)
        } else {
            u64::from(self.target).wrapping_add(delta)
        } as u32;

        let mut inc = if u64::from(target) > cwnd {
            // Concave region.
            let diff = u64::from(self.remaining_inc)
                .wrapping_add(mtu.wrapping_mul(u64::from(target) - cwnd))
                as u32;
            self.remaining_inc = (u64::from(diff) % cwnd) as u32;
            (u64::from(diff) / cwnd) as u32
        } else {
            // Convex region: very small increments.
            let diff = u64::from(self.remaining_inc).wrapping_add(mtu) as u32;
            let divisor = 100u64.wrapping_mul(cwnd);
            self.remaining_inc = (u64::from(diff) % divisor) as u32;
            (u64::from(diff) / divisor) as u32
        };

        // The window Reno would have.
        let diff = u64::from(self.remaining_reno_inc)
            .wrapping_add(mtu.wrapping_mul(u64::from(acked))) as u32;
        self.reno_window = self
            .reno_window
            .wrapping_add((u64::from(diff) / cwnd) as u32);
        self.remaining_reno_inc = (u64::from(diff) % cwnd) as u32;
        if u64::from(self.reno_window) > cwnd {
            let reno = (mtu.wrapping_mul(u64::from(self.reno_window) - cwnd) / cwnd) as u32;
            inc = inc.max(reno);
        }
        path.grow(u64::from(inc));
    }
}

/// The state as `testdata/record.py` prints C's.
#[cfg(test)]
impl Cubic {
    pub(super) fn dump(&self, out: &mut String) {
        use std::fmt::Write as _;
        write!(
            out,
            "cubic {} {} {} {} {} {} {} {} {} {} {}",
            self.phase as u8,
            self.ssthresh,
            self.remaining_inc,
            self.epoch_start,
            self.target,
            self.k,
            self.last_w_max,
            self.reno_window,
            self.remaining_reno_inc,
            self.recovery_start,
            self.losses
        )
        .unwrap();
        if let Some(h) = &self.hystart {
            h.dump(out);
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cube_roots() {
        for (value, root) in [(0, 0), (1, 1), (8, 2), (27, 3), (64, 4), (1000, 10)] {
            assert_eq!(cubic_root(value), root, "{value}");
        }
        assert_eq!(cubic_root(1_000_000_000), 1000);
    }
}
