//! NewReno (`quic_cc_newreno.c`).

use super::Phase;
use super::window::Window;

#[derive(Debug)]
pub(super) struct NewReno {
    pub(super) phase: Phase,
    pub(super) ssthresh: u32,
    pub(super) recovery_start: u32,
    remain_acked: u32,
}

impl NewReno {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::SlowStart,
            ssthresh: u32::MAX,
            recovery_start: 0,
            remain_acked: 0,
        }
    }

    /// After persistent congestion.
    pub(super) fn slow_start(&mut self, path: &mut Window) {
        path.reset();
        self.phase = Phase::SlowStart;
        self.recovery_start = 0;
    }

    pub(super) fn on_loss(&mut self, path: &mut Window, now: u32) {
        if self.phase == Phase::Recovery {
            return;
        }
        self.recovery_start = now;
        self.ssthresh = (path.cwnd >> 1) as u32;
        path.set(u64::from(self.ssthresh));
        self.phase = Phase::Recovery;
    }

    pub(super) fn on_ack(&mut self, path: &mut Window, acked: u64, time_sent: u32) {
        match self.phase {
            Phase::SlowStart => {
                path.grow(acked);
                if path.cwnd > u64::from(self.ssthresh) {
                    self.phase = Phase::Avoidance;
                }
            }
            Phase::Recovery => {
                // A packet sent during recovery ends it.
                if time_sent.wrapping_sub(self.recovery_start) as i32 <= 0 {
                    return;
                }
                self.phase = Phase::Avoidance;
                self.recovery_start = 0;
                path.set(u64::from(self.ssthresh));
            }
            _ => {
                let acked = acked
                    .wrapping_mul(path.mtu)
                    .wrapping_add(u64::from(self.remain_acked));
                self.remain_acked = (acked % path.cwnd) as u32;
                path.grow(acked / path.cwnd);
            }
        }
    }
}

#[cfg(test)]
impl NewReno {
    pub(super) fn dump(&self, out: &mut String) {
        use std::fmt::Write as _;
        writeln!(
            out,
            "nr {} {} {} {}",
            self.phase as u8, self.ssthresh, self.recovery_start, self.remain_acked
        )
        .unwrap();
    }
}
