//! Pacing: how many datagrams may leave at once (`quic_pacing.c`).

#[derive(Debug, Default)]
pub(super) struct Pacer {
    /// Nanoseconds of the last refill.
    refilled: u64,
    credit: u32,
}

impl Pacer {
    /// Refills the credit (`quic_pacing_reload()`): `burst` datagrams per
    /// millisecond, at most what covers the next wakeup, which is expected
    /// after the thread's average loop time `loop_us`.
    pub(super) fn reload(&mut self, now_ns: u64, burst: u32, loop_us: u32) -> u32 {
        if now_ns > self.refilled {
            let burst = u64::from(burst);
            let earned = burst
                .wrapping_mul(now_ns - self.refilled)
                .wrapping_add(999_999)
                / 1_000_000;
            let wakeup_ns = u64::from(loop_us.max(1000)) * 1500;
            let max = wakeup_ns.wrapping_mul(burst).wrapping_add(999_999) / 1_000_000;
            self.credit = u64::from(self.credit).wrapping_add(earned).min(max.max(2)) as u32;
            self.refilled = now_ns;
        }
        self.credit
    }

    pub(super) fn sent(&mut self, datagrams: u32) {
        self.credit = self.credit.saturating_sub(datagrams);
    }
}
