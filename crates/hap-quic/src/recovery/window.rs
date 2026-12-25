//! The congestion window of a path and its limits (`quic_cc_path_*`), and the
//! memory which the windows of all connections may use (`tune.quic.mem.tx-max`).

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A thread's share of the count of the bytes in all congestion windows
/// (`quic_mem_diff`, a `struct cshared`): changes reach the other threads when
/// they add up to 1 KiB.
#[derive(Debug, Default)]
pub struct TxMemory {
    total: Arc<AtomicU64>,
    pending: Cell<i32>,
    /// `tune.quic.mem.tx-max`, 0 for no limit.
    max: u64,
}

/// `cshared_init()` in `quic_alloc_dghdlrs()`.
const PUBLISH: i32 = 1024;

impl TxMemory {
    /// `total` is shared by all threads, one of these per thread.
    pub fn new(total: Arc<AtomicU64>, max: u64) -> Self {
        Self {
            total,
            pending: Cell::new(0),
            max,
        }
    }

    /// Bytes in the windows of all connections, as far as published.
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    fn add(&self, diff: u64) {
        // C passes the difference as an `int`.
        let pending = self.pending.get().wrapping_add(diff as i32);
        if pending <= -PUBLISH || pending >= PUBLISH {
            self.total
                .fetch_add(i64::from(pending) as u64, Ordering::Relaxed);
            self.pending.set(0);
        } else {
            self.pending.set(pending);
        }
    }

    /// The percentage of the limit which is free (`quic_cc_max_win_ratio()`).
    fn free_ratio(&self) -> u64 {
        if self.max == 0 {
            return 100;
        }
        self.max.saturating_sub(self.total()).wrapping_mul(100) / self.max
    }
}

/// The window of a path and what is counted against it (`struct quic_cc_path`
/// without the controller and the loss information).
#[derive(Debug)]
pub struct Window {
    /// The largest datagram, constant.
    pub mtu: u64,
    pub initial: u64,
    pub cwnd: u64,
    /// The largest window so far.
    pub cwnd_last_max: u64,
    pub limit_max: u64,
    pub limit_min: u64,
    /// Bytes of packets built and not yet acknowledged or lost.
    pub prepared: u64,
    /// The same of packets sent.
    pub in_flight: u64,
    /// Ack-eliciting packets in flight.
    pub eliciting_in_flight: u64,
    /// Bytes per second, BBR only.
    pub delivery_rate: u64,
    pub send_quantum: u64,
    /// When the last recovery period of BBR started, 0 for never.
    pub recovery_start: u32,
    memory: Rc<TxMemory>,
}

impl Window {
    /// `quic_cc_path_init()`: `mtu` is 1252 for IPv4 and 1232 for IPv6.
    pub(super) fn new(mtu: u64, max: u64, memory: Rc<TxMemory>) -> Self {
        let initial = (10 * mtu).min((2 * mtu).max(14720));
        memory.add(initial);
        Self {
            mtu,
            initial,
            cwnd: initial,
            cwnd_last_max: initial,
            limit_max: max,
            limit_min: 2 * mtu,
            prepared: 0,
            in_flight: 0,
            eliciting_in_flight: 0,
            delivery_rate: 0,
            send_quantum: 64 * 1024,
            recovery_start: 0,
            memory,
        }
    }

    fn change(&mut self, cwnd: u64) {
        self.memory.add(cwnd.wrapping_sub(self.cwnd));
        self.cwnd = cwnd;
    }

    /// Back to the smallest window (`quic_cc_path_reset()`).
    pub(super) fn reset(&mut self) {
        self.change(self.limit_min);
    }

    fn clamped(&self, value: u64) -> u64 {
        let max = self.limit_max.wrapping_mul(self.memory.free_ratio()) / 100;
        value.min(max).max(self.limit_min)
    }

    /// `quic_cc_path_set()`.
    pub(super) fn set(&mut self, value: u64) {
        self.change(self.clamped(value));
        self.cwnd_last_max = self.cwnd_last_max.max(self.cwnd);
    }

    /// Grows the window, if it is used (`quic_cc_path_inc()`).
    pub(super) fn grow(&mut self, by: u64) {
        if self.in_flight.wrapping_mul(2) >= self.cwnd || self.cwnd < 16384 {
            self.set(self.cwnd.wrapping_add(by));
        }
    }
}

impl Drop for Window {
    /// `quic_conn_release()`.
    fn drop(&mut self) {
        self.memory.add(self.cwnd.wrapping_neg());
    }
}
