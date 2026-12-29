//! What connections carry, for those who count it.

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Instant;

use hap_core::freq::FreqCtr;

/// Told of the bytes a [`Transport`](crate::Transport) carries, those inside
/// TLS where it has it. It goes where the transport goes and is dropped with
/// it.
pub trait Meter: Send {
    fn received(&self, bytes: usize);
    fn sent(&self, bytes: usize);
}

impl std::fmt::Debug for dyn Meter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Meter")
    }
}

/// What each thread has sent. A thread alone writes its own.
#[derive(Default)]
struct Sent {
    total: AtomicU64,
    /// The `freq_ctr` of the 32-byte blocks of each second (`out_32bps`), which
    /// is read without a lock.
    tick: AtomicU32,
    curr: AtomicU32,
    prev: AtomicU32,
}

impl Sent {
    fn rate(&self) -> FreqCtr {
        FreqCtr {
            tick: self.tick.load(Ordering::Relaxed),
            curr: self.curr.load(Ordering::Relaxed),
            prev: self.prev.load(Ordering::Relaxed),
        }
    }
}

static SENT: Mutex<Vec<Arc<Sent>>> = Mutex::new(Vec::new());

thread_local! {
    static OWN: Arc<Sent> = {
        let own = Arc::new(Sent::default());
        SENT.lock().unwrap_or_else(PoisonError::into_inner).push(own.clone());
        own
    };
}

/// The period of the rate in milliseconds.
const SECOND: u32 = 1000;

thread_local! {
    static CLOCK: Cell<fn() -> Instant> = const { Cell::new(Instant::now) };
}

/// Has this thread take the time of what it sends from `clock`: the runtime's
/// reads the system's once a turn, as C's `now_ms` does.
pub fn read_clock_with(clock: fn() -> Instant) {
    CLOCK.set(clock);
}

/// The milliseconds of the rate's clock, late enough for the first event to
/// start a period of its own.
fn now_ms() -> u32 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    let elapsed = CLOCK.get()().saturating_duration_since(*START);
    (elapsed.as_millis() as u32).wrapping_add(2 * SECOND)
}

/// Counts bytes written to the socket of a stream connection, or of a stream of
/// QUIC or QMux sent for the first time (`increment_send_rate`).
pub fn count_sent(bytes: usize) {
    if bytes == 0 {
        return;
    }
    OWN.with(|own| {
        let sum = own.total.load(Ordering::Relaxed) + bytes as u64;
        own.total.store(sum, Ordering::Relaxed);
        let mut rate = own.rate();
        rate.update(now_ms(), SECOND, ((bytes as u64 + 16) / 32) as u32);
        own.tick.store(rate.tick, Ordering::Relaxed);
        own.curr.store(rate.curr, Ordering::Relaxed);
        own.prev.store(rate.prev, Ordering::Relaxed);
    });
}

/// The bytes sent since the start (`TotalBytesOut`).
pub fn total_sent() -> u64 {
    let threads = SENT.lock().unwrap_or_else(PoisonError::into_inner);
    threads
        .iter()
        .map(|own| own.total.load(Ordering::Relaxed))
        .sum()
}

/// The bytes sent over the last second, in steps of 32 (`BytesOutRate`).
pub fn sent_rate() -> u64 {
    let now = now_ms();
    let threads = SENT.lock().unwrap_or_else(PoisonError::into_inner);
    let blocks = threads
        .iter()
        .map(|own| u64::from(own.rate().read(now, SECOND)));
    blocks.sum::<u64>() * 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_each_thread_sends_adds_up() {
        let before = total_sent();
        count_sent(3);
        std::thread::spawn(|| count_sent(4)).join().unwrap();
        // Other tests of the crate send too.
        assert!(total_sent() >= before + 7);
        count_sent(3200);
        assert!(sent_rate() >= 3200);
    }
}
