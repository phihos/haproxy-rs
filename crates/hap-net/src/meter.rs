//! What connections carry, for those who count it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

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
static SENT: Mutex<Vec<Arc<AtomicU64>>> = Mutex::new(Vec::new());

thread_local! {
    static OWN: Arc<AtomicU64> = {
        let own = Arc::new(AtomicU64::new(0));
        SENT.lock().unwrap_or_else(PoisonError::into_inner).push(own.clone());
        own
    };
}

/// Counts bytes written to the socket of a stream connection
/// (`increment_send_rate`).
pub(crate) fn count_sent(bytes: usize) {
    OWN.with(|own| {
        let sum = own.load(Ordering::Relaxed) + bytes as u64;
        own.store(sum, Ordering::Relaxed);
    });
}

/// The bytes written to the sockets of stream connections since the start
/// (`TotalBytesOut`).
pub fn total_sent() -> u64 {
    let threads = SENT.lock().unwrap_or_else(PoisonError::into_inner);
    threads.iter().map(|own| own.load(Ordering::Relaxed)).sum()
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
    }
}
