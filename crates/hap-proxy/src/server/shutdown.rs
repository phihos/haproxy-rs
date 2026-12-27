//! Ending the streams which hold a slot of a server, for `shutdown sessions
//! server`, `on-marked-down shutdown-sessions`, `on-marked-up
//! shutdown-backup-sessions` and the statistics page.
//! C: server.c: srv_shutdown_streams

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Weak};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// What tells one stream to end.
#[derive(Debug, Default)]
pub struct Kill {
    cause: AtomicU8,
    told: Notify,
    calls: AtomicU32,
    /// What `set-nice` set, plus [`NICE_SET`]; 0 while no rule has.
    nice: AtomicU32,
}

/// Above every `set-nice` value, so that a stored one is never 0.
const NICE_SET: i32 = 1 << 16;

impl Kill {
    /// One more run of the stream's task (`cpu_calls`).
    pub fn ran(&self) {
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::Relaxed)
    }

    pub fn set_nice(&self, nice: i32) {
        let stored = nice.saturating_add(NICE_SET) as u32;
        self.nice.store(stored, Ordering::Relaxed);
    }

    /// The nice value a rule gave the stream.
    pub fn nice(&self) -> Option<i32> {
        match self.nice.load(Ordering::Relaxed) {
            0 => None,
            stored => Some(stored as i32 - NICE_SET),
        }
    }

    /// Has the stream end with this cause.
    pub fn end(&self, cause: u8) {
        self.cause.store(cause, Ordering::Release);
        self.told.notify_one();
    }

    /// Completes with the cause of the termination state: `D` or `U`, and `K`
    /// for a command and for the hard stop, which ends every stream.
    pub async fn told(&self) -> u8 {
        tokio::select! {
            cause = self.marked() => cause,
            () = crate::runtime::hard_stopped() => b'K',
        }
    }

    async fn marked(&self) -> u8 {
        loop {
            let cause = self.cause.load(Ordering::Acquire);
            if cause != 0 {
                return cause;
            }
            // A permit is kept, so nothing is lost between the two.
            self.told.notified().await;
        }
    }
}

/// The streams of a server which a command or a change of state may end, in
/// the order they came.
#[derive(Debug, Default)]
pub struct Holders(Mutex<Held>);

#[derive(Debug, Default)]
struct Held {
    next: u64,
    streams: BTreeMap<u64, Weak<Kill>>,
}

impl Holders {
    /// Takes the stream in; `remove` is given what comes back.
    pub fn add(&self, stream: &Arc<Kill>) -> u64 {
        let mut held = self.0.lock();
        held.next += 1;
        let key = held.next;
        held.streams.insert(key, Arc::downgrade(stream));
        key
    }

    pub fn remove(&self, key: u64) {
        self.0.lock().streams.remove(&key);
    }

    pub fn end_all(&self, cause: u8) {
        for stream in self.0.lock().streams.values().filter_map(Weak::upgrade) {
            stream.end(cause);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_those_still_held_are_told() {
        let holders = Holders::default();
        let (gone, held) = (Arc::new(Kill::default()), Arc::new(Kill::default()));
        let key = holders.add(&gone);
        holders.add(&held);
        holders.remove(key);
        holders.end_all(b'K');
        assert_eq!(held.told().await, b'K');
        assert_eq!(gone.cause.load(Ordering::Acquire), 0);
    }
}
