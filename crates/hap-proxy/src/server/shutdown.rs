//! Ending the streams which hold a slot of a server, for `on-marked-down
//! shutdown-sessions` and `on-marked-up shutdown-backup-sessions`.
//! C: server.c: srv_shutdown_streams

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
}

impl Kill {
    /// One more run of the stream's task (`cpu_calls`).
    pub fn ran(&self) {
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::Relaxed)
    }

    /// Completes with the cause of the termination state: `D` or `U`, and `K`
    /// for the hard stop, which ends every stream.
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

/// The streams of a server which a change of state may end.
#[derive(Debug, Default)]
pub struct Holders(Mutex<Vec<Weak<Kill>>>);

impl Holders {
    pub fn add(&self, stream: &Arc<Kill>) {
        self.0.lock().push(Arc::downgrade(stream));
    }

    pub fn remove(&self, stream: &Arc<Kill>) {
        let mut holders = self.0.lock();
        if let Some(at) = holders
            .iter()
            .position(|h| std::ptr::eq(h.as_ptr(), Arc::as_ptr(stream)))
        {
            holders.swap_remove(at);
        }
    }

    pub fn end_all(&self, cause: u8) {
        for stream in self.0.lock().iter().filter_map(Weak::upgrade) {
            stream.cause.store(cause, Ordering::Release);
            stream.told.notify_one();
        }
    }
}
