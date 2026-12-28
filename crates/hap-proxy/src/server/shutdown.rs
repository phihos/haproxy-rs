//! Ending the streams which hold a slot of a server, for `shutdown sessions
//! server`, `on-marked-down shutdown-sessions`, `on-marked-up
//! shutdown-backup-sessions` and the statistics page.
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
    /// What `set-nice` set, plus [`NICE_SET`]; 0 while no rule has.
    nice: AtomicU32,
    /// What `profiling.tasks on` measures of the task.
    pub(crate) timing: std::sync::OnceLock<crate::stream::timing::Timed>,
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

/// The streams of a server which a command or a change of state may end, in a
/// list for each thread, so that streams of several threads do not take the
/// same lock. C: `srv->per_thr[].streams`
#[derive(Debug)]
pub struct Holders(Box<[Shard]>);

/// On a cache line of its own.
#[derive(Debug, Default)]
#[repr(align(64))]
struct Shard(Mutex<Held>);

/// Each stream in a place which the next one may take.
#[derive(Debug, Default)]
struct Held {
    streams: Vec<Option<Weak<Kill>>>,
    free: Vec<usize>,
}

impl Holders {
    pub fn new(threads: usize) -> Holders {
        Holders((0..threads.max(1)).map(|_| Shard::default()).collect())
    }

    /// Takes the stream in; `remove` is given what comes back.
    pub fn add(&self, thread: usize, stream: &Arc<Kill>) -> Holder {
        let list = thread % self.0.len();
        let mut held = self.0[list].0.lock();
        let stream = Some(Arc::downgrade(stream));
        let place = match held.free.pop() {
            Some(place) => {
                held.streams[place] = stream;
                place
            }
            None => {
                held.streams.push(stream);
                held.streams.len() - 1
            }
        };
        Holder { list, place }
    }

    pub fn remove(&self, holder: Holder) {
        let mut held = self.0[holder.list].0.lock();
        held.streams[holder.place] = None;
        held.free.push(holder.place);
    }

    pub fn end_all(&self, cause: u8) {
        for shard in &self.0 {
            let held = shard.0.lock();
            for stream in held.streams.iter().flatten().filter_map(Weak::upgrade) {
                stream.end(cause);
            }
        }
    }
}

/// The place of a stream in [`Holders`].
#[derive(Debug, Clone, Copy)]
pub struct Holder {
    list: usize,
    place: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_those_still_held_are_told() {
        let holders = Holders::new(2);
        let (gone, held) = (Arc::new(Kill::default()), Arc::new(Kill::default()));
        let key = holders.add(0, &gone);
        holders.add(1, &held);
        holders.remove(key);
        holders.end_all(b'K');
        assert_eq!(held.told().await, b'K');
        assert_eq!(gone.cause.load(Ordering::Acquire), 0);
    }
}
