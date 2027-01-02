//! Ending the streams which hold a slot of a server, for `shutdown sessions
//! server`, `on-marked-down shutdown-sessions`, `on-marked-up
//! shutdown-backup-sessions` and the statistics page.
//! C: server.c: srv_shutdown_streams

use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;

/// What tells one stream to end.
#[derive(Debug, Default)]
pub struct Kill {
    cause: AtomicU8,
    /// The task which waits for a cause.
    waiting: Mutex<Option<Waker>>,
    /// What tells the waker in `waiting` from another, 0 and 0 for none. Only
    /// the stream's own task looks: it asks for the cause at every turn, and
    /// is spared the lock while the same waker is still there.
    registered: [AtomicUsize; 2],
    calls: AtomicU32,
    /// What `set-nice` set, plus [`NICE_SET`]; 0 while no rule has.
    nice: AtomicU32,
    /// What `profiling.tasks on` measures of the task.
    pub(crate) timing: std::sync::OnceLock<crate::stream::timing::Timed>,
    /// Bytes of the request and of the response of a stream which passes them on without
    /// telling its entry of each turn, for `show sess`. Each has one writer.
    pub(crate) passed: [AtomicU64; 2],
}

/// Above every `set-nice` value, so that a stored one is never 0.
const NICE_SET: i32 = 1 << 16;

impl Kill {
    /// One more run of the stream's task (`cpu_calls`). Only that task counts,
    /// so no locked instruction is needed for it.
    pub fn ran(&self) {
        let calls = self.calls.load(Ordering::Relaxed);
        self.calls.store(calls.wrapping_add(1), Ordering::Relaxed);
    }

    /// The run of the task under way has been counted, and is going to be again: by what
    /// takes over from what it has run so far.
    pub fn ran_already(&self) {
        let calls = self.calls.load(Ordering::Relaxed);
        self.calls.store(calls.wrapping_sub(1), Ordering::Relaxed);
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
        if let Some(waiting) = self.waiting.lock().take() {
            waiting.wake();
        }
    }

    /// Completes with the cause of the termination state: `D` or `U`, and `K`
    /// for a command and for the hard stop, which ends every stream.
    ///
    /// Only the task which asked last is woken: a stream is waited for by its
    /// own task alone.
    pub async fn told(&self) -> u8 {
        let mut hard = std::pin::pin!(crate::runtime::hard_stopped());
        std::future::poll_fn(|cx| match self.poll_cause(cx) {
            Poll::Ready(cause) => Poll::Ready(cause),
            Poll::Pending => hard.as_mut().poll(cx).map(|()| b'K'),
        })
        .await
    }

    fn poll_cause(&self, cx: &mut Context<'_>) -> Poll<u8> {
        let mut cause = self.cause.load(Ordering::Acquire);
        // Once registered, a waker stays until [`Kill::end`] takes it, which
        // wakes it after it has stored the cause. It keeps its task alive, so
        // that no other waker can look like it meanwhile.
        let like = [
            cx.waker().data() as usize,
            std::ptr::from_ref(cx.waker().vtable()) as usize,
        ];
        let [data, table] = &self.registered;
        if cause == 0
            && (data.load(Ordering::Relaxed) != like[0] || table.load(Ordering::Relaxed) != like[1])
        {
            let mut waiting = self.waiting.lock();
            if !waiting.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waiting = Some(cx.waker().clone());
            }
            data.store(like[0], Ordering::Relaxed);
            table.store(like[1], Ordering::Relaxed);
            // [`Kill::end`] takes the lock after it has stored the cause.
            cause = self.cause.load(Ordering::Acquire);
        }
        if cause == 0 {
            Poll::Pending
        } else {
            Poll::Ready(cause)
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
    async fn one_which_waits_is_woken() {
        let stream = Kill::default();
        let end = async {
            tokio::task::yield_now().await;
            stream.end(b'D');
        };
        let (cause, ()) = tokio::join!(stream.told(), end);
        assert_eq!(cause, b'D');
    }

    #[test]
    fn the_waker_which_asked_last_is_woken_however_often_it_asked() {
        #[derive(Default)]
        struct Woken(AtomicU8);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let stream = Kill::default();
        let (first, last) = (Arc::new(Woken::default()), Arc::new(Woken::default()));
        let ask = |woken: &Arc<Woken>| {
            let waker = Waker::from(woken.clone());
            stream.poll_cause(&mut Context::from_waker(&waker))
        };
        assert!(ask(&first).is_pending());
        assert!(ask(&first).is_pending());
        assert!(ask(&last).is_pending());
        assert!(ask(&last).is_pending());
        stream.end(b'D');
        assert_eq!(first.0.load(Ordering::Relaxed), 0);
        assert_eq!(last.0.load(Ordering::Relaxed), 1);
        assert_eq!(ask(&last), Poll::Ready(b'D'));
    }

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
