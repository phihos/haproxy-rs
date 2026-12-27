//! The run queue of a thread, which `tune.h2.fe.max-concurrent-streams
//! rq-load` moderates the advertised streams by (`th_ctx->rq_total` and
//! `rq_tot_peak`).
//!
//! What waits to run here are tasks which have been woken and not yet polled.
//! The runtime does not say how many those are (its metrics do not see into a
//! `LocalSet`), so each task notes its own waking. Only where `rq-load` is set.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Wake, Waker};

use hap_config::global::RqLoad;
use parking_lot::Mutex;

/// C: `RUNQUEUE_DEPTH`, what `rq-load auto` stands for unless
/// `tune.runqueue-depth` says otherwise.
const RUNQUEUE_DEPTH: u32 = 280;

/// C: `RQ_LOAD_SAMPLES`.
const SAMPLES: u32 = 512;

static COUNTING: AtomicBool = AtomicBool::new(false);

thread_local! {
    static QUEUED: Arc<AtomicU32> = Arc::default();
    /// The decaying peak of the queue, and how many polls are left of the
    /// round of the queue it was last looked at in.
    static PEAK: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
}

/// Has the tasks made from here on count themselves.
pub(crate) fn count_runs(rq_load: RqLoad) {
    if rq_load != RqLoad::Ignore {
        COUNTING.store(true, Ordering::Relaxed);
    }
}

/// One task: whether it is in the queue, and how to wake it.
struct Entry {
    queued: AtomicBool,
    queue: Arc<AtomicU32>,
    task: Mutex<Option<Waker>>,
}

impl Wake for Entry {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.queue.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(task) = self.task.lock().as_ref() {
            task.wake_by_ref();
        }
    }
}

/// The place of a task of the calling thread in its run queue.
pub(crate) struct Runnable(Arc<Entry>);

/// The place of a new task, which is queued; `None` where nothing counts.
pub(crate) fn runnable() -> Option<Runnable> {
    COUNTING.load(Ordering::Relaxed).then(Runnable::new)
}

impl Runnable {
    fn new() -> Runnable {
        let queue = QUEUED.with(Arc::clone);
        queue.fetch_add(1, Ordering::Relaxed);
        Runnable(Arc::new(Entry {
            queued: AtomicBool::new(true),
            queue,
            task: Mutex::new(None),
        }))
    }

    /// The task is about to be polled with `outer`: it has left the queue, and
    /// gets the waker which puts it back.
    pub(crate) fn running(&self, outer: &Waker) -> Waker {
        let entry = &self.0;
        let (mut peak, mut left) = PEAK.get();
        if left == 0 {
            // C looks once for each round of its queue.
            let queued = entry.queue.load(Ordering::Relaxed);
            peak = add_peak(peak, queued);
            left = queued.max(1);
        }
        PEAK.set((peak, left - 1));
        {
            let mut task = entry.task.lock();
            if !task.as_ref().is_some_and(|t| t.will_wake(outer)) {
                *task = Some(outer.clone());
            }
        }
        if entry.queued.swap(false, Ordering::AcqRel) {
            entry.queue.fetch_sub(1, Ordering::Relaxed);
        }
        Waker::from(entry.clone())
    }
}

impl Drop for Runnable {
    fn drop(&mut self) {
        // Left as queued, so that a waker which is still held counts nothing.
        if self.0.queued.swap(true, Ordering::AcqRel) {
            self.0.queue.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// `swrate_add_peak_local`.
fn add_peak(sum: u32, value: u32) -> u32 {
    let scaled = value.saturating_mul(SAMPLES);
    if scaled > sum {
        scaled
    } else {
        sum - sum.div_ceil(SAMPLES) + value
    }
}

/// How loaded the calling thread's run queue is.
pub(crate) fn current() -> u32 {
    let queued = QUEUED.with(|q| q.load(Ordering::Relaxed));
    queued.max(PEAK.get().0.div_ceil(SAMPLES))
}

/// The streams to allow of `streams` at `load` (`h2c_max_concurrent_streams`):
/// beyond the limit, fewer by the square of the ratio.
pub(crate) fn moderated(
    streams: u32,
    rq_load: RqLoad,
    runqueue_depth: Option<i32>,
    min: u32,
    load: u32,
) -> u32 {
    let limit = match rq_load {
        RqLoad::Ignore => return streams,
        RqLoad::Auto => runqueue_depth
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n != 0)
            .unwrap_or(RUNQUEUE_DEPTH),
        RqLoad::Limit(n) => n,
    };
    let mut allowed = u64::from(streams);
    if load > limit {
        let (limit, load) = (u64::from(limit), u64::from(load));
        allowed = allowed * limit / load * limit / load;
    }
    // Never more than `streams`, from which it was made.
    (allowed as u32).max(min)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_go_down_by_the_square_of_the_excess() {
        let at = |load| moderated(100, RqLoad::Limit(10), None, 1, load);
        assert_eq!(at(0), 100);
        assert_eq!(at(10), 100);
        assert_eq!(at(20), 25);
        assert_eq!(at(30), 11);
        assert_eq!(at(1000), 1);
        assert_eq!(moderated(100, RqLoad::Limit(1), None, 7, 9), 7);
        assert_eq!(moderated(100, RqLoad::Ignore, None, 1, 1000), 100);
        assert_eq!(moderated(100, RqLoad::Auto, None, 1, 280), 100);
        assert_eq!(moderated(100, RqLoad::Auto, None, 1, 560), 25);
        assert_eq!(moderated(100, RqLoad::Auto, Some(40), 1, 80), 25);
    }

    #[test]
    fn a_task_is_queued_from_its_waking_to_its_poll() {
        let queued = || QUEUED.with(|q| q.load(Ordering::Relaxed));
        let task = Runnable::new();
        assert_eq!(queued(), 1);
        let waker = task.running(Waker::noop());
        assert_eq!(queued(), 0);
        waker.wake_by_ref();
        waker.wake_by_ref();
        assert_eq!(queued(), 1);
        drop(task);
        assert_eq!(queued(), 0);
        waker.wake();
        assert_eq!(queued(), 0);
    }
}
