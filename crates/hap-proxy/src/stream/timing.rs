//! What `profiling.tasks on` measures of a stream's task: the time it ran and
//! the time between a wake and its run, which the `cpu_ns_*` and `lat_ns_*`
//! fetches give. Nothing of it is there while tasks are not profiled.
//! C: activity.c: run_tasks_from_lists(), stream.c: stream_cond_update_cpu_usage()

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Wake, Waker};
use std::time::Instant;

use parking_lot::Mutex;

#[derive(Debug)]
pub(crate) struct Timing {
    base: Instant,
    /// Nanoseconds after `base`, plus one; 0 for none.
    woken: AtomicU64,
    running: AtomicU64,
    cpu: AtomicU64,
    latency: AtomicU64,
    /// What the task is woken with.
    waker: Mutex<Waker>,
}

/// A timed task: its figures, and what it is polled with, which is made once
/// so that a run of a task which is not timed pays nothing for it.
pub(crate) type Timed = (Arc<Timing>, Waker);

impl Timing {
    /// [`Timing::new`] with the waker of the task's runs.
    pub fn timed() -> Timed {
        let timing = Timing::new();
        let own = Waker::from(timing.clone());
        (timing, own)
    }

    pub fn new() -> Arc<Timing> {
        Arc::new(Timing {
            base: Instant::now(),
            // A new task is woken to run for the first time.
            woken: AtomicU64::new(1),
            running: AtomicU64::new(0),
            cpu: AtomicU64::new(0),
            latency: AtomicU64::new(0),
            waker: Mutex::new(Waker::noop().clone()),
        })
    }

    fn now(&self) -> u64 {
        self.base.elapsed().as_nanos() as u64 + 1
    }

    /// Starts a run of the task, which [`Timing::account`] ends; `woken_by`
    /// is what wakes it.
    #[cold]
    pub fn begin(&self, woken_by: &Waker) {
        self.waker.lock().clone_from(woken_by);
        let now = self.now();
        let woken = self.woken.swap(0, Ordering::Relaxed);
        if woken != 0 {
            let waited = now.saturating_sub(woken);
            self.latency.fetch_add(waited, Ordering::Relaxed);
        }
        self.running.store(now, Ordering::Relaxed);
    }

    /// Counts the run so far, as C does before a log line so that it has it.
    pub fn account(&self) {
        let since = self.running.swap(0, Ordering::Relaxed);
        if since != 0 {
            let ran = self.now().saturating_sub(since);
            self.cpu.fetch_add(ran, Ordering::Relaxed);
        }
    }

    pub fn cpu(&self) -> u64 {
        self.cpu.load(Ordering::Relaxed)
    }

    pub fn latency(&self) -> u64 {
        self.latency.load(Ordering::Relaxed)
    }
}

impl Wake for Timing {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self
            .woken
            .compare_exchange(0, self.now(), Ordering::Relaxed, Ordering::Relaxed);
        self.waker.lock().wake_by_ref();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_and_waits_are_added_up() {
        let timing = Timing::new();
        let millis = std::time::Duration::from_millis(2);
        timing.begin(Waker::noop());
        Waker::from(timing.clone()).wake_by_ref();
        std::thread::sleep(millis);
        timing.account();
        assert!(timing.cpu() >= 2_000_000);
        let waited = timing.latency();
        timing.begin(Waker::noop());
        timing.account();
        assert!(timing.latency() >= waited + 2_000_000);
    }
}
