//! What `profiling.tasks on` measures of a stream's task: the time it ran and
//! the time between a wake and its run, which the `cpu_ns_*` and `lat_ns_*`
//! fetches give. Nothing of it is there while tasks are not profiled.
//! C: activity.c: run_tasks_from_lists(), stream.c: stream_cond_update_cpu_usage()

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Wake, Waker};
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

impl Timing {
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

    /// One run of the task.
    pub fn run<T>(
        self: &Arc<Self>,
        context: &Context<'_>,
        poll: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        self.waker.lock().clone_from(context.waker());
        let now = self.now();
        let woken = self.woken.swap(0, Ordering::Relaxed);
        if woken != 0 {
            let waited = now.saturating_sub(woken);
            self.latency.fetch_add(waited, Ordering::Relaxed);
        }
        self.running.store(now, Ordering::Relaxed);
        let waker = Waker::from(self.clone());
        let result = poll(&mut Context::from_waker(&waker));
        self.account();
        result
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
        let context = Context::from_waker(Waker::noop());
        let first: Poll<()> = timing.run(&context, |inner| {
            inner.waker().wake_by_ref();
            std::thread::sleep(std::time::Duration::from_millis(2));
            Poll::Pending
        });
        assert!(first.is_pending());
        assert!(timing.cpu() >= 2_000_000);
        let waited = timing.latency();
        let _ = timing.run(&context, |_| Poll::Ready(()));
        assert!(timing.latency() >= waited + 2_000_000);
    }
}
