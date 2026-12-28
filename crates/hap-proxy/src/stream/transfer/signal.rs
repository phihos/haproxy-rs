//! What one side of an exchange tells the other. Both are parts of one task,
//! so a flag and the task's waker do what [`tokio::sync::Notify`] would, whose
//! list of waiters costs a lock at each wait which is begun and dropped, and
//! each request has several.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::task::{Poll, Waker};

/// A permit for one waiter. One which was given while nothing waited is taken
/// by the next wait, as with [`tokio::sync::Notify::notify_one`].
#[derive(Default)]
pub(super) struct Signal {
    given: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

impl Signal {
    pub(super) fn notify_one(&self) {
        self.given.set(true);
        if let Some(waiter) = self.waiter.take() {
            waiter.wake();
        }
    }

    /// Waits for the permit and takes it. One wait at a time.
    pub(super) fn notified(&self) -> impl Future<Output = ()> + '_ {
        poll_fn(|context| {
            if self.given.replace(false) {
                return Poll::Ready(());
            }
            let waiter = match self.waiter.take() {
                Some(waiter) if waiter.will_wake(context.waker()) => waiter,
                _ => context.waker().clone(),
            };
            self.waiter.set(Some(waiter));
            Poll::Pending
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake};

    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_permit_wakes_who_waits_or_is_kept() {
        let woken = Arc::new(Woken(AtomicUsize::new(0)));
        let waker = Waker::from(woken.clone());
        let mut context = Context::from_waker(&waker);
        let signal = Signal::default();
        {
            let mut wait = pin!(signal.notified());
            assert!(wait.as_mut().poll(&mut context).is_pending());
            signal.notify_one();
            assert_eq!(woken.0.load(Ordering::Relaxed), 1);
            assert!(wait.as_mut().poll(&mut context).is_ready());
        }
        // Given to nobody, and once.
        signal.notify_one();
        signal.notify_one();
        assert!(pin!(signal.notified()).poll(&mut context).is_ready());
        assert!(pin!(signal.notified()).poll(&mut context).is_pending());
    }
}
