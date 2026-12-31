//! What one side of an exchange tells the other. Both are parts of one task,
//! so flags and the task's waker do what [`tokio::sync::Notify`] would, whose
//! list of waiters costs a lock at each wait which is begun and dropped, and
//! each request has several. One waker serves every signal of an exchange: it
//! is the same task whichever is waited for.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::task::{Poll, Waker};

/// What may be told, each to one waiter.
#[derive(Clone, Copy)]
pub(super) enum Signal {
    /// The response is through, or has nothing left which would end it.
    Answered,
    ServerTimeoutChanged,
    /// The client's leaving, where it has its whole response.
    ClientGone,
    /// Anything the response's side looks at.
    Changed,
}

/// The signals of one exchange. A permit which was given while nothing waited
/// is taken by the next wait, as with [`tokio::sync::Notify::notify_one`].
#[derive(Default)]
pub(super) struct Signals {
    /// A bit for each [`Signal`] which has a permit.
    given: Cell<u8>,
    /// A bit for each which has been waited for and not told since.
    waited: Cell<u8>,
    waiter: Cell<Option<Waker>>,
    /// Set while the one who waits is going to be polled again in the same
    /// poll of the task: it is then not woken, and `missed` says so.
    held: Cell<bool>,
    missed: Cell<bool>,
}

impl Signals {
    pub(super) fn notify_one(&self, signal: Signal) {
        let bit = 1 << signal as u8;
        self.given.set(self.given.get() | bit);
        if self.waited.get() & bit != 0 {
            self.waited.set(self.waited.get() & !bit);
            if self.held.get() {
                self.missed.set(true);
                return;
            }
            // The waker stays for the other signals' waits.
            let waiter = self.waiter.take();
            if let Some(waiter) = &waiter {
                waiter.wake_by_ref();
            }
            self.waiter.set(waiter);
        }
    }

    /// Runs `poll`, whose signals wake nobody, and says whether one was for
    /// somebody who waits: the caller then polls that one itself. A wake of the
    /// task's own would cost a turn of the scheduler in which nothing is new.
    pub(super) fn held<T>(&self, poll: impl FnOnce() -> T) -> (T, bool) {
        self.held.set(true);
        let done = poll();
        self.held.set(false);
        (done, self.missed.replace(false))
    }

    /// Waits for the permit and takes it. One wait for a signal at a time.
    pub(super) fn notified(&self, signal: Signal) -> impl Future<Output = ()> + '_ {
        let bit = 1 << signal as u8;
        poll_fn(move |context| {
            if self.given.get() & bit != 0 {
                self.given.set(self.given.get() & !bit);
                return Poll::Ready(());
            }
            let waiter = match self.waiter.take() {
                Some(waiter) if waiter.will_wake(context.waker()) => waiter,
                _ => context.waker().clone(),
            };
            self.waiter.set(Some(waiter));
            self.waited.set(self.waited.get() | bit);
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
        let signals = Signals::default();
        {
            let mut wait = pin!(signals.notified(Signal::Changed));
            let mut other = pin!(signals.notified(Signal::Answered));
            assert!(wait.as_mut().poll(&mut context).is_pending());
            assert!(other.as_mut().poll(&mut context).is_pending());
            signals.notify_one(Signal::Changed);
            assert_eq!(woken.0.load(Ordering::Relaxed), 1);
            assert!(wait.as_mut().poll(&mut context).is_ready());
            assert!(other.as_mut().poll(&mut context).is_pending());
            signals.notify_one(Signal::Answered);
            assert_eq!(woken.0.load(Ordering::Relaxed), 2);
            assert!(other.as_mut().poll(&mut context).is_ready());
        }
        // Held: the permit is given, the caller is told and nobody is woken.
        let mut wait = pin!(signals.notified(Signal::Changed));
        assert!(wait.as_mut().poll(&mut context).is_pending());
        let ((), missed) = signals.held(|| signals.notify_one(Signal::Changed));
        assert!(missed);
        assert_eq!(woken.0.load(Ordering::Relaxed), 2);
        assert!(wait.as_mut().poll(&mut context).is_ready());
        // Given to nobody, and once.
        signals.notify_one(Signal::Changed);
        signals.notify_one(Signal::Changed);
        assert_eq!(woken.0.load(Ordering::Relaxed), 2);
        assert!(
            pin!(signals.notified(Signal::Changed))
                .poll(&mut context)
                .is_ready()
        );
        assert!(
            pin!(signals.notified(Signal::Changed))
                .poll(&mut context)
                .is_pending()
        );
    }
}
