//! What one side of an exchange tells the other. Both are parts of one task,
//! so flags and the task's waker do what [`tokio::sync::Notify`] would, whose
//! list of waiters costs a lock at each wait which is begun and dropped, and
//! each request has several. One waker serves every signal of an exchange: it
//! is the same task whichever is waited for.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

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
    pub(super) fn notified(&self, signal: Signal) -> Notified<'_> {
        Notified {
            signals: self,
            bit: 1 << signal as u8,
        }
    }
}

/// [`Signals::notified`]. One which is dropped is waited for no more, so that
/// a signal is missed only by who still waits for it.
pub(super) struct Notified<'a> {
    signals: &'a Signals,
    bit: u8,
}

impl Future for Notified<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let Notified { signals, bit } = *self;
        if signals.given.get() & bit != 0 {
            signals.given.set(signals.given.get() & !bit);
            return Poll::Ready(());
        }
        let waiter = match signals.waiter.take() {
            Some(waiter) if waiter.will_wake(context.waker()) => waiter,
            _ => context.waker().clone(),
        };
        signals.waiter.set(Some(waiter));
        signals.waited.set(signals.waited.get() | bit);
        Poll::Pending
    }
}

impl Drop for Notified<'_> {
    fn drop(&mut self) {
        let waited = &self.signals.waited;
        waited.set(waited.get() & !self.bit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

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
        // One which is dropped is not waited for.
        {
            let mut dropped = pin!(signals.notified(Signal::Answered));
            assert!(dropped.as_mut().poll(&mut context).is_pending());
        }
        let ((), missed) = signals.held(|| signals.notify_one(Signal::Answered));
        assert!(!missed);
        assert!(
            pin!(signals.notified(Signal::Answered))
                .poll(&mut context)
                .is_ready()
        );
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
