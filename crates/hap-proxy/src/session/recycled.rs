//! The box of the future of one request. It is large, and allocating and
//! freeing it for each request would cost more than all the rest of holding
//! none while a connection waits: a thread keeps some for the next.
//! C: the pools

use std::any::Any;
use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// How many boxes a thread keeps: as many requests may follow each other on
/// other connections before one needs a new one. Under load the requests of
/// hundreds of connections are under way and their number goes up and down.
const KEPT: usize = 32;

type Slot<F> = Pin<Box<Option<F>>>;

thread_local! {
    static SPARE: RefCell<Vec<Box<dyn Any>>> = const { RefCell::new(Vec::new()) };
}

/// A future in a box which goes back to the thread once it is done. One which
/// is dropped before that takes its box along.
pub(crate) struct Recycled<F> {
    slot: Option<Box<Slot<F>>>,
}

/// Puts the future `make` returns into a box of the thread.
pub(crate) fn recycled<F: Future + 'static>(make: impl FnOnce() -> F) -> Recycled<F> {
    // One of this type: the requests of HTTP/1 and of HTTP/3 on a thread have
    // boxes of their own. The last one is looked at first.
    let spare = SPARE.with_borrow_mut(|spare| {
        let at = spare.iter().rposition(|slot| slot.is::<Slot<F>>())?;
        Some(spare.swap_remove(at))
    });
    let slot = match spare.and_then(|slot| slot.downcast::<Slot<F>>().ok()) {
        Some(slot) => slot,
        None => Box::new(Box::pin(None)),
    };
    // Built where it stays, in a new box too: a box made around it would have it
    // copied there, all its kilobytes.
    let mut slot = slot;
    slot.set(Some(make()));
    Recycled { slot: Some(slot) }
}

impl<F: Future + 'static> Future for Recycled<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        let future = self.slot.as_mut().and_then(|s| (**s).as_mut().as_pin_mut());
        // Nothing to run once it is done: such a future is not asked again.
        let Some(future) = future else {
            return Poll::Pending;
        };
        let Poll::Ready(output) = future.poll(context) else {
            return Poll::Pending;
        };
        if let Some(mut slot) = self.slot.take() {
            slot.set(None);
            SPARE.with_borrow_mut(|spare| {
                if spare.len() < KEPT {
                    spare.push(slot);
                }
            });
        }
        Poll::Ready(output)
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Context, Waker};

    use super::*;

    #[test]
    fn a_box_serves_the_next_and_holds_nothing_in_between() {
        let held = Rc::new(());
        let mut context = Context::from_waker(Waker::noop());
        let mut run = || {
            let kept = held.clone();
            let mut future = recycled(|| async move { Rc::strong_count(&kept) });
            let at = future.slot.as_ref().map(|s| std::ptr::from_ref(&**s));
            assert_eq!(pin!(&mut future).poll(&mut context), Poll::Ready(2));
            assert_eq!(Rc::strong_count(&held), 1);
            at
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn a_box_of_another_type_does_not_hide_the_one_of_this() {
        let mut context = Context::from_waker(Waker::noop());
        let mut run = |wide: bool| {
            if wide {
                let mut future = recycled(|| async { [0u8; 64].len() });
                let at = future
                    .slot
                    .as_ref()
                    .map(|s| std::ptr::from_ref(&**s).addr());
                assert_eq!(pin!(&mut future).poll(&mut context), Poll::Ready(64));
                at
            } else {
                let mut future = recycled(|| async { 1 });
                let at = future
                    .slot
                    .as_ref()
                    .map(|s| std::ptr::from_ref(&**s).addr());
                assert_eq!(pin!(&mut future).poll(&mut context), Poll::Ready(1));
                at
            }
        };
        let (narrow, wide) = (run(false), run(true));
        assert_eq!(run(false), narrow);
        assert_eq!(run(true), wide);
    }
}
