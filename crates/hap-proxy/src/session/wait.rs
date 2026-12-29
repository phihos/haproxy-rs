//! The wait of a connection for bytes of a request: the socket, one timer, and one word from whatever
//! stops the proxies. Every idle connection holds it, so it is made by hand: a `Sleep`, and a number for
//! its place among those the thread wakes.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::{Poll, Waker};

use tokio::io::AsyncRead;
use tokio::time::{Instant, sleep_until};

use crate::h1::{ReadError, Reader};
use crate::runtime::Shared;

/// Those of a thread who wait to hear that the state of the process has changed, which one task watches
/// for all of them. One entry for each wait under way, so no more than there are connections; an entry
/// goes as its wait ends or is dropped, and serves the next.
#[derive(Default)]
struct Stops {
    /// How often it has changed.
    changes: u32,
    places: Vec<Place>,
    /// The first free place, or [`NONE`].
    free: u32,
    watched: bool,
}

enum Place {
    Free(u32),
    Waiting(Waker),
}

const NONE: u32 = u32::MAX;

thread_local! {
    static STOPS: RefCell<Stops> = const {
        RefCell::new(Stops {
            changes: 0,
            places: Vec::new(),
            free: NONE,
            watched: false,
        })
    };
}

/// Says that nobody watches, as the task which did goes with its runtime.
struct Watcher;

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = STOPS.try_with(|stops| stops.borrow_mut().watched = false);
    }
}

/// The changes heard of so far. What is looked at after this call, and found as it was, is told of by
/// [`Changes::since`] once it changes.
pub(crate) fn changes(shared: &Shared) -> Changes {
    STOPS.with_borrow_mut(|stops| {
        if !stops.watched {
            stops.watched = true;
            let watcher = Watcher;
            let mut state = shared.state.subscribe();
            tokio::task::spawn_local(async move {
                let _watcher = watcher;
                while state.changed().await.is_ok() {
                    tell();
                }
            });
        }
        Changes(stops.changes)
    })
}

/// Wakes all who wait.
fn tell() {
    let woken: Vec<Waker> = STOPS.with_borrow_mut(|stops| {
        stops.changes = stops.changes.wrapping_add(1);
        stops
            .places
            .iter()
            .filter_map(|place| match place {
                Place::Waiting(waker) => Some(waker.clone()),
                Place::Free(_) => None,
            })
            .collect()
    });
    for waker in woken {
        waker.wake();
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Changes(u32);

/// The place of one wait among those which are told.
struct Listening {
    since: u32,
    at: u32,
}

impl Listening {
    fn new(since: Changes) -> Listening {
        Listening {
            since: since.0,
            at: NONE,
        }
    }

    fn poll(&mut self, waker: &Waker) -> Poll<()> {
        STOPS.with_borrow_mut(|stops| {
            if stops.changes != self.since {
                return Poll::Ready(());
            }
            if self.at != NONE {
                if let Place::Waiting(old) = &mut stops.places[self.at as usize] {
                    old.clone_from(waker);
                }
            } else if stops.free != NONE {
                self.at = stops.free;
                let place = &mut stops.places[self.at as usize];
                if let Place::Free(next) = std::mem::replace(place, Place::Waiting(waker.clone())) {
                    stops.free = next;
                }
            } else {
                // No thread has as many connections.
                self.at = u32::try_from(stops.places.len()).unwrap_or(NONE - 1);
                stops.places.push(Place::Waiting(waker.clone()));
            }
            Poll::Pending
        })
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        if self.at == NONE {
            return;
        }
        let _ = STOPS.try_with(|stops| {
            let mut stops = stops.borrow_mut();
            let free = stops.free;
            stops.places[self.at as usize] = Place::Free(free);
            stops.free = self.at;
        });
    }
}

/// How a wait ended.
pub(crate) enum Waited {
    Read(Result<usize, ReadError>),
    /// The state of the process has changed since the look which the caller gave.
    Changed,
}

/// [`Reader::fill`] until `until` at most, also ended by a change since `since`, if that is given.
///
/// Every waiting connection holds this future: an `async fn` would keep the arguments beside what it
/// makes of them.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold each of them twice"
)]
pub(crate) fn wait<'a, R: AsyncRead + Unpin>(
    reader: &'a mut Reader<R>,
    until: Option<Instant>,
    since: Option<Changes>,
) -> impl Future<Output = Waited> + 'a {
    async move {
        if reader.owes_turn() {
            tokio::task::yield_now().await;
            reader.turn_had();
        }
        let mut listening = since.map(Listening::new);
        let mut timer = pin!(until.map(sleep_until));
        poll_fn(|context| {
            if let Poll::Ready(read) = reader.poll_fill_now(context) {
                return Poll::Ready(Waited::Read(read));
            }
            if let Some(listening) = &mut listening
                && listening.poll(context.waker()).is_ready()
            {
                return Poll::Ready(Waited::Changed);
            }
            match timer.as_mut().as_pin_mut() {
                Some(timer) => timer
                    .poll(context)
                    .map(|()| Waited::Read(Err(ReadError::TimedOut))),
                None => Poll::Pending,
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::task::Context;

    use super::*;

    #[test]
    fn a_wait_which_ends_leaves_its_place_to_the_next() {
        let context = Context::from_waker(Waker::noop());
        let since = Changes(STOPS.with_borrow(|stops| stops.changes));
        let (mut first, mut second) = (Listening::new(since), Listening::new(since));
        assert!(first.poll(context.waker()).is_pending());
        assert!(second.poll(context.waker()).is_pending());
        let place = first.at;
        drop(first);
        let mut third = Listening::new(since);
        assert!(third.poll(context.waker()).is_pending());
        assert_eq!(third.at, place);
        tell();
        assert!(second.poll(context.waker()).is_ready());
        assert!(third.poll(context.waker()).is_ready());
    }
}
