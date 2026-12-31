//! The time as of the thread's turn: read once, when it is first asked for, and
//! the same for the polls of tasks which follow, until the thread has slept or
//! [`KEPT_FOR`] of them have run. C reads the clock once a turn of its loop
//! (`now_ms`, `date`) and stamps everything in that turn alike.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

/// The polls after which a busy thread reads the clock again: they take some
/// tens of microseconds, well within the millisecond the times are told in.
const KEPT_FOR: u8 = 32;

thread_local! {
    /// Whether a task is being polled: outside, nothing says when the time
    /// grows old.
    static INSIDE: Cell<bool> = const { Cell::new(false) };
    static POLLS: Cell<u8> = const { Cell::new(0) };
    static NOW: Cell<Option<Instant>> = const { Cell::new(None) };
    static DATE: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// The time of the running turn, or the clock's outside one.
pub(crate) fn now() -> Instant {
    if !INSIDE.get() {
        return Instant::now();
    }
    NOW.get().unwrap_or_else(|| {
        let now = Instant::now();
        NOW.set(Some(now));
        now
    })
}

/// The wall clock of the running turn, since the epoch (C's `date`).
pub(crate) fn date() -> Duration {
    let read = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    };
    if !INSIDE.get() {
        return read();
    }
    DATE.get().unwrap_or_else(|| {
        let date = read();
        DATE.set(Some(date));
        date
    })
}

/// How long ago `then` was, nothing for what has been stamped since the clock
/// was read.
pub(crate) fn since(then: impl Into<std::time::Instant>) -> Duration {
    now().into_std().saturating_duration_since(then.into())
}

pin_project_lite::pin_project! {
    /// A task whose clock is read anew at each of its polls, as QUIC's round
    /// trips and pacing want it.
    pub(crate) struct Fresh<F> {
        #[pin]
        task: F,
    }
}

pub(crate) fn fresh<F>(task: F) -> Fresh<F> {
    Fresh { task }
}

impl<F: Future> Future for Fresh<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        renew();
        self.project().task.poll(context)
    }
}

/// Forgets what was read: the thread has slept, or what comes next measures
/// less than a millisecond.
pub(crate) fn renew() {
    POLLS.set(0);
    NOW.set(None);
    DATE.set(None);
}

/// A turn of a task, for as long as this lives.
pub(crate) struct Running(bool);

pub(crate) fn turn() -> Running {
    let polls = POLLS.get();
    if polls >= KEPT_FOR {
        renew();
    } else {
        POLLS.set(polls + 1);
    }
    Running(INSIDE.replace(true))
}

impl Drop for Running {
    fn drop(&mut self) {
        INSIDE.set(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_has_one_time() {
        renew();
        let outer = turn();
        let (first, dated) = (now(), date());
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(now(), first);
        assert_eq!(date(), dated);
        assert_eq!(since(Instant::now()), Duration::ZERO);
        drop(outer);
        assert!(now() > first);
        // The polls which follow keep it, until there have been too many.
        for _ in 1..KEPT_FOR {
            let _turn = turn();
            assert_eq!(now(), first);
        }
        for _ in 0..2 {
            drop(turn());
        }
        let _turn = turn();
        assert!(now() > first);
        std::thread::sleep(Duration::from_millis(2));
        renew();
        assert!(now() > first + Duration::from_millis(3));
    }
}
