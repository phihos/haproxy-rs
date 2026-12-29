//! The time as of a task's turn: read once, when it is first asked for, and
//! the same until the task waits. C reads the clock once a turn of its loop
//! (`now_ms`, `date`) and stamps everything in that turn alike.

use std::cell::Cell;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy)]
enum Turn {
    /// No task is being polled: nothing says when the time grows old.
    Outside,
    Unread,
    Read(Instant),
}

thread_local! {
    static TURN: Cell<Turn> = const { Cell::new(Turn::Outside) };
    static DATE: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// The time of the running turn, or the clock's outside one.
pub(crate) fn now() -> Instant {
    match TURN.get() {
        Turn::Read(at) => at,
        Turn::Unread => {
            let at = Instant::now();
            TURN.set(Turn::Read(at));
            at
        }
        Turn::Outside => Instant::now(),
    }
}

/// The wall clock of the running turn, since the epoch (C's `date`).
pub(crate) fn date() -> Duration {
    let read = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    };
    if matches!(TURN.get(), Turn::Outside) {
        return read();
    }
    DATE.get().unwrap_or_else(|| {
        let date = read();
        DATE.set(Some(date));
        date
    })
}

/// How long ago `then` was, nothing for what has been stamped since the turn
/// began.
pub(crate) fn since(then: impl Into<std::time::Instant>) -> Duration {
    now().into_std().saturating_duration_since(then.into())
}

/// A turn of a task, for as long as this lives.
pub(crate) struct Running(Turn, Option<Duration>);

pub(crate) fn turn() -> Running {
    Running(TURN.replace(Turn::Unread), DATE.replace(None))
}

impl Drop for Running {
    fn drop(&mut self) {
        TURN.set(self.0);
        DATE.set(self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_has_one_time() {
        let outer = turn();
        let (first, dated) = (now(), date());
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(now(), first);
        assert_eq!(date(), dated);
        assert_eq!(since(Instant::now()), Duration::ZERO);
        drop(outer);
        assert!(now() > first);
    }
}
