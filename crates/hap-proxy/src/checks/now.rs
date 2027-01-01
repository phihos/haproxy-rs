//! The time which a check's next one is counted from: C's `now_ms`, read once
//! after the poll has returned and the same for every check which ends in that
//! turn of the loop. Those which end together are due together from then on, so
//! the checks of many servers gather into a few batches, and the loop wakes for
//! a batch and not for each server.
//! C: check.c: process_chk_conn(), clock.c: clock_update_local_date()

use std::cell::Cell;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::time::Instant;

use crate::runtime::{Shared, ThreadInfo};

/// How long a reading may serve. The loop counts only the waits it went to sleep
/// for: a thread with work to do looks at its sockets without that, where C
/// reads the clock again after some hundred tasks.
const LONGEST: Duration = Duration::from_millis(4);

thread_local! {
    static READ: Cell<Option<(u32, Instant)>> = const { Cell::new(None) };
}

/// How often this thread has slept.
pub(super) fn waits(shared: &Shared, thread: ThreadInfo) -> u32 {
    shared
        .activity
        .get(thread.index)
        .map_or(0, |activity| activity.loops.load(Relaxed))
}

/// The time of this thread's turn of the loop.
pub(super) fn turn(shared: &Shared, thread: ThreadInfo) -> Instant {
    read(waits(shared, thread), Instant::now())
}

fn read(waits: u32, now: Instant) -> Instant {
    match READ.get() {
        Some((seen, at)) if seen == waits && now.saturating_duration_since(at) < LONGEST => at,
        _ => {
            READ.set(Some((waits, now)));
            now
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_of_the_loop_has_one_time() {
        let now = Instant::now();
        let later = |micros| now + Duration::from_micros(micros);
        assert_eq!(read(7, now), now);
        assert_eq!(read(7, later(2500)), now);
        // The thread has slept since.
        assert_eq!(read(8, later(2600)), later(2600));
        // It has not, for as long as a turn may take.
        assert_eq!(read(8, later(2600) + LONGEST), later(2600) + LONGEST);
    }
}
