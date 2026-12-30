//! The turns in which a thread starts the processes of external checks.
//! `Command::spawn()` comes back only when the program runs, which on a busy
//! machine takes several milliseconds. Hundreds of checks which are due
//! together would hold up everything else of the thread for seconds, their
//! time limits included, so the thread looks at its sockets and timers between
//! any two of them. C's `fork()` does not wait for the program.

use std::rc::Rc;

use tokio::sync::Semaphore;
use tokio::task::yield_now;

/// Runs `start`, one of them at a time with a look at what else is to do before
/// each.
pub(super) async fn in_turn<T>(start: impl FnOnce() -> T) -> T {
    thread_local! {
        static TURN: Rc<Semaphore> = Rc::new(Semaphore::new(1));
    }
    let turn = TURN.with(Rc::clone);
    // Nothing closes it.
    let _turn = turn.acquire().await;
    // Behind the look at sockets and timers, and what they have woken.
    yield_now().await;
    start()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn slow_starts_do_not_make_a_timer_wait_for_all_of_them() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let began = Instant::now();
            let starts: Vec<_> = (0..50)
                .map(|_| {
                    let slow = || std::thread::sleep(Duration::from_millis(20));
                    tokio::task::spawn_local(in_turn(slow))
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let woken = began.elapsed();
            assert!(woken < Duration::from_millis(500), "{woken:?}");
            for start in starts {
                start.await.expect("a start");
            }
        });
    }
}
