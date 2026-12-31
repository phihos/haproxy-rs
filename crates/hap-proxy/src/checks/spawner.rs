//! The turns in which a thread starts the processes of external checks. A start
//! holds the thread until the child has called `exec()`, which on a busy
//! machine takes milliseconds. Hundreds of checks which are due together would
//! hold up everything else of the thread for seconds, their time limits
//! included, so the thread looks at its sockets and timers between any two of
//! them.

use std::rc::Rc;

use tokio::sync::Semaphore;
use tokio::task::yield_now;

/// Comes back when the caller may start its process, which it does before it
/// waits for anything else. What lets a check run is asked behind this: a
/// command may have come meanwhile.
pub(super) async fn turn() {
    thread_local! {
        static TURN: Rc<Semaphore> = Rc::new(Semaphore::new(1));
    }
    let turn = TURN.with(Rc::clone);
    // Nothing closes it. The next one is woken as this comes back, and runs
    // once the caller waits.
    let _turn = turn.acquire().await;
    // Behind the look at sockets and timers, and what they have woken.
    yield_now().await;
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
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
            let allowed = Rc::new(Cell::new(true));
            let starts: Vec<_> = (0..50)
                .map(|_| {
                    let allowed = allowed.clone();
                    tokio::task::spawn_local(async move {
                        turn().await;
                        let started = allowed.get();
                        if started {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        started
                    })
                })
                .collect();
            crate::runtime::timer::sleep(Duration::from_millis(50)).await;
            let woken = began.elapsed();
            assert!(woken < Duration::from_millis(500), "{woken:?}");
            // What is said now reaches the ones which have not started.
            allowed.set(false);
            let mut ran = 0;
            for start in starts {
                ran += i32::from(start.await.expect("a start"));
            }
            assert!(ran < 25, "{ran}");
        });
    }
}
