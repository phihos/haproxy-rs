//! A step of a handshake behind what else is ready, one step of the thread for
//! each look at its sockets.
//!
//! C keeps the tasklet of a connection which is in its handshake in a queue of
//! its own, of which the scheduler runs one between two polls: the requests of
//! established connections wait for one handshake at most, however many have
//! arrived. A task here which has something to compute waits for the others in
//! the line, then lets the sockets be looked at and what they woke run.
//! C: ssl_sock_init(), ssl_sock_io_cb(), process_runnable_tasks(): TASK_HEAVY

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

thread_local! {
    /// The line of the thread's handshakes, first come first served.
    static LINE: Arc<Semaphore> = Arc::new(Semaphore::new(1));
}

/// The turn of one step: the next in the line waits until this is dropped, which
/// is to be done as soon as the step has been computed. It must not be held
/// while waiting for a peer.
pub(crate) type Turn = Option<OwnedSemaphorePermit>;

/// Waits for the turn of the calling handshake. A caller which is dropped
/// meanwhile leaves the line.
pub(crate) async fn turn() -> Turn {
    // Nothing closes a line.
    let permit = LINE.with(Arc::clone).acquire_owned().await.ok();
    // Woken again once the runtime has polled its driver, behind the tasks
    // which that woke.
    tokio::task::yield_now().await;
    permit
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use super::turn;

    #[test]
    fn one_step_between_two_polls_of_what_else_is_ready() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let rounds = Rc::new(Cell::new(0));
            let seen = Rc::new(RefCell::new(Vec::new()));
            let other = tokio::task::spawn_local({
                let rounds = rounds.clone();
                async move {
                    loop {
                        rounds.set(rounds.get() + 1);
                        tokio::task::yield_now().await;
                    }
                }
            });
            let steps: Vec<_> = (0..8)
                .map(|step| {
                    let (rounds, seen) = (rounds.clone(), seen.clone());
                    tokio::task::spawn_local(async move {
                        let turn = turn().await;
                        seen.borrow_mut().push((step, rounds.get()));
                        drop(turn);
                    })
                })
                .collect();
            // One which gives up while it waits holds nothing up.
            steps[3].abort();
            for step in steps {
                let _ = step.await;
            }
            other.abort();
            let seen = seen.borrow();
            let order: Vec<i32> = seen.iter().map(|&(step, _)| step).collect();
            assert_eq!(order, [0, 1, 2, 4, 5, 6, 7]);
            assert!(seen.windows(2).all(|w| w[0].1 < w[1].1), "{seen:?}");
        });
    }
}
