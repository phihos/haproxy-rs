//! When a stream sends what it has read, among the streams of its thread.
//!
//! C's poller reads every socket which is ready before the tasks it has woken
//! send, so the sends of a thread come in a run and their receivers are woken
//! once for many of them. Here a task reads, looks at and sends one message
//! after the other: each receiver falls asleep again between two sends, and a
//! send which has to wake its receiver costs several times one which finds it
//! running. So a task which has a message to pass on goes to the back of the
//! run queue first, where others have work too.
//!
//! In C the requests of a turn go out before its responses. A response's head
//! therefore waits longer than a request's: for a task of the thread which is
//! queued behind them all and then wakes the responses, so that no stream is
//! polled more often than for one turn.
//! C: conn_fd_handler, run_tasks_from_lists

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::task::{Poll, Waker};

use tokio::task::spawn_local;

use crate::h1::back_of_queue;

/// Lets what is queued on the thread run before the caller goes on, if other
/// connections' tasks have run since the calling one was last polled. A thread
/// with one busy connection pays nothing.
///
/// `waits` is set meanwhile, for the other side of the exchange; it is cleared
/// however the wait ends, also where the caller is dropped in it.
pub(super) async fn after_the_others(waits: &Cell<bool>) {
    if !crate::watchdog::among_others() {
        return;
    }
    let _waiting = Raised::new(waits);
    // To the back of the queue at once: `yield_now` would first have the driver
    // polled.
    back_of_queue().await;
}

/// [`after_the_others`] for the head of a response: it lets the requests of the
/// turn go out first.
pub(super) async fn after_the_requests(waits: &Cell<bool>) {
    if !crate::watchdog::among_others() {
        return;
    }
    let _waiting = Raised::new(waits);
    behind_the_rest().await;
}

/// The responses of a thread which wait for the requests of the turn.
struct Late {
    /// Emptied each time the thread's task for them runs.
    waiting: RefCell<Vec<Waker>>,
    /// That task, once it has run.
    task: RefCell<Option<Waker>>,
    spawned: Cell<bool>,
}

thread_local! {
    static LATE: Late = const {
        Late {
            waiting: RefCell::new(Vec::new()),
            task: RefCell::new(None),
            spawned: Cell::new(false),
        }
    };
}

/// Waits until what is queued on the thread now has run, and what that queues
/// before its own turn at the back has come.
async fn behind_the_rest() {
    let mut waited = false;
    poll_fn(|context| {
        if waited {
            return Poll::Ready(());
        }
        waited = true;
        LATE.with(|late| {
            let mut waiting = late.waiting.borrow_mut();
            let first = waiting.is_empty();
            waiting.push(context.waker().clone());
            if !late.spawned.replace(true) {
                spawn_local(wake_the_late());
            } else if first && let Some(task) = late.task.borrow().as_ref() {
                task.wake_by_ref();
            }
        });
        Poll::Pending
    })
    .await;
}

/// The thread's task which wakes the waiting responses, at the place of the run
/// queue it has come to. It ends with the runtime.
async fn wake_the_late() {
    let _ending = Ending;
    poll_fn(|context| {
        LATE.with(|late| {
            *late.task.borrow_mut() = Some(context.waker().clone());
            for waker in late.waiting.borrow_mut().drain(..) {
                waker.wake();
            }
        });
        Poll::<()>::Pending
    })
    .await;
}

/// Forgets the task with its runtime, so that the next one spawns its own.
struct Ending;

impl Drop for Ending {
    fn drop(&mut self) {
        let _ = LATE.try_with(|late| {
            late.spawned.set(false);
            late.task.replace(None);
            late.waiting.borrow_mut().clear();
        });
    }
}

/// A flag which is set for as long as this lives.
struct Raised<'a>(&'a Cell<bool>);

impl<'a> Raised<'a> {
    fn new(flag: &'a Cell<bool>) -> Raised<'a> {
        flag.set(true);
        Raised(flag)
    }
}

impl Drop for Raised<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    #[test]
    fn responses_go_behind_the_requests_of_a_turn() {
        // Twice: the second runtime of a thread gets a task of its own.
        for _ in 0..2 {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build_local(Default::default())
                .unwrap();
            let order = runtime.block_on(async {
                let order = Rc::new(RefCell::new(Vec::new()));
                for _ in 0..2 {
                    let tasks: Vec<_> = ["R1", "q1", "R2", "q2"]
                        .into_iter()
                        .map(|name| {
                            let order = order.clone();
                            spawn_local(async move {
                                if name.starts_with('R') {
                                    behind_the_rest().await;
                                } else {
                                    back_of_queue().await;
                                }
                                order.borrow_mut().push(name);
                            })
                        })
                        .collect();
                    for task in tasks {
                        task.await.unwrap();
                    }
                }
                order.take()
            });
            assert_eq!(order, ["q1", "q2", "R1", "R2"].repeat(2));
        }
    }
}
