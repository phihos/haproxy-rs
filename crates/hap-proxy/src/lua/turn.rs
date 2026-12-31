//! The turns of functions which have given up theirs and are ready for the next, as a task which wakes itself
//! in C (`task_wakeup()`): behind those which wait already, after the thread has looked at its sockets.
//!
//! `tokio::task::yield_now` alone does not do: tokio wakes those which have yielded in the reverse of the
//! order in which they did, so that two functions run `A B B A` where C's run `A B A B`.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::task::{Poll, Waker};

use tokio::task::{spawn_local, yield_now};

thread_local! {
    /// Who waits for the next round, in the order they came.
    static WAITING: RefCell<Vec<Waker>> = const { RefCell::new(Vec::new()) };
    /// How many rounds have been given.
    static ROUND: Cell<u64> = const { Cell::new(0) };
}

/// Returns in the next round, after those which have asked before.
pub(crate) async fn turn() {
    let mut asked = None;
    poll_fn(|cx| {
        let round = ROUND.get();
        if let Some(asked) = asked {
            // Something else of this task may have woken it: its place stays.
            return match asked == round {
                true => Poll::Pending,
                false => Poll::Ready(()),
            };
        }
        asked = Some(round);
        let first = WAITING.with_borrow_mut(|waiting| {
            waiting.push(cx.waker().clone());
            waiting.len() == 1
        });
        if first {
            spawn_local(give());
        }
        Poll::Pending
    })
    .await;
}

/// Wakes those which wait, once the sockets have been looked at. The tasks of a thread run in the order in
/// which they are woken.
async fn give() {
    yield_now().await;
    ROUND.set(ROUND.get().wrapping_add(1));
    // The list keeps its room: nobody adds to it while it is emptied.
    WAITING.with_borrow_mut(|waiting| waiting.drain(..).for_each(Waker::wake));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;
    use tokio::task::{JoinHandle, LocalSet};

    #[test]
    fn turns_are_taken_in_the_order_they_were_asked_for() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let order = Rc::new(RefCell::new(String::new()));
        LocalSet::new().block_on(&runtime, async {
            let tasks: Vec<JoinHandle<()>> = "ABC"
                .chars()
                .map(|name| {
                    let order = order.clone();
                    spawn_local(async move {
                        for _ in 0..3 {
                            order.borrow_mut().push(name);
                            turn().await;
                        }
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
        });
        assert_eq!(*order.borrow(), "ABCABCABC");
    }
}
