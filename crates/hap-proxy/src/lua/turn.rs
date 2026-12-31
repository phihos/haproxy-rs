//! The turns of functions which have given up theirs and are ready for the next, as a task which wakes itself
//! in C (`task_wakeup()`): behind those which wait already. The thread looks at its sockets after
//! `tune.runqueue-depth` tasks, as C does, not after each turn.
//!
//! Not `tokio::task::yield_now`: tokio wakes those which have yielded that way in the reverse of the order in
//! which they did, so that two functions run `A B B A` where C's run `A B A B`.

use std::future::poll_fn;
use std::task::Poll;

/// Returns once those which were ready before have run.
pub(crate) async fn turn() {
    let mut asked = false;
    poll_fn(|cx| {
        if asked {
            return Poll::Ready(());
        }
        asked = true;
        // A task which wakes itself goes to the end of the thread's queue, and is polled when its place
        // comes, whatever else wakes it before.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use tokio::task::{JoinHandle, spawn_local};

    use super::*;

    #[test]
    fn turns_are_taken_in_the_order_they_were_asked_for() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build_local(Default::default())
            .unwrap();
        let order = Rc::new(RefCell::new(String::new()));
        runtime.block_on(async {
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
