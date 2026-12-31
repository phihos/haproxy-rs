//! The turns of functions which have given up theirs and are ready for the next, as a task which wakes itself
//! in C (`task_wakeup()`): behind those which wait already, and only after the thread has looked at its
//! sockets. C runs such a task once in each pass of its loop (`run_tasks_from_lists()` leaves a task which
//! has run in this pass), so one round of them lies between two looks, and a request which comes in while
//! scripts count waits for one slice of each, not for all of their slices.
//!
//! Neither of tokio's two ways does alone. A task which wakes itself goes into the queue being worked off and
//! runs `tune.runqueue-depth` times before a socket is looked at. `tokio::task::yield_now` waits for that
//! look, but wakes those which wait in the reverse of the order in which they came: `A B B A` where C has
//! `A B A B`.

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
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::task::JoinHandle;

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

    /// A socket with something to read is looked at between two rounds, not after the event interval.
    #[test]
    fn sockets_are_looked_at_between_rounds() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build_local(Default::default())
            .unwrap();
        runtime.block_on(async {
            let order = Rc::new(RefCell::new(String::new()));
            let (mut writer, mut reader) = tokio::net::UnixStream::pair().unwrap();
            writer.write_all(b"x").await.unwrap();
            let read = Rc::clone(&order);
            let reads = tokio::task::spawn_local(async move {
                reader.read_u8().await.unwrap();
                read.borrow_mut().push('r');
            });
            let spins: Vec<JoinHandle<()>> = ["A", "B"]
                .into_iter()
                .map(|name| {
                    let order = Rc::clone(&order);
                    tokio::task::spawn_local(async move {
                        for _ in 0..4 {
                            order.borrow_mut().push_str(name);
                            turn().await;
                        }
                    })
                })
                .collect();
            for spin in spins {
                spin.await.unwrap();
            }
            reads.await.unwrap();
            let order = order.borrow();
            assert!(order.find('r').unwrap() <= 4, "{order}");
        });
    }
}
