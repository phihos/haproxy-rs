//! The turns in which a thread starts checks. The checks of many servers are
//! due together (see [`super::now`]), and their tasks would all stand in the
//! thread's queue before anything which arrives meanwhile: a request would wait
//! for the whole batch. So while clients are served the checks start one at a
//! time, in the order they came due, and after every [`STARTS`] of them which
//! it has not slept between, the thread looks at its sockets, behind which what has arrived runs first. C
//! looks after `tune.runqueue-depth` tasks (`process_runnable_tasks()`).
//!
//! A thread which serves nobody starts them all at once: what ends together is
//! due together, and stays so, which pacing would take apart into many more
//! wake-ups of an idle thread.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::yield_now;
use tokio::time::Instant;

use crate::runtime::{Shared, ThreadInfo};

/// The starts between two looks at the sockets. Where fewer are due, as with a
/// hundred servers, nothing takes the batch apart: each part would end in a
/// turn of its own and be due alone from then on, which wakes the thread more
/// often.
const STARTS: u32 = 64;

/// How long after its last client a thread still paces: connections which open
/// for one request each are gone again between them.
const REMEMBERED: Duration = Duration::from_secs(1);

struct Pace {
    one_at_a_time: Semaphore,
    /// Since the thread last looked.
    started: Cell<u32>,
    /// The sleep which `started` was counted after.
    waits: Cell<u32>,
}

/// Whether clients have something to do with `thread`, as far as it is cheap to
/// tell.
pub(super) fn clients(shared: &Shared, thread: ThreadInfo) -> bool {
    thread_local! {
        static SEEN: Cell<(u32, Option<Instant>)> = const { Cell::new((0, None)) };
    }
    let open = shared.connections.load(Relaxed) != 0;
    let accepted = shared
        .activity
        .get(thread.index)
        .map_or(0, |activity| activity.accepted.load(Relaxed));
    let (before, at) = SEEN.get();
    if open || accepted != before {
        SEEN.set((accepted, Some(Instant::now())));
        return true;
    }
    at.is_some_and(|at| at.elapsed() < REMEMBERED)
}

/// Comes back when the caller may start its check, which it does before it waits
/// for anything else. What lets a check run is asked behind this: a command may
/// have come meanwhile. Without `clients` nobody is paced, but none overtakes
/// those which already wait.
pub(super) async fn turn(clients: bool, waits: u32) {
    thread_local! {
        static PACE: Rc<Pace> = Rc::new(Pace {
            one_at_a_time: Semaphore::new(1),
            started: Cell::new(0),
            waits: Cell::new(0),
        });
    }
    let pace = PACE.with(Rc::clone);
    if !clients && pace.one_at_a_time.available_permits() != 0 {
        return;
    }
    // Nothing closes it. The next one is woken as this comes back, and so
    // queued behind whatever the caller's check wakes at once.
    let _turn = pace.one_at_a_time.acquire().await;
    // A thread which has slept has looked.
    if pace.waits.replace(waits) != waits {
        pace.started.set(0);
    }
    let started = pace.started.get();
    if started < STARTS {
        pace.started.set(started + 1);
    } else {
        yield_now().await;
        pace.started.set(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::task::{JoinHandle, spawn_local};

    /// Of a batch of checks which are due together, no more than [`STARTS`]
    /// start before what waits at a socket, and they start in their order.
    #[test]
    fn a_batch_of_starts_lets_the_sockets_be_looked_at() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build_local(Default::default())
            .expect("a runtime");
        runtime.block_on(async {
            let (mut writer, mut reader) = tokio::net::UnixStream::pair().expect("a pair");
            let order = Rc::new(RefCell::new(Vec::new()));
            let read = Rc::clone(&order);
            let reads = spawn_local(async move {
                reader.read_u8().await.expect("a byte");
                read.borrow_mut().push(None);
            });
            // It waits for its socket before the batch is there.
            yield_now().await;
            writer.write_all(b"x").await.expect("written");
            let starts: Vec<JoinHandle<()>> = (0..STARTS * 4)
                .map(|number| {
                    let order = Rc::clone(&order);
                    spawn_local(async move {
                        turn(true, 0).await;
                        order.borrow_mut().push(Some(number));
                    })
                })
                .collect();
            for start in starts {
                start.await.expect("a start");
            }
            reads.await.expect("the reader");
            let order = order.borrow();
            let at = order.iter().position(Option::is_none).expect("the read");
            assert!(at <= STARTS as usize + 1, "{at}");
            let started: Vec<u32> = order.iter().flatten().copied().collect();
            assert!(started.into_iter().eq(0..STARTS * 4));
        });
    }
}
