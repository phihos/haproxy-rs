//! A step of a handshake behind what else is ready, one step of the thread for
//! each look at its sockets.
//!
//! C keeps the tasklet of a connection which is in its handshake in a queue of
//! its own, of which the scheduler runs one between two polls: the requests of
//! established connections wait for one handshake at most, however many have
//! arrived. A task here which has something to compute waits for the others in
//! the line, then lets the sockets be looked at and what they woke run.
//! C: ssl_sock_init(), ssl_sock_io_cb(), process_runnable_tasks(): TASK_HEAVY

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;
use tokio::task::yield_now;

/// The line of the handshakes of a thread, first come first served.
#[derive(Default)]
struct Line(Mutex<Queue>);

#[derive(Default)]
struct Queue {
    /// Those who wait; one which gives up leaves an entry which leads nowhere.
    waiting: VecDeque<Weak<Place>>,
    /// The task which calls them is there.
    paced: bool,
}

/// One who waits in the line.
#[derive(Default)]
struct Place {
    called: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

thread_local! {
    static LINE: Arc<Line> = Arc::default();
}

/// Waits for the turn of the calling handshake, which is then to compute its
/// step before it waits for anything else. The line goes on whether or not the
/// caller ever runs again.
pub async fn turn() {
    let mut turn = Turn::default();
    poll_fn(|cx| turn.poll_turn(cx)).await;
}

/// [`turn`] for a step taken from a poll, which keeps its place from one call
/// to the next.
#[derive(Default)]
pub(crate) struct Turn(Option<Arc<Place>>);

impl Turn {
    /// Ready once it is the caller's turn, which it then has for this poll:
    /// the next call asks for another one.
    pub(crate) fn poll_turn(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let place = self.0.get_or_insert_with(join);
        if place.called.load(Ordering::Relaxed) {
            self.0 = None;
            return Poll::Ready(());
        }
        *place.waker.lock() = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// A new place at the end of the line.
fn join() -> Arc<Place> {
    let place = Arc::new(Place::default());
    LINE.with(|line| {
        let mut queue = line.0.lock();
        queue.waiting.push_back(Arc::downgrade(&place));
        if !std::mem::replace(&mut queue.paced, true) {
            drop(tokio::spawn(pace(Paced(line.clone()))));
        }
    });
    place
}

/// The line as the task which calls has it: the next to wait makes another one
/// if this one goes, with its runtime too.
struct Paced(Arc<Line>);

impl Drop for Paced {
    fn drop(&mut self) {
        self.0.0.lock().paced = false;
    }
}

/// Calls one after the other, a look of the driver apart, until nobody waits.
async fn pace(line: Paced) {
    loop {
        let mut some = false;
        {
            let mut queue = line.0.0.lock();
            // C: more than one once a thousand are waiting.
            let mut calls = 1 + queue.waiting.len() / 1024;
            while calls > 0 {
                let Some(next) = queue.waiting.pop_front() else {
                    break;
                };
                let Some(place) = next.upgrade() else {
                    continue;
                };
                place.called.store(true, Ordering::Relaxed);
                if let Some(waker) = place.waker.lock().take() {
                    // What `yield_now` does, for the other task: it is woken
                    // once the driver has been polled, behind what that woke.
                    let _ = pin!(yield_now()).poll(&mut Context::from_waker(&waker));
                }
                some = true;
                calls -= 1;
            }
        }
        if !some {
            return;
        }
        yield_now().await;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::Future;
    use std::rc::Rc;

    use tokio::net::UnixStream;
    use tokio::task::{AbortHandle, spawn_local};

    use super::turn;

    #[test]
    fn what_a_step_causes_is_handled_before_the_next_step() {
        // As a thread of ours runs its connections.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build_local(Default::default())
            .expect("a runtime");
        runtime.block_on(async {
            let seen = Rc::new(RefCell::new(Vec::new()));
            let (from, to) = UnixStream::pair().expect("a pair of sockets");
            let (from, to) = (Rc::new(from), Rc::new(to));
            // Stands for the requests: woken by the driver.
            let other = spawn_local({
                let seen = seen.clone();
                async move {
                    let mut byte = [0];
                    loop {
                        to.readable().await.expect("readable");
                        while let Ok(1) = to.try_read(&mut byte) {
                            seen.borrow_mut().push(("read", byte[0]));
                        }
                    }
                }
            });
            let fifth = Rc::new(RefCell::new(None::<AbortHandle>));
            // Nor does one which is called and never looks.
            let mut idle = Box::pin(turn());
            std::future::poll_fn(|cx| {
                assert!(idle.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let steps: Vec<_> = (0..8u8)
                .map(|step| {
                    let (seen, from, fifth) = (seen.clone(), from.clone(), fifth.clone());
                    spawn_local(async move {
                        turn().await;
                        seen.borrow_mut().push(("step", step));
                        from.try_write(&[step]).expect("room");
                        // One which gives up as it is called holds nothing up.
                        if step == 4 {
                            fifth.borrow().as_ref().expect("spawned").abort();
                        }
                    })
                })
                .collect();
            *fifth.borrow_mut() = Some(steps[5].abort_handle());
            // Nor does one which gives up while it waits.
            steps[3].abort();
            for step in steps {
                let _ = step.await;
            }
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            other.abort();
            let expected: Vec<_> = [0, 1, 2, 4, 6, 7]
                .iter()
                .flat_map(|&step| [("step", step), ("read", step)])
                .collect();
            assert_eq!(*seen.borrow(), expected);
        });
    }
}
