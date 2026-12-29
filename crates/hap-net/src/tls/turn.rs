//! A step of a handshake behind what else is ready, one step of the thread for
//! each look at its sockets.
//!
//! C keeps the tasklet of a connection which is in its handshake in a queue of
//! its own, of which the scheduler runs one between two polls: the requests of
//! established connections wait for one handshake at most, however many have
//! arrived. A task here which has something to compute waits for the others in
//! the line, then lets the sockets be looked at and what they woke run.
//! C: ssl_sock_init(), ssl_sock_io_cb(), process_runnable_tasks(): TASK_HEAVY

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::marker::PhantomData;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use tokio::task::yield_now;

/// The line of the handshakes of a thread, first come first served.
#[derive(Default)]
struct Line {
    /// Somebody has the turn, or is about to.
    taken: Cell<bool>,
    waiting: RefCell<VecDeque<Rc<Place>>>,
}

/// One who waits in the line.
#[derive(Default)]
struct Place {
    waker: Cell<Option<Waker>>,
    /// The turn is its own.
    called: Cell<bool>,
    /// It no longer waits.
    gone: Cell<bool>,
}

thread_local! {
    static LINE: Line = Line::default();
}

/// The turn of one step: the next in the line waits until this is dropped, which
/// is to be done as soon as the step has been computed. It must not be held
/// while waiting for a peer.
pub struct Turn(PhantomData<*const ()>);

impl Drop for Turn {
    fn drop(&mut self) {
        pass_on();
    }
}

/// Calls the next in the line, to be run once the runtime has polled its driver
/// and behind the tasks which that woke.
fn pass_on() {
    LINE.with(|line| {
        while let Some(next) = line.waiting.borrow_mut().pop_front() {
            if next.gone.get() {
                continue;
            }
            next.called.set(true);
            if let Some(waker) = next.waker.take() {
                // What `yield_now` does, for the other task: woken by itself
                // it would go to the back of the queue a second time.
                let _ = pin!(yield_now()).poll(&mut Context::from_waker(&waker));
            }
            return;
        }
        line.taken.set(false);
    });
}

/// A wait which may be given up.
struct Waiting(Option<Rc<Place>>);

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some(place) = self.0.take() {
            place.gone.set(true);
            if place.called.get() {
                pass_on();
            }
        }
    }
}

/// Waits for the turn of the calling handshake. A caller which is dropped
/// meanwhile leaves the line.
pub async fn turn() -> Turn {
    let free = LINE.with(|line| !line.taken.replace(true));
    if free {
        let turn = Turn(PhantomData);
        // Behind what else is ready and what the driver has to say.
        yield_now().await;
        return turn;
    }
    let place = Rc::new(Place::default());
    LINE.with(|line| line.waiting.borrow_mut().push_back(place.clone()));
    let mut waiting = Waiting(Some(place));
    poll_fn(|cx| match &waiting.0 {
        Some(place) if !place.called.get() => {
            place.waker.set(Some(cx.waker().clone()));
            Poll::Pending
        }
        _ => Poll::Ready(()),
    })
    .await;
    waiting.0 = None;
    Turn(PhantomData)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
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
            let steps: Vec<_> = (0..8u8)
                .map(|step| {
                    let (seen, from, fifth) = (seen.clone(), from.clone(), fifth.clone());
                    spawn_local(async move {
                        let turn = turn().await;
                        seen.borrow_mut().push(("step", step));
                        from.try_write(&[step]).expect("room");
                        drop(turn);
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
