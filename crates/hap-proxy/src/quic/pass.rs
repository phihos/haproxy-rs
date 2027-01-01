//! Waiting until the thread has looked for events.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use parking_lot::Mutex;
use tokio::task::yield_now;

/// What the runtime wakes once it has looked for events.
#[derive(Default)]
struct Looked {
    done: AtomicBool,
    /// The task which waits.
    task: Mutex<Option<Waker>>,
}

impl Wake for Looked {
    fn wake(self: Arc<Self>) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(task) = self.task.lock().take() {
            task.wake();
        }
    }
}

/// [`yield_now`] for a task which may be woken while it waits. That one is done
/// with whatever polls the task next, such as a request which writes, or a
/// datagram which the task itself has just put into its inbox; this one is done
/// only when the runtime wakes what `yield_now` left with it, which it does
/// behind a look for events.
#[derive(Default)]
pub(super) struct Pass(Option<Arc<Looked>>);

impl Pass {
    pub(super) async fn wait(&mut self) {
        // One for all the waits of the task.
        let looked = self.0.get_or_insert_default().clone();
        looked.done.store(false, Ordering::Relaxed);
        let waker = Waker::from(looked.clone());
        let mut begun = false;
        poll_fn(|task| {
            if looked.done.load(Ordering::Relaxed) {
                return Poll::Ready(());
            }
            *looked.task.lock() = Some(task.waker().clone());
            if !std::mem::replace(&mut begun, true) {
                let yielded = pin!(yield_now()).poll(&mut Context::from_waker(&waker));
                if yielded.is_ready() {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Being woken for something else does not end the wait.
    #[test]
    fn a_wake_meanwhile_does_not_end_the_wait() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let mut pass = Pass::default();
            let mut waiting = pin!(pass.wait());
            let mut first = true;
            poll_fn(|task| {
                if std::mem::take(&mut first) {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    // Woken and polled again before the runtime has looked:
                    // `yield_now` would be done now.
                    task.waker().wake_by_ref();
                    assert!(waiting.as_mut().poll(task).is_pending());
                    return Poll::Pending;
                }
                waiting.as_mut().poll(task)
            })
            .await;
        });
    }
}
