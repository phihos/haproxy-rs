//! What is taken or written without waiting for it.
//!
//! A tokio timer of no length rings with the next millisecond, so
//! `timeout(Duration::ZERO, ..)` holds back what finds nothing to do.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use hap_net::Transport;

/// What `future` gives to one look, `None` where it would have to wait. A task
/// which has used up its turn is not told to wait for that.
pub(crate) async fn at_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(tokio::task::unconstrained(future));
    poll_fn(|context| match future.as_mut().poll(context) {
        Poll::Ready(output) => Poll::Ready(Some(output)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

/// Takes what has arrived on a connection which is about to be closed, in at
/// most `reads` reads, so that closing it does not reset it. The system is
/// asked, also where the runtime has not yet heard of what is there, as C asks
/// it (`sock_drain()`).
pub(crate) fn discard_arrived(transport: &mut Transport, scratch: &mut [u8], reads: usize) {
    for _ in 0..reads {
        if !matches!(transport.try_read(scratch), Ok(1..)) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn a_future_which_waits_is_left_at_once() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let began = Instant::now();
            for _ in 0..200 {
                assert!(at_once(std::future::pending::<()>()).await.is_none());
            }
            assert!(began.elapsed() < Duration::from_millis(100));
            assert_eq!(at_once(async { 7 }).await, Some(7));
        });
    }
}
