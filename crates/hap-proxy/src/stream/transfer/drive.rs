//! Both directions of one exchange at once, until the response is over.

use super::Signal;
use super::{Progress, ResponseError, UploadError};
use crate::stream::Stream;
use crate::stream::client::RequestError;
use crate::stream::count::counting;
use crate::stream::rarely::rarely;
use std::cell::RefCell;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

/// Runs the sending of the request and the receiving of the response. Returns
/// what each has come to, the request's if it has, and whether the response was
/// through before the request.
// Not `async fn`, which would hold the arguments twice; the type is its signature written out.
#[allow(clippy::manual_async_fn, clippy::type_complexity)]
pub(super) fn both_directions<'r>(
    cell: &RefCell<&mut Stream<'_>>,
    progress: &Progress,
    contstats: bool,
    mut request: Pin<&mut impl Future<Output = Result<(), UploadError>>>,
    mut response: Pin<&mut impl Future<Output = Result<(), ResponseError<'r>>>>,
) -> impl Future<
    Output = (
        Option<Result<(), UploadError>>,
        Option<Result<(), ResponseError<'r>>>,
        bool,
    ),
> {
    async move {
        let mut answered_early = false;
        let mut request_result = None;
        let running = || {
            // Held only while something is done to the stream.
            let mut stream = cell.try_borrow_mut().ok()?;
            let events = u8::from(progress.head_sent.get())
                | u8::from(progress.request_done.get()) << 1
                | u8::from(progress.client_left.get().is_some()) << 2;
            let (due, next) = stream.woken(events, false);
            if due {
                let read = progress.received.get();
                let wrote = match stream.filters {
                    Some(_) => progress.written.get(),
                    None => read,
                };
                stream.count_running((read, wrote), 0);
            }
            Some(next)
        };
        let response_result = std::pin::pin!(poll_fn(|context| {
            loop {
                if let Poll::Ready(result) = response.as_mut().poll(context) {
                    return Poll::Ready(Some(result));
                }
                // The response is polled again at once.
                if request_result.is_some() || progress.head_waits.get() {
                    return Poll::Pending;
                }
                let (polled, told) = progress.signals.held(|| request.as_mut().poll(context));
                let Poll::Ready(result) = polled else {
                    // What the request has told the response, it looks at now.
                    return match told {
                        true => response.as_mut().poll(context).map(Some),
                        false => Poll::Pending,
                    };
                };
                let cause = match result {
                    Err(UploadError::Client(RequestError::Closed | RequestError::Reset)) => {
                        Some(b'C')
                    }
                    Err(UploadError::Client(RequestError::TimedOut)) => Some(b'c'),
                    _ => None,
                };
                // A filter of the response which waits gives up and notes it (`SPOE_CTX_ERR_INTERRUPT`).
                if matches!(cause, Some(b'C'))
                    && let Ok(mut stream) = cell.try_borrow_mut()
                    && let Some(filters) = stream.filters.clone()
                {
                    filters.interrupt(&mut **stream);
                }
                if let Some(cause) = cause
                    && (progress.script_waits.get()
                        || cause == b'C' && progress.filter_holds_head.get())
                {
                    progress.client_left.set(Some(cause));
                    progress.signals.notify_one(Signal::Changed);
                    request_result = Some(result);
                    continue;
                }
                let failed = result.is_err();
                request_result = Some(result);
                if failed {
                    return Poll::Ready(None);
                }
            }
        }));
        // Few proxies count while the exchange runs, and their counting has a box: the future
        // of every exchange would hold its place.
        let response_result = if contstats {
            rarely(counting(response_result, true, running)).await
        } else {
            response_result.await
        };
        if matches!(response_result, Some(Ok(()))) {
            progress.response_done.set(true);
            progress.signals.notify_one(Signal::Answered);
            if !progress.request_done.get() && request_result.is_none() {
                answered_early = true;
                request_result = Some(if progress.server_failed.get() {
                    Err(UploadError::ServerGone)
                } else {
                    if contstats {
                        rarely(counting(request, true, running)).await
                    } else {
                        request.await
                    }
                });
            }
        }
        (request_result, response_result, answered_early)
    }
}
