//! What a failure of either side becomes.

use crate::checks::Observed;
use crate::filters::Failed;
use crate::server;
use crate::stream::client::{Client, Request, RequestError};
use crate::stream::phases;
use crate::stream::{Outcome, Stream};
use hap_config::proxy::connections::RetryOn;
use hap_stick::Event;

use super::reply::{Local, answer, refuse};
use super::{Progress, ResponseError, Stage};

/// Whether `retry-on` has the request sent again for this.
pub(super) fn retries(on: RetryOn, error: &ResponseError<'_>) -> bool {
    match error {
        ResponseError::ServerClosed => on.contains(RetryOn::DISCONNECTED),
        ResponseError::ServerTimeout => on.contains(RetryOn::TIMEOUT),
        ResponseError::Invalid | ResponseError::Truncated => on.contains(RetryOn::JUNK_RESPONSE),
        ResponseError::Status => true,
        ResponseError::Unwritable
        | ResponseError::Short
        | ResponseError::ClientGone
        | ResponseError::ClientTimeout(_)
        | ResponseError::ClientGoneLast
        | ResponseError::Rule(_)
        | ResponseError::Filter(..) => false,
    }
}

/// The statuses `retry-on` names (`l7_status_match`).
pub(super) fn retried_status(on: RetryOn, status: u16) -> bool {
    let flag = match status {
        401 => RetryOn::STATUS_401,
        403 => RetryOn::STATUS_403,
        404 => RetryOn::STATUS_404,
        408 => RetryOn::STATUS_408,
        421 => RetryOn::STATUS_421,
        425 => RetryOn::STATUS_425,
        429 => RetryOn::STATUS_429,
        500 => RetryOn::STATUS_500,
        501 => RetryOn::STATUS_501,
        502 => RetryOn::STATUS_502,
        503 => RetryOn::STATUS_503,
        504 => RetryOn::STATUS_504,
        _ => return false,
    };
    on.contains(flag)
}

/// Whether the server has refused the early data the request went as.
pub(super) fn early_refused(stream: &Stream<'_>) -> bool {
    stream
        .server_conn
        .as_ref()
        .is_some_and(server::ServerConn::early_refused)
}

/// Ends a stream whose response could not be had or finished.
pub(super) async fn response_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    error: ResponseError<'_>,
) -> Outcome {
    let started = progress.head_sent.get();
    let phase = if started { b'D' } else { b'H' };
    // With `empty-response` C leaves it to the end of the stream, which has
    // no status after an interim response: it logs 0.
    if !started
        && matches!(error, ResponseError::ServerClosed)
        && progress.closed_with_interim.get()
        && progress
            .retry_on
            .is_some_and(|on| on.contains(RetryOn::DISCONNECTED))
    {
        stream.close_without_status();
        stream.end(b"SD");
        return Outcome::Close;
    }
    // What the server has not taken it has not seen: the client may send it
    // again (425), and no failure of the request is counted.
    let early = matches!(error, ResponseError::ServerClosed) && early_refused(stream);
    let (cause, local) = match error {
        ResponseError::ServerClosed if early => (b'S', Some(Local::Error(425))),
        ResponseError::ServerClosed => (b'S', Some(Local::Error(502))),
        ResponseError::ServerTimeout => (b's', Some(Local::Error(504))),
        ResponseError::Invalid | ResponseError::Truncated => (b'P', Some(Local::Error(502))),
        ResponseError::Unwritable => (b'I', Some(Local::Error(500))),
        ResponseError::Short => (b'C', None),
        ResponseError::ClientGone => (b'C', None),
        // Not retried after all.
        ResponseError::Status => return Outcome::Close,
        ResponseError::ClientGoneLast => {
            stream.end(b"CL");
            return Outcome::Close;
        }
        ResponseError::ClientTimeout(last) => {
            stream.end(&[b'c', if last { b'L' } else { phase }]);
            return Outcome::Close;
        }
        ResponseError::Filter(failed, stage) => {
            return filter_failed(stream, client, started, (failed, stage)).await;
        }
        ResponseError::Rule(intercept) => {
            // Nothing can be said once the response is under way.
            if started {
                return Outcome::Close;
            }
            return phases::answer(stream, client, intercept).await;
        }
    };
    if !started {
        match error {
            ResponseError::ServerClosed => stream.observe(Observed::Closed),
            ResponseError::ServerTimeout => stream.observe(Observed::ReadTimeout),
            ResponseError::Invalid | ResponseError::Truncated => {
                stream.observe(Observed::InvalidHeaders);
            }
            _ => {}
        }
    }
    // The server's doing, before the head or inside the response
    // (`stream_inc_http_fail_ctr`).
    if matches!(cause, b'S' | b's' | b'P') && !early {
        stream.count_tracked(Event::HttpFail);
    }
    stream.end(&[cause, phase]);
    match local {
        // Nothing can be said once the response is under way.
        Some(local) if !started => answer(stream, client, local).await,
        _ => Outcome::Close,
    }
}

/// Ends a stream a filter of the response has failed. What can still be said depends on how far the response
/// has got (`handle_analyzer_result`).
async fn filter_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    started: bool,
    (failed, stage): (Failed, Stage),
) -> Outcome {
    // `txn:done` ends the response in its head, whatever has gone (`SF_FINST_H`).
    let body = stage == Stage::Body && matches!(failed, Failed::Error);
    let phase = if body { b'D' } else { b'H' };
    let cause = match failed {
        Failed::Error => b'P',
        _ => b'L',
    };
    stream.end(&[cause, phase]);
    if matches!(failed, Failed::Closed) {
        stream.close_without_status();
    }
    if started {
        return Outcome::Close;
    }
    match failed {
        Failed::Reply(message) => answer(stream, client, Local::Made(message)).await,
        // Once the status is the response's, nothing is said in its place.
        Failed::Error | Failed::Refused if stage == Stage::Start => {
            answer(stream, client, Local::Error(502)).await
        }
        Failed::Refused if stage == Stage::Headers => {
            answer(stream, client, Local::Error(502)).await
        }
        _ => Outcome::Close,
    }
}

/// Ends a stream a filter of the request has failed while the body was passed on.
pub(super) async fn request_filter_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    failed: Failed,
) -> Outcome {
    let started = progress.head_sent.get();
    // `txn:done` of the request ends it there (`SF_FINST_R`).
    stream.end(&match failed {
        Failed::Error if started => *b"PD",
        Failed::Error => *b"PH",
        _ => *b"LR",
    });
    // `return_bad_req`
    if matches!(failed, Failed::Error) {
        stream.front(|c| c.failed_requests += 1);
    }
    if matches!(failed, Failed::Closed) {
        stream.close_without_status();
    }
    if started {
        return Outcome::Close;
    }
    match failed {
        Failed::Reply(message) => answer(stream, client, Local::Made(message)).await,
        Failed::Error | Failed::Refused => refuse(stream, client, 400).await,
        Failed::Closed => Outcome::Close,
    }
}

pub(super) async fn request_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    progress: &Progress,
    (error, last): (RequestError, bool),
) -> Outcome {
    let started = progress.head_sent.get();
    // The server is connected: what is missing is its response or the rest.
    let phase = match (started, last) {
        (false, _) => b'H',
        (true, false) => b'D',
        (true, true) => b'L',
    };
    let (cause, status) = match error {
        // What was left of it is not looked at, and no status is noted.
        RequestError::Closed | RequestError::Reset if client.split().0.overtaken() => (b'C', 0),
        RequestError::Closed | RequestError::Reset => (b'C', 400),
        // C answers an upload that stalls as it does one that is cut off.
        RequestError::TimedOut => (b'c', 400),
        RequestError::Invalid(status) => (b'P', status),
    };
    stream.end(&[cause, phase]);
    // `return_bad_req`
    if matches!(error, RequestError::Invalid(_)) {
        stream.front(|c| c.failed_requests += 1);
    }
    if started {
        return Outcome::Close;
    }
    stream.status = status;
    // A client which has closed is not answered: the status is for the log.
    if matches!(error, RequestError::Closed | RequestError::Reset) {
        return Outcome::Close;
    }
    refuse(stream, client, status).await
}
