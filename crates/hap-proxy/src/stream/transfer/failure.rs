//! What a failure of either side becomes.

use super::reply::{Local, answer, refuse, unsent};
use super::server_side::Server;
use super::{Progress, ResponseError, Stage, UploadError};
use crate::checks::Observed;
use crate::filters::Failed;
use crate::server;
use crate::stream::client::{Client, Request, RequestError, Response};
use crate::stream::ends::Attempt;
use crate::stream::phases;
use crate::stream::rarely::{Rare, rarely};
use crate::stream::{Outcome, Stream};
use hap_config::proxy::connections::RetryOn;
use hap_core::term_events::event;
use hap_http::h1::Parser;
use hap_stick::Event;
use tokio::io::AsyncWriteExt;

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

/// Tells `observe` of an attempt which has failed, whether or not the request is sent again
/// (`http_wait_for_response`, and `return_bad_res` of the analyser which forwards the body).
pub(super) fn observe_failure(
    stream: &mut Stream<'_>,
    error: &ResponseError<'_>,
    progress: &Progress,
    multiplexed: bool,
) {
    let waiting = !progress.head_taken.get();
    let observed = match error {
        // A kept connection which the server has closed says nothing of it.
        ResponseError::ServerClosed if waiting && !stream.record.reused => Observed::Closed,
        ResponseError::ServerTimeout if waiting => Observed::ReadTimeout,
        ResponseError::Invalid | ResponseError::Truncated if waiting => Observed::InvalidHeaders,
        ResponseError::Invalid | ResponseError::Truncated => Observed::InvalidResponse,
        ResponseError::Filter(Failed::Error, Stage::Body) => Observed::InvalidResponse,
        _ => return,
    };
    // Where it is the server's connection which has failed, C counts it off the server before the
    // analysers see the failure: "sessions active" does not include the stream.
    if !progress.head_refused.get() && !matches!(error, ResponseError::Filter(..)) {
        stream.count_disconnection();
    }
    // A response refused once it is under way is one the server failed to give, which the end of the
    // stream does not count. A head refused on a stream of HTTP/2 counts that stream's error besides.
    let uncounted = progress.head_sent.get() || waiting && multiplexed;
    if matches!(error, ResponseError::Invalid | ResponseError::Truncated) && uncounted {
        stream.both(|c| c.failed_responses += 1);
    }
    stream.observe(observed);
}

/// Notes what `term_events` keeps of an attempt which is to be made again, by what it failed for.
pub(super) fn note_attempt(stream: &mut Stream<'_>, error: &ResponseError<'_>) {
    let how = match error {
        ResponseError::ServerClosed | ResponseError::Truncated => Attempt::Closed,
        ResponseError::ServerTimeout => Attempt::TimedOut,
        ResponseError::Invalid => Attempt::Refused,
        _ => return,
    };
    let server = stream.server_conn.as_ref();
    let probe = server.and_then(|c| c.probe.clone().or_else(|| c.mux.probe()));
    let reset = probe.is_some_and(|p| p.events().has(event::RCV_ERR));
    stream.ends.attempt_failed(how, reset);
}

/// Whether the server has refused the early data the request went as.
pub(super) fn early_refused(stream: &Stream<'_>) -> bool {
    stream
        .server_conn
        .as_ref()
        .is_some_and(server::ServerConn::early_refused)
}

/// Ends a stream whose response could not be had or finished.
pub(super) fn response_failed<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
    progress: &'a Progress,
    error: ResponseError<'a>,
) -> Rare<'a, Outcome> {
    rarely(async move {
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
            let (mut request, mut response) = client.split();
            // C ends what it sends at once. HTTP/1 then waits for the client;
            // the stream of HTTP/2 is reset and so is over.
            if !response.multiplexed() {
                response.finish().await;
                request.gone(None).await;
            } else if response.over_quic() {
                request.gone(None).await;
            }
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
        // The server's doing, before the head or inside the response
        // (`stream_inc_http_fail_ctr`).
        if matches!(cause, b'S' | b's' | b'P') && !early {
            stream.count_tracked(Event::HttpFail);
        }
        // C: `http_response_forward_body` counts its own for backend and server;
        // the frontend's goes by the termination state.
        if [cause, phase] == *b"ID" && started {
            stream.both(|c| c.internal_errors += 1);
        }
        stream.end(&[cause, phase]);
        match local {
            // Nothing can be said once the response is under way.
            Some(local) if !started => answer(stream, client, local).await,
            _ => Outcome::Close,
        }
    })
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
async fn request_filter_failed<C: Client>(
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

async fn request_failed<C: Client>(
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
        stream.ends.request_refused = true;
    }
    if started {
        return Outcome::Close;
    }
    stream.status = status;
    // A client which has closed is not answered: the status is for the log.
    if matches!(error, RequestError::Closed | RequestError::Reset) {
        if status != 0 {
            unsent(stream, status);
        }
        return Outcome::Close;
    }
    refuse(stream, client, status).await
}

/// Ends a stream whose request's body is found bad while its server has nothing of it yet, as C
/// does for one which is still being connected.
pub(super) fn refused_unsent<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
    status: u16,
) -> Rare<'a, Outcome> {
    stream.end(b"PC");
    stream.front(|c| c.failed_requests += 1);
    stream.ends.request_refused = true;
    stream.status = status;
    refuse(stream, client, status)
}

/// Whether the request is to be sent again after `error` of its response.
pub(super) fn sent_again(
    stream: &Stream<'_>,
    error: &ResponseError<'_>,
    progress: &Progress,
    attempts_left: bool,
) -> bool {
    // Only the wait for the response sends a request again.
    !progress.head_taken.get()
        && !(matches!(error, ResponseError::ServerClosed) && progress.closed_with_interim.get())
        && attempts_left
        && progress.retry_on.is_some_and(|on| match error {
            // Not an empty response, but a retry of its own.
            ResponseError::ServerClosed if early_refused(stream) => {
                on.contains(RetryOn::EARLY_DATA_REJECTED)
            }
            _ => retries(on, error),
        })
}

/// Ends the stream for what has stopped the request behind a response which is
/// through.
pub(super) fn end_of_upload(
    stream: &mut Stream<'_>,
    upload: &Option<Result<(), UploadError>>,
    progress: &Progress,
) {
    match upload {
        Some(Err(UploadError::Client(error))) => {
            let cause = match error {
                RequestError::Closed | RequestError::Reset => b"CL",
                RequestError::TimedOut => b"cL",
                RequestError::Invalid(_) => {
                    stream.front(|c| c.failed_requests += 1);
                    stream.ends.request_refused = true;
                    b"PL"
                }
            };
            stream.end(cause);
        }
        Some(Err(UploadError::ServerStalled)) => stream.end(b"sD"),
        // `return_bad_req`
        Some(Err(UploadError::Filter(Failed::Error))) => {
            stream.front(|c| c.failed_requests += 1);
            stream.end(b"PL");
        }
        Some(Err(UploadError::ServerGone)) => {
            stream.both(|c| c.failed_responses += 1);
            stream.server_abort();
            // C has the request done by the write which found the
            // server gone, or not.
            stream.end(if progress.request_sent.get() {
                b"SD"
            } else {
                b"SL"
            });
        }
        _ => {}
    }
}

/// Ends a stream whose request has stopped before the response was had.
pub(super) fn request_stopped<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
    server: Server,
    parser: &'a Parser,
    progress: &'a Progress,
    upload: Option<Result<(), UploadError>>,
) -> Rare<'a, Outcome> {
    rarely(async move {
        match upload {
            Some(Err(UploadError::Unwritable { short })) => {
                let mut server = server;
                // C shuts its side before the reset: what the last write left to wait for more goes out.
                if let Server::H1 { writer, .. } = &mut server {
                    let _ = writer.shutdown().await;
                }
                server.close(stream, true).await;
                // The side which was written to is blamed (`SH`), or else the
                // proxy itself (`IH`).
                let (cause, status) = if short { (b'S', 502) } else { (b'I', 500) };
                let started = progress.head_sent.get();
                stream.end(&[cause, if started { b'D' } else { b'H' }]);
                if started {
                    Outcome::Close
                } else {
                    answer(stream, client, Local::Error(status)).await
                }
            }
            Some(Err(UploadError::Refused(status))) => {
                server.close(stream, true).await;
                refused_unsent(stream, client, status).await
            }
            Some(Err(UploadError::NotWhole)) => {
                server.close(stream, true).await;
                stream.end(b"PH");
                // `return_bad_req`, also where all that has come is a body.
                stream.front(|c| c.failed_requests += 1);
                stream.ends.request_refused = true;
                answer(stream, client, Local::Error(400)).await
            }
            Some(Err(UploadError::Client(error))) => {
                // A multiplexed stream knows that only the client's side is left
                // once the whole response is in.
                let last = match &server {
                    Server::H1 { .. } => parser.is_done(),
                    Server::H2(handle) => handle.complete(),
                } && !client.drains();
                // The server of a client which is late, or has sent what cannot
                // be, is closed and not reset.
                if matches!(error, RequestError::TimedOut | RequestError::Invalid(_)) {
                    server.close(stream, false).await;
                } else {
                    server.leave(stream);
                }
                request_failed(stream, client, progress, (error, last)).await
            }
            Some(Err(UploadError::ServerStalled)) => {
                // A server which takes nothing has failed, as a stream of HTTP/2
                // whose window stays shut has: the log shows its doing.
                stream.end(match (&server, progress.head_sent.get()) {
                    (_, false) => b"SH",
                    (_, true) => b"sD",
                });
                server.leave(stream);
                if progress.head_sent.get() {
                    Outcome::Close
                } else {
                    answer(stream, client, Local::Error(502)).await
                }
            }
            Some(Err(UploadError::Filter(failed))) => {
                server.leave(stream);
                request_filter_failed(stream, client, progress, failed).await
            }
            _ => {
                server.leave(stream);
                Outcome::Close
            }
        }
    })
}
