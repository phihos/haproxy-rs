//! One exchange with a server: the request out and the response back, both
//! directions at once, and what is made of how they end.

use crate::cli::errors as show_errors;
use crate::filters::Facts;
use crate::h1::Glitched;
use crate::h1::Want;
use crate::h1::{Exchange, response_options, server_modes, write_all};
use crate::server::handle::Handle;
use crate::stream::client::{Client, Request, RequestError, Response};
use crate::stream::phases::Intercept;
use crate::stream::rarely::rarely;
use crate::stream::upstream::{Sink, Source};
use crate::stream::{Outcome, Stream, options, tunnel};
use hap_config::proxy::Proxy;
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::options::Flags;
use hap_http::h1::{MsgFlags, Parser};
use hap_http::message::{LineFlags, Message};
use hap_http::method::Method;
use hap_net::ErrorCode;
use std::cell::{Cell, RefCell};
use std::hint::cold_path;
use tokio::io::AsyncWriteExt;

use super::connect::Upstream;
use super::drive::both_directions;
use super::failure::{
    early_refused, end_of_upload, note_attempt, observe_failure, refused_unsent, request_stopped,
    response_failed, sent_again,
};
use super::replay::{Replay, Written, outgoing_request, write_head};
use super::reply::{Local, answer};
use super::request::{client_has_left, send_request};
use super::response::receive_response;
use super::server_side::{Server, to_application};
use super::{Progress, ResponseError, UploadError};

/// Sends the request and passes the response on. `None` if the request is to
/// be sent again, which `replay` then has.
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
pub(super) fn forward<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    upstream: Upstream,
    reused: bool,
    replay: &mut Option<Box<Replay>>,
) -> impl Future<Output = Option<Outcome>> {
    async move {
        let shared = stream.shared;
        let backend = &shared.proxies[stream.backend];
        let drop_trailers = backend
            .options
            .on
            .contains(Flags::HTTP_DROP_REQUEST_TRAILERS);
        let mut server = Server::of(stream, upstream, drop_trailers);
        server.traced(stream, reused);
        let mut exchange = Exchange::default();
        exchange.modes = server_modes(
            &shared.proxies[stream.session.frontend],
            &shared.proxies[stream.backend],
            &shared.global,
        );
        let filters = stream.filters.clone();
        if let Some(filters) = &filters
            && !reused
            && matches!(server, Server::H1 { .. })
        {
            filters.fresh_server();
        }
        let request_11 = stream
            .request
            .request_line()
            .is_some_and(|line| line.flags.has(LineFlags::VER_11));
        let method = stream
            .request
            .request_line()
            .map_or(Method::Other, |line| line.method);
        // In a scope of its own: the message has been borrowed, so only the scope's end frees its
        // place in the future.
        let (written, first) = {
            let outgoing = outgoing_request(
                stream,
                client,
                to_application(&server),
                (!reused, matches!(server, Server::H1 { .. })),
                replay,
            )
            .await;
            let (mut message, announced) = match outgoing {
                Ok(outgoing) => outgoing,
                Err(error) => {
                    cold_path();
                    let RequestError::Invalid(status) = error else {
                        unreachable!("only a body which is no body is refused here");
                    };
                    return Some(
                        rarely(async move {
                            server.close(stream, true).await;
                            refused_unsent(stream, client, status).await
                        })
                        .await,
                    );
                }
            };
            let written = match &mut server {
                Server::H1 { request_writer, .. } => {
                    match replay.as_ref().and_then(|r| r.written.clone()) {
                        Some(kept) => Ok(kept),
                        None => write_head(
                            request_writer,
                            exchange,
                            &mut message,
                            announced,
                            shared.closes(stream.backend),
                            method,
                        )
                        .inspect(|written| {
                            if let Some(replay) = replay {
                                replay.written = Some(written.clone());
                            }
                        }),
                    }
                }
                Server::H2(_) => {
                    let line = message.request_line();
                    Ok(Written {
                        head: Vec::new(),
                        used: 0,
                        method: line.map_or(method, |line| line.method),
                        generated_key: None,
                        upgrade_asked: line.is_some_and(|line| line.flags.has(LineFlags::CONN_UPG)),
                        exchange,
                        server_name_at: None,
                        request_flags: 0,
                    })
                }
            };
            let first = matches!(server, Server::H2(_)).then_some(message);
            (written, first)
        };
        // Read where it is: what is taken out into locals of its own has a place beside it in the future.
        let mut written = written;
        let written = match &mut written {
            Ok(written) => written,
            Err(head) => {
                cold_path();
                let head = std::mem::take(head);
                // The server has what preceded the fault.
                let timeout = stream.timeouts.server(&backend.timeouts);
                return Some(
                    rarely(async move {
                        if let Server::H1 { writer, .. } = &mut server {
                            let _ = write_all(writer, &head, timeout).await;
                        }
                        server.close(stream, true).await;
                        stream.end(b"IH");
                        answer(stream, client, Local::Error(500)).await
                    })
                    .await,
                );
            }
        };
        // Named anew for each attempt: a request sent again may go elsewhere.
        if let Some(at) = written.server_name_at
            && let Some(line) = options::server_name_header(stream)
        {
            written.head.splice(at..at, line);
        }
        let mut parser = Parser::response(
            response_options(
                shared.server_parser,
                backend,
                stream
                    .server
                    .and_then(|at| backend.servers[at].settings.hardening.as_ref()),
                &shared.global,
            ),
            written.method,
            written.generated_key,
        );

        let sent_before = stream.sent.res_out;
        let retry_on = replay
            .is_some()
            .then(|| shared.proxies[stream.backend].connections.retry_on);
        let attempts_left = stream.record.retries < stream.max_retries();
        let progress = Progress {
            upgrade_asked: written.upgrade_asked,
            request_flags: written.request_flags
                | if written.server_name_at.is_some() {
                    show_errors::stream_flags::HAVE_SRV_NAME
                } else {
                    0
                },
            body_follows_head: !client.drains(),
            head_used: written.used,
            look_due: filters.as_ref().is_some_and(|f| f.script_look_due())
                && !client.split().0.complete(),
            retry_on,
            server_active: Cell::new(Some(crate::clock::now())),
            independent: backend.options.on.contains(Flags::INDEPENDENT_STREAMS),
            ..Progress::default()
        };
        let client_timeout = stream.timeouts.client();
        let server_timeout = stream
            .timeouts
            .server(&shared.proxies[stream.backend].timeouts);
        let max_headers = shared.client_parser.max_headers;
        let (mut client_request, mut client_response) = client.split();
        let fast_forward = shared.global.tune.fast_forward && filters.is_none();
        if let Server::H1 { request_writer, .. } = &mut server {
            // Data goes straight from one connection of HTTP/1 to another.
            request_writer.fast_forward = fast_forward && !client_response.multiplexed();
        }
        let global = &shared.global;
        if !fast_forward {
            client_response.no_fast_forward();
        } else if matches!(server, Server::H1 { .. })
            && global.tune.zero_copy_forwarding
            && global.tune.h1_zero_copy_recv
            && global.tune.quic_zero_copy_send
        {
            client_response.fast_forwards();
        }
        if backend.options.on.contains(Flags::HTTP_NO_DELAY) {
            client_response.no_delay();
        }
        // `option http-no-delay` of either side.
        if [stream.session.frontend, stream.backend]
            .iter()
            .any(|&p| shared.proxies[p].options.on.contains(Flags::HTTP_NO_DELAY))
        {
            progress.no_delay.set(true);
        }
        progress.server_timeout.set(server_timeout);
        let uploaded = Uploaded {
            stream: RefCell::new(&mut *stream),
            progress: &progress,
        };
        let cell = &uploaded.stream;
        let (mut request_result, mut response_result, answered_early) = {
            let facts = Facts {
                method,
                request_11,
                status: 0,
                body_size: 0,
                compressing: false,
            };
            let backend_at = cell.borrow().backend;
            let contstats = cell.borrow().counts_running();
            let (sink, mut source) = match &mut server {
                Server::H1 {
                    reader,
                    writer,
                    splice,
                    request_writer,
                    ..
                } => {
                    // Only a multiplexed server is given it.
                    drop(first);
                    (
                        Sink::H1 {
                            server: writer,
                            writer: request_writer,
                            exchange: written.exchange.clone(),
                            head: std::mem::take(&mut written.head),
                            splice: splice.as_ref(),
                        },
                        Source::H1 {
                            reader,
                            parser: &mut parser,
                            splice: splice.as_ref(),
                        },
                    )
                }
                Server::H2(handle) => (
                    Sink::H2 {
                        stream: handle,
                        first: first.unwrap_or_else(|| Message::new(0)),
                        name: server_name(backend, cell.borrow().server).map(Box::new),
                        max_headers,
                        drop_trailers,
                    },
                    Source::H2 {
                        stream: handle,
                        received: 0,
                        failed: false,
                    },
                ),
            };
            let mut sink = sink;
            // Each is written where it is pinned: a future which is bound first and
            // pinned then is copied whole, its kilobytes.
            let request = std::pin::pin!(send_request(
                (shared, backend_at, &filters, cell),
                &mut client_request,
                &mut sink,
                &progress,
                client_timeout,
            ));
            let response = std::pin::pin!(receive_response(
                shared,
                cell,
                &mut source,
                &mut written.exchange,
                &mut client_response,
                (&progress, facts),
            ));
            both_directions(cell, &progress, contstats, request, response).await
        };
        drop(uploaded);
        crate::h1::exchange_passed(stream.record.bytes_in + stream.record.bytes_out);
        // A head which waits for the connection is the wait for the response
        // which has timed out (`CF_READ_TIMEOUT` in `http_wait_for_response()`).
        if response_result.is_none() && progress.head_unsent.get() {
            response_result = Some(Err(ResponseError::ServerTimeout));
        }
        // A request which was all given to the mux and not all sent when the
        // server asked for no more of it: the server has aborted
        // (`qcc_recv_stop_sending()` sets the error on the stream).
        if matches!(response_result, Some(Ok(())))
            && !matches!(request_result, Some(Err(_)))
            && matches!(&server, Server::H2(handle) if handle.aborts_request())
        {
            progress.request_sent.set(true);
            request_result = Some(Err(UploadError::ServerGone));
        }
        if let Server::H1 { reader, .. } = &server {
            stream.server_glitched = (reader.glitched, parser.is_done());
        }
        let error = match &server {
            Server::H1 { reader, .. } => reader.errno().map(ErrorCode::from_errno),
            Server::H2(handle) => match &**handle {
                crate::server::handle::Handle::H2(handle) => handle.connection_error(),
                _ => None,
            },
        };
        if let Some(error) = error
            && let Some(connection) = &mut stream.server_conn
        {
            connection.error = Some(error);
        }
        if let Some(report) = progress.client_hardening.get() {
            stream.hardening[0] = Some(report);
        }
        // A tunnel the server has agreed to takes the connection with it; after a
        // `CONNECT` it refused, the connection serves on.
        let tunnelled = written.method == Method::Connect
            && stream
                .record
                .server_status
                .is_some_and(|status| (200..300).contains(&status));

        // Nor is there one behind a `101` which a rule made up, and a connection
        // which has had a made-up `1xx` alone carries no other request.
        let made_up = stream.status < 200
            && !stream.low_status_framed
            && stream.status != 0
            && stream.record.server_status != Some(101)
            && written.method != Method::Connect;
        if matches!(response_result, Some(Ok(()))) && client_response.is_tunnel() && !made_up {
            let end = match server {
                Server::H1 {
                    _counted,
                    reader,
                    writer,
                    splice,
                    lease,
                    ..
                } => {
                    let held = (_counted, lease);
                    tunnel::Server::H1(reader, Box::new(parser), writer, splice, held)
                }
                Server::H2(handle) => tunnel::Server::H2(handle),
            };
            // Boxed: an upgrade is rare and a tunnel large.
            return Some(rarely(tunnel::run(stream, client_request, client_response, end)).await);
        }
        drop((client_request, client_response));
        // A connection which closes short of a whole response is a failure of its
        // own, on top of what is made of the response (`SC_FL_ERROR`).
        if matches!(
            response_result,
            Some(Err(ResponseError::ServerClosed | ResponseError::Truncated))
        ) {
            stream.both(|c| c.failed_responses += 1);
        }
        if let Some(Err(error)) = &response_result {
            cold_path();
            // Not FastCGI's, whose mux counts no error of its own.
            let multiplexed =
                matches!(&server, Server::H2(handle) if !matches!(**handle, Handle::Fcgi(_)));
            observe_failure(stream, error, &progress, multiplexed);
        }
        if let Some(Err(error)) = &response_result
            && sent_again(stream, error, &progress, attempts_left)
        {
            cold_path();
            note_attempt(stream, error);
            // A connection whose response is through serves again.
            if matches!(error, ResponseError::Status)
                && {
                    server.take_what_is_read(&mut parser, stream.response.capacity());
                    // C's multiplexer has read what the head says of the connection
                    // before the status is looked at.
                    let status = stream.response.status_line().map_or(0, |line| line.status);
                    let stopping = shared.closes(stream.backend);
                    written
                        .exchange
                        .server_response(status, parser.flags(), stopping);
                    server.serves_again(&parser, written.exchange.want)
                }
                && progress.request_done.get()
            {
                server.keep(stream);
            } else {
                // A handshake which failed for its early data leaves nothing to
                // reset. One whose response was read and found unwanted is only
                // closed (`do_l7_retry`); one which failed has been reset before.
                // C: one which was to be kept and has bytes behind the response is reset.
                let reset = !early_refused(stream)
                    && (!matches!(error, ResponseError::Status)
                        || written.exchange.want == Want::KeepAlive
                            && server.has_more_behind(&parser))
                    && !progress.head_refused.get();
                if let Server::H2(handle) = &server
                    && let crate::server::handle::Handle::H2(handle) = &**handle
                {
                    // A status shuts nothing. A failure of the connection or of
                    // the stream has shut it while the proxy's stream lived on,
                    // so that is said even if the connection goes; after a
                    // timeout the connection may go first.
                    match error {
                        ResponseError::Status => handle.leave_unshut(),
                        ResponseError::ServerTimeout => {}
                        _ => handle.shut_before_leaving(),
                    }
                }
                server.close(stream, reset).await;
            }
            // The next attempt comes behind it.
            stream.close_server_connection();
            if let Some(kept) = replay {
                stream.request.clone_from(&kept.request);
            }
            // The failed response is forgotten.
            stream.status = 0;
            stream.record.server_status = None;
            stream.server_conn = None;
            stream.record.data = -1;
            stream.record.bytes_out = 0;
            // Nor are the interim responses which the client has had of it.
            stream.sent.res_out = sent_before;
            stream.response = Message::new(shared.message_capacity());
            return None;
        }
        // After `act.DONE` C forwards what comes and waits. A server which closes although the response
        // was not all there when the action ran ends the transaction after all.
        let mut server_gone = false;
        if matches!(response_result, Some(Ok(())))
            && stream.left_unfinished
            && !stream.until_close
            && let Server::H1 { reader, .. } = &mut server
        {
            rarely(async { while reader.fill().await.is_ok() {} }).await;
            progress.server_closed.set(true);
            server_gone = true;
        }
        Some(match (response_result, request_result) {
            (Some(Ok(())), _) if stream.left_by_script && !stream.until_close && !server_gone => {
                std::future::pending().await
            }
            // `act.DONE` in the response rules counts as `act.ABORT` there, and ends otherwise.
            (Some(Ok(())), _) if stream.abandoned != [false; 2] && !stream.left_by_script => {
                if stream.abandoned[1] {
                    stream.end(b"PH");
                } else {
                    stream.unlogged = true;
                }
                rarely(async move {
                    // A response which the server's close ends is passed on as such.
                    let unsent = !client.split().1.complete();
                    // A response cut short ends the stream with the server, though none of it was passed on.
                    if unsent
                        && !progress.response_whole.get()
                        && let Server::H1 { reader, .. } = &mut server
                    {
                        let (mut reading, _) = client.split();
                        tokio::select! {
                            () = reading.gone(None) => {}
                            // `timeout server` still runs: the response is not all there.
                            () = async {
                                let limit = progress.server_timeout.get().unwrap_or(std::time::Duration::MAX);
                                while matches!(crate::runtime::timer::timeout(limit, reader.fill()).await, Ok(Ok(_))) {}
                            } => {}
                        }
                    } else if !stream.until_close || unsent {
                        client.split().0.gone(None).await;
                    }
                    // Where only the response rules gave up, a connection which is through
                    // with the response serves another request.
                    if !stream.abandoned[0]
                        && progress.request_done.get()
                        && server.serves_again(&parser, written.exchange.want)
                        && !tunnelled
                        && !shared.leaves(stream.backend)
                    {
                        server.keep(stream);
                    } else {
                        if let Server::H1 { writer, .. } = &mut server {
                            // Closed, not reset, as far as this side still can.
                            let _ = writer.shutdown().await;
                        }
                        server.leave(stream);
                    }
                    Outcome::Close
                })
                .await
            }
            (Some(Ok(())), upload) => {
                // The whole response was here when the connection was put in
                // error, which the stream still sees.
                let broken = matches!(
                    &server,
                    Server::H1 { reader, .. } if reader.glitched == Glitched::Fails
                );
                if broken {
                    stream.both(|c| c.failed_responses += 1);
                    stream.end(b"SD");
                }
                if let Some(filters) = &filters
                    && progress.request_done.get()
                {
                    filters.release_backend();
                }
                // The response is through and the rest of the request is not: what
                // stops it ends the stream (`http_request_forward_body`).
                let client_closed = matches!(
                    upload,
                    Some(Err(UploadError::Client(
                        RequestError::Closed | RequestError::Reset
                    )))
                );
                // A connection whose request cannot be read further carries no
                // other one.
                let client_broken = matches!(
                    upload,
                    Some(Err(UploadError::Client(RequestError::Invalid(_))))
                );
                end_of_upload(stream, &upload, &progress);
                // Kept if both messages are through and the server does not close.
                let reusable = !matches!(upload, Some(Err(_)))
                    && !progress.request_cut.get()
                    && progress.request_done.get()
                    && server.serves_again(&parser, written.exchange.want)
                    && !tunnelled
                    && !shared.leaves(stream.backend);
                if reusable || matches!(server, Server::H2(_)) {
                    server.keep(stream);
                } else if !progress.server_closed.get() {
                    // A connection a rule has closed is reset instead, and so is
                    // one which is not kept although the response said where it
                    // ends, or under `option nolinger` (`http_end_request`), or
                    // whose client has left in the middle of the request.
                    let reset = client_closed
                        || backend.options.on.contains(Flags::NOLINGER)
                        || !broken
                            && progress.request_done.get()
                            && progress.response_whole.get()
                            && parser.flags().has(MsgFlags::XFER_LEN);
                    stream.ends.server_dropped = true;
                    server.close(stream, reset).await;
                } else {
                    server.leave(stream);
                }
                // `act.DONE` sent nothing of a response which the close ends (`unsent` in `response.rs`).
                let unsent =
                    stream.left_by_script && stream.until_close && !client.split().1.complete();
                if made_up
                    || unsent
                    || client_closed
                    || client_broken && !client.split().1.multiplexed()
                {
                    Outcome::Close
                } else {
                    // What the server will not take, or the client is late with,
                    // is still read off the connection.
                    stream.unread = client.drains() && !client.split().0.complete();
                    if client.keeps_alive()
                        && !(answered_early && !stream.unread && client_has_left(client).await)
                    {
                        Outcome::KeepAlive
                    } else {
                        Outcome::Close
                    }
                }
            }
            // The server closed a kept connection as the request went out, or
            // took none of it for `timeout server`, which shuts it here: the
            // client learns of it by losing its own (C: SF_SRV_REUSED).
            // Not where a retry was asked for and none is left.
            (result @ Some(Err(ResponseError::ServerClosed)), _)
            | (result @ None, Some(Err(UploadError::ServerStalled)))
                if reused
                    && !progress.head_sent.get()
                    && !retry_on.is_some_and(|on| on.contains(RetryOn::DISCONNECTED)) =>
            {
                if result.is_none() {
                    server.close(stream, true).await;
                } else {
                    server.leave(stream);
                }
                stream.end(b"SH");
                stream.unlogged = true;
                // No status is left to count, and the connection is in error,
                // which the stream sees once it has given up on the response
                // (`process_stream`).
                stream.status = 0;
                stream.close_without_status();
                stream.server_abort();
                Outcome::Close
            }
            (Some(Err(error)), _) => {
                // A response of the proxy's own in place of one which is here as
                // a whole leaves the connection to serve again, and so does a
                // response rule which ends the stream.
                let replaced = progress.ruled_out.get()
                    || matches!(
                        error,
                        ResponseError::Rule(
                            Intercept::Reply(..) | Intercept::Made(..) | Intercept::Error(..)
                        )
                        // A made-up `101` closes the client's side only.
                        | ResponseError::Rule(Intercept::Abort([b'-', b'-']))
                    );
                if replaced
                    && server.serves_again(&parser, written.exchange.want)
                    && progress.request_done.get()
                    && !tunnelled
                    && !shared.leaves(stream.backend)
                {
                    server.keep(stream);
                } else {
                    // The server of a response which is not passed on is reset
                    // (`SC_FL_NOLINGER`). One in error for its glitches is only closed.
                    let failed = stream.server_glitched.0 == Glitched::Fails;
                    // A client which took nothing in time is not one in error.
                    let late = matches!(error, ResponseError::ClientTimeout(_));
                    let reset = !failed && !late && !early_refused(stream);
                    stream.ends.server_dropped = true;
                    server.close(stream, reset).await;
                }
                response_failed(stream, client, &progress, error).await
            }
            (None, upload) => {
                request_stopped(stream, client, server, &parser, &progress, upload).await
            }
        })
    }
}

/// `http-send-name-header`: the header and the server's name.
fn server_name(backend: &Proxy, server: Option<usize>) -> Option<(Vec<u8>, Vec<u8>)> {
    let header = backend.connections.server_name_header.as_deref()?;
    let server = &backend.servers[server?];
    Some((header.to_ascii_lowercase(), server.name.to_vec()))
}

/// Adds what has come of the request to the stream's count, also where the
/// stream is ended in the middle.
struct Uploaded<'a, 's> {
    stream: RefCell<&'a mut Stream<'s>>,
    progress: &'a Progress,
}

impl Drop for Uploaded<'_, '_> {
    fn drop(&mut self) {
        let received = self.progress.received.get();
        let stream = self.stream.get_mut();
        stream.record.bytes_in += received;
        stream.sent.req_out += if stream.filters.is_some() {
            self.progress.written.get()
        } else {
            received
        };
    }
}
