//! The proxy's own responses, and sending one in place of a server's.

use crate::errors;
use crate::log;
use crate::server::millis;
use crate::stream::client::{Client, Request, Response};
use crate::stream::phases;
use crate::stream::rarely::{Rare, rarely};
use crate::stream::{Outcome, Stream};
use hap_config::proxy::http_rules::Reply;
use hap_http::message::Text;
use hap_http::message::{Block, Message};
use hap_sample::Context;
use hap_stick::Event;

use super::request::arrived;

/// A response made by the proxy.
#[derive(Debug)]
pub(in crate::stream) enum Local<'a> {
    Reply(&'a Reply),
    /// One a rule has built.
    Made(Box<Message>),
    Error(u16),
}

fn build_message(stream: &mut Stream<'_>, local: Local<'_>) -> (u16, Option<Message>) {
    let shared = stream.shared.clone();
    let sources = stream.reply_sources(&shared);
    let (status, message) = match local {
        Local::Error(status) => (status, sources.error_message(status, stream)),
        Local::Made(message) => {
            let status = message.status_line().map_or(500, |line| line.status);
            (status, Ok(*message))
        }
        Local::Reply(reply) => {
            stream.status = reply.status;
            (reply.status, sources.reply(reply, stream))
        }
    };
    match message {
        Ok(message) => (status, Some(message)),
        Err(errors::TooLarge) => (500, errors::default_message(500, shared.limits)),
    }
}

/// A response of the proxy's own after `http-after-response`: if the rules fail
/// on it they run on a `500`, and if they fail again that goes out as it is
/// (`http_reply_and_close`).
fn finished_message(stream: &mut Stream<'_>, local: Local<'_>) -> Option<Message> {
    // What a `return`, a redirection or `auth` answers, and whether it was
    // counted as an intercepted request.
    let [cause, phase] = stream.termination;
    let auth = cause == b'L' && stream.challenged;
    let rule = cause == b'L' && !auth && matches!(local, Local::Reply(_) | Local::Made(_));
    let intercepted = phase == b'R'
        && stream.backend == stream.session.frontend
        && match &local {
            Local::Reply(_) => true,
            Local::Made(message) => message
                .status_line()
                .is_some_and(|line| matches!(line.status, 301..=303 | 307 | 308)),
            Local::Error(_) => false,
        };
    let (mut status, mut message) = build_message(stream, local);
    stream.record.answered = true;
    // C: `http_forward_proxy_resp()`; no server has given a status.
    stream.record.server_status.get_or_insert(0);
    let mut rules = true;
    // C: `http_forward_proxy_resp()` answers in the request's version.
    stream.response_version = stream
        .request_version()
        .and_then(|version| version.try_into().ok());
    loop {
        stream.status = status;
        stream.response = message?;
        // Nothing is not a response: no rules see an empty error file.
        if !rules || stream.response.status_line().is_none() || phases::after_response(stream) {
            // `set-status` of those rules is the transaction's from now on.
            // C: http_res_set_status
            if let Some(line) = stream.response.status_line()
                && line.status != status
            {
                stream.status = line.status;
            }
            let empty = Message::new(stream.shared.message_capacity());
            return Some(std::mem::replace(&mut stream.response, empty));
        }
        // C: the rule fails (`ACT_RET_ERR`), once.
        if rules && status != 500 && (rule || auth) {
            if intercepted && !auth {
                // It has not intercepted after all.
                stream.frontend(|c| c.intercepted = c.intercepted.saturating_sub(1));
            }
            if auth {
                stream.termination = [b'P', phase];
            }
            if phase == b'R' {
                stream.record.request = -1;
            }
            stream.count_internal_error();
        }
        rules = status != 500;
        status = 500;
        let shared = stream.shared.clone();
        message = stream
            .reply_sources(&shared)
            .error_message(500, stream)
            .ok()
            // The last attempt cannot fail.
            .or_else(|| errors::default_message(500, shared.limits));
    }
}

/// The reply of `status` to a client which has closed: nothing is sent, but the
/// `http-after-response` rules run on it all the same and may change what is
/// logged (`http_reply_and_close`).
pub(super) fn unsent(stream: &mut Stream<'_>, status: u16) {
    let proxies = [stream.session.frontend, stream.backend];
    let ruled = proxies
        .iter()
        .any(|&at| !stream.shared.proxies[at].http_after_response.is_empty());
    if ruled {
        finished_message(stream, Local::Error(status));
    }
}

/// Sends a response of the proxy's own and ends the request
/// (`http_reply_and_close`).
pub(in crate::stream) fn answer<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
    local: Local<'a>,
) -> Rare<'a, Outcome> {
    rarely(async move {
        let Some(mut message) = finished_message(stream, local) else {
            return Outcome::Close;
        };
        if stream.termination[0] != b'-' {
            client.split().1.failed();
        }
        if std::mem::take(&mut stream.challenged) {
            stream.count_tracked(Event::HttpErr);
        }
        // An empty error file answers by closing, at once and whatever is left of
        // the request (`http_reply_and_close`).
        if stream.client_left || message.status_line().is_none() {
            return Outcome::Close;
        }
        // C: `http_forward_proxy_resp()`: nothing of the payload goes to a `HEAD`.
        if stream.request_method.as_ref().map(Text::as_slice) == Some(b"HEAD") {
            skip_payload(&mut message);
        }
        client.notice_early().await;
        let shared = stream.shared.clone();
        let timeout = stream.timeouts.client();
        let drains = client.drains();
        {
            let (mut request, mut response) = client.split();
            stream.sent.res_out += log::payload(&message);
            if response.send(&mut message, 0, timeout).await.is_err() {
                return Outcome::Close;
            }
            if drains {
                stream.unread = !request.complete();
            } else {
                stream.record.bytes_in += arrived(&mut request, &shared).await;
            }
        }
        if client.keeps_alive() {
            Outcome::KeepAlive
        } else {
            Outcome::Close
        }
    })
}

/// Drops the data blocks of a message (`htx_skip_msg_payload`).
fn skip_payload(message: &mut Message) {
    let ends = message.eom();
    let mut kept = Message::new(message.capacity());
    while let Some(block) = message.pop_front() {
        if !matches!(block, Block::Data(_)) {
            // What has fitted before fits again.
            let _ = kept.push(block);
        }
    }
    if ends {
        kept.set_eom();
    }
    *message = kept;
}

/// Answers a request which has failed with the error of `status`, after which the connection closes, once
/// what is left of the request has come or been given up.
pub(in crate::stream) fn refuse<'a, C: Client>(
    stream: &'a mut Stream<'_>,
    client: &'a mut C,
    status: u16,
) -> Rare<'a, Outcome> {
    rarely(async move {
        client.close_after();
        if let Some(mut message) = finished_message(stream, Local::Error(status)) {
            let timeout = millis(
                stream.shared.proxies[stream.session.frontend]
                    .timeouts
                    .client,
            );
            let drains = client.drains();
            let (request, mut response) = client.split();
            stream.sent.res_out += log::payload(&message);
            if response.send(&mut message, 0, timeout).await.is_ok() {
                stream.unread = drains && !request.complete();
            }
        }
        Outcome::Close
    })
}
