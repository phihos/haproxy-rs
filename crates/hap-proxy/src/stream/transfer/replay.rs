//! The request as it is to go out, and what is kept of it to send it again.

use super::request::{max_rewrite, receive_all_arrived, take_in};
use crate::filters::Filters;
use crate::h1::spare;
use crate::h1::{Exchange, Writer};
use crate::log;
use crate::stream::Stream;
use crate::stream::client::{Client, Request, RequestError};
use hap_config::proxy::connections::RetryOn;
use hap_http::message::{Block, LineFlags, Message};
use hap_http::method::Method;
use hap_sample::Direction;

/// The request as it went out, kept to be sent again (`l7_buffer`).
pub(super) struct Replay {
    /// The request which the choice of another server looks at.
    pub(super) request: Message,
    /// As the filters left it, which HTTP/2 writes anew.
    pub(super) sent: Message,
    /// As it went over HTTP/1, if it has.
    pub(super) written: Option<Written>,
}

/// An HTTP/1 request head, and what writing it has told.
#[derive(Clone)]
pub(super) struct Written {
    pub(super) head: Vec<u8>,
    /// What the message of the head took of its buffer.
    pub(super) used: usize,
    pub(super) method: Method,
    pub(super) generated_key: Option<[u8; 24]>,
    pub(super) upgrade_asked: bool,
    pub(super) exchange: Exchange,
    pub(super) server_name_at: Option<usize>,
    pub(super) request_flags: u32,
}

/// The request as it is to go out and the length of its body which the client
/// announced: taken from the stream, or what a layer 7 retry has kept.
pub(super) async fn outgoing_request<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    for_application: bool,
    (new_server, http1): (bool, bool),
    replay: &mut Option<Box<Replay>>,
) -> Result<(Message, u64), RequestError> {
    if let Some(replay) = replay {
        return Ok((replay.sent.clone(), 0));
    }
    let shared = stream.shared;
    let filters = stream.filters.clone();
    let retry_on = shared.proxies[stream.backend].connections.retry_on;
    let may_retry = !(retry_on - RetryOn::CONN_FAILED).is_empty() && !stream.no_l7_retry;
    // What has been read of the body by now counts as here: a multiplexed
    // client may not have been asked for it yet.
    if may_retry {
        take_held(stream, client, filters.as_ref()).await;
    }
    // A server which is new to the request gets nothing of one whose body has been found bad.
    // A multiplexer of HTTP/2 has no stream to refuse yet.
    if new_server
        && (http1 || for_application)
        && let Some(status) = client.split().0.found_bad()
    {
        return Err(RequestError::Invalid(status));
    }
    // Only a request which is here as a whole can be sent again.
    let request = (may_retry
        && client.split().0.complete()
        // What filters still hold is not there to be sent again.
        && filters.as_ref().is_none_or(|f| f.held(Direction::Request) == 0))
    .then(|| stream.request.clone());
    // What has come while a server of HTTP/1 was being connected to goes out
    // with the head: C's multiplexer reads it before the stream first sends,
    // and nothing is kept free for rules any more.
    // Behind the look above: it does not count for what can be sent again.
    if new_server
        && http1
        && client.drains()
        && filters
            .as_ref()
            .is_none_or(|f| !f.filters_data(Direction::Request))
    {
        let held = log::payload(&stream.request);
        take_in(&mut client.split().0, &mut stream.request).await?;
        stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
        stream.body_sizes[0] = client.split().0.body_size();
    }
    // What filters have made of the body is not what the client announced.
    let filtered = filters
        .as_ref()
        .is_some_and(|f| f.filters_data(Direction::Request));
    // Nor is it where C does not forward past its stream (`sc_ep_fwd_kip_when_committed`).
    let upgrades = stream
        .request
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::CONN_UPG));
    let announced =
        if filtered || !shared.global.tune.fast_forward || upgrades && !client.split().0.complete()
        {
            0
        } else {
            client.split().0.announced()
        };
    // Once the server is there nothing is kept free for rules any more,
    // and the application is sent what the whole buffer takes.
    if for_application {
        let held = log::payload(&stream.request);
        let received = receive_all_arrived(client, &mut stream.request).await;
        // On a kept connection the head goes first, and a fault is met again behind it.
        if new_server {
            received?;
        }
        stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
        stream.body_sizes[0] = client.split().0.body_size();
    }
    let empty = Message::new(shared.message_capacity());
    let sent = std::mem::replace(&mut stream.request, empty);
    stream.sent.req_out += log::payload(&sent)
        + filters
            .as_ref()
            .map_or(0, |f| f.take_bare(Direction::Request));
    // Only a request which is here as a whole can be sent again.
    if let Some(request) = request {
        // Boxed: few backends have `retry-on`, and every request's future
        // would hold its place.
        *replay = Some(Box::new(Replay {
            request,
            sent: sent.clone(),
            written: None,
        }));
    }
    Ok((sent, announced))
}

/// Adds to the stream's request what has been read of its body while it waited for its server,
/// through the filters which look at it: in C they are asked while it waits.
async fn take_held<C: Client>(stream: &mut Stream<'_>, client: &mut C, filters: Option<&Filters>) {
    let rewrite = max_rewrite(stream.shared);
    let filters = filters.filter(|f| f.filters_data(Direction::Request));
    let mut more = None;
    {
        let (mut request, _) = client.split();
        if request.complete() || request.found_bad().is_some() {
            return;
        }
        match filters {
            None => {
                let held = log::payload(&stream.request);
                request.keep_free(rewrite);
                request.receive_held(&mut stream.request).await;
                stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
            }
            Some(filters) => {
                let used = stream.request.used() + rewrite + filters.held(Direction::Request);
                let room = stream.shared.message_capacity().saturating_sub(used);
                let message = more.insert(Message::new(room));
                request.keep_free(0);
                request.receive_held(message).await;
            }
        }
    }
    if let (Some(filters), Some(more)) = (filters, more)
        && (!more.is_empty() || more.eom())
        && client.split().0.found_bad().is_none()
    {
        stream.record.bytes_in += log::payload(&more);
        filter_more(stream, filters, more);
    }
    stream.body_sizes[0] = client.split().0.body_size();
}

/// Asks the filters about `more` of the request's body and adds what they pass on.
fn filter_more(stream: &mut Stream<'_>, filters: &Filters, mut more: Message) {
    match filters.payload(Direction::Request, &mut more, Some(stream), false) {
        Ok(given) => {
            let mut given = given.unwrap_or(more);
            let ends = given.eom();
            // The first data joins the block which is not written yet. What a filter has added
            // behind it stays a block, so a chunk to the server, of its own.
            let mut first = true;
            while let Some(block) = given.pop_front() {
                // The message has its room: it held this a moment ago.
                match block {
                    Block::Data(data) if std::mem::take(&mut first) => {
                        stream.request.push_data(&data, false);
                    }
                    block => {
                        let _ = stream.request.push(block);
                    }
                }
            }
            if ends {
                stream.request.set_eom();
            }
        }
        // Told once the head is out.
        Err(failed) => filters.fail_later(failed),
    }
    if !filters.moved(Direction::Request) {
        filters.looked_again();
    }
}

/// Writes the head of an HTTP/1 request. An error has what preceded the fault.
pub(super) fn write_head(
    request_writer: &mut Writer,
    mut exchange: Exchange,
    message: &mut Message,
    announced: u64,
    closes: bool,
    method: Method,
) -> Result<Written, Vec<u8>> {
    let mut head = spare::take(spare::Use::Head);
    let used = message.used();
    if request_writer
        .write(&mut exchange, message, announced, closes, &mut head)
        .is_err()
    {
        return Err(head);
    }
    // The server's answer is checked against a key made up here.
    let generated_key = request_writer.generated_key;
    let upgrade_asked = request_writer.upgrades();
    let server_name_at = request_writer.server_name_at;
    let request_flags = request_writer.stream_flags(&exchange);
    // The method may have been changed by a rule.
    let sent_method = if head.starts_with(b"HEAD ") {
        Method::Head
    } else if head.starts_with(b"CONNECT ") {
        Method::Connect
    } else {
        method
    };
    Ok(Written {
        used,
        head,
        method: sent_method,
        generated_key,
        upgrade_asked,
        exchange,
        server_name_at,
        request_flags,
    })
}
