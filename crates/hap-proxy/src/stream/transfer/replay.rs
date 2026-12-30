//! The request as it is to go out, and what is kept of it to send it again.

use super::request::{max_rewrite, receive_all_arrived, receive_arrived};
use crate::h1::spare;
use crate::h1::{Exchange, Writer};
use crate::log;
use crate::stream::Stream;
use crate::stream::client::{Client, Request};
use hap_config::proxy::connections::RetryOn;
use hap_http::message::{LineFlags, Message};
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
    replay: &mut Option<Box<Replay>>,
) -> (Message, u64) {
    if let Some(replay) = replay {
        return (replay.sent.clone(), 0);
    }
    let shared = stream.shared.clone();
    let filters = stream.filters.clone();
    let retry_on = shared.proxies[stream.backend].connections.retry_on;
    let may_retry = !(retry_on - RetryOn::CONN_FAILED).is_empty() && !stream.no_l7_retry;
    // What has arrived of the body by now counts as here: a multiplexed
    // client may not have been asked for it yet.
    if may_retry && filters.is_none() {
        let held = log::payload(&stream.request);
        receive_arrived(client, &mut stream.request, max_rewrite(&shared)).await;
        stream.record.bytes_in += log::payload(&stream.request).saturating_sub(held);
        stream.body_sizes[0] = client.split().0.body_size();
    }
    // Only a request which is here as a whole can be sent again.
    let request = (may_retry
        && client.split().0.complete()
        // What filters still hold is not there to be sent again.
        && filters.as_ref().is_none_or(|f| f.held(Direction::Request) == 0))
    .then(|| stream.request.clone());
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
        receive_all_arrived(client, &mut stream.request).await;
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
    (sent, announced)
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
