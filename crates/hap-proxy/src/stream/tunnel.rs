//! After a `101` or an accepted `CONNECT`, bytes pass both ways as they come,
//! as tunnel blocks of messages. `mode tcp` streams have no messages and use
//! [`crate::tcp::pipe`].

use std::cell::Cell;
use std::time::Duration;

use hap_http::h1::Parser;
use hap_http::message::{Block, Message};
use hap_net::Transport;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use super::client::{Request, RequestError, Response};
use super::{Outcome, Stream};
use crate::h1::{ReadError, Reader, write_all};
use crate::log;
use crate::runtime::Shared;
use crate::server::millis;

/// The tunnel ended on an error.
struct Broken;

/// Client to server, then a half-close.
async fn up(
    shared: &Shared,
    client: &mut impl Request,
    server: &mut WriteHalf<Transport>,
    limit: Option<Duration>,
    bytes: &Cell<u64>,
) -> Result<(), Broken> {
    let mut message = Message::new(shared.message_capacity());
    loop {
        match client.receive(&mut message, limit).await {
            Ok(()) => {}
            Err(RequestError::Closed) => {
                let _ = server.shutdown().await;
                return Ok(());
            }
            Err(_) => return Err(Broken),
        }
        while let Some(block) = message.pop_front() {
            if let Block::Tunnel(data) = block {
                bytes.set(bytes.get() + data.len() as u64);
                write_all(server, &data, limit).await.map_err(|_| Broken)?;
            }
        }
    }
}

/// Server to client, then a half-close.
async fn down(
    shared: &Shared,
    (server, parser): (&mut Reader<ReadHalf<Transport>>, &mut Parser),
    client: &mut impl Response,
    limit: Option<Duration>,
    bytes: &Cell<u64>,
) -> Result<(), Broken> {
    let mut message = Message::new(shared.message_capacity());
    loop {
        while !server.buffer.is_empty() {
            let parsed = parser
                .parse(&mut server.buffer, &mut message, shared.payload_limit())
                .map_err(|_| Broken)?;
            server.buffer.drain(..parsed.consumed);
            bytes.set(bytes.get() + log::payload(&message));
            client
                .send(&mut message, 0, limit)
                .await
                .map_err(|_| Broken)?;
        }
        match server.fill_before(limit, None).await {
            Ok(_) => {}
            Err(ReadError::Closed) => {
                client.finish().await;
                return Ok(());
            }
            Err(_) => return Err(Broken),
        }
    }
}

pub(super) async fn run(
    stream: &mut Stream<'_>,
    mut client_request: impl Request,
    mut client_response: impl Response,
    (mut reader, mut parser, mut writer): (
        Reader<ReadHalf<Transport>>,
        Parser,
        WriteHalf<Transport>,
    ),
) -> Outcome {
    let shared = stream.shared.clone();
    let timeouts = shared.proxies[stream.backend].timeouts;
    let limit = millis(timeouts.tunnel).or_else(|| {
        let client = shared.proxies[stream.session.frontend].timeouts.client;
        millis(client).max(millis(timeouts.server))
    });
    client_request.tunnel();
    parser.set_tunnel();
    let (sent, received) = (Cell::new(0), Cell::new(0));
    let both = tokio::try_join!(
        up(&shared, &mut client_request, &mut writer, limit, &sent),
        down(
            &shared,
            (&mut reader, &mut parser),
            &mut client_response,
            limit,
            &received
        ),
    );
    stream.record.bytes_in += sent.get();
    stream.record.bytes_out += received.get();
    stream.sent.req_out += sent.get();
    stream.sent.res_out += received.get();
    if both.is_err() {
        stream.end(b"SD");
    }
    Outcome::Close
}
