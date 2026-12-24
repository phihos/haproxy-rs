//! After a `101` or an accepted `CONNECT`, bytes pass both ways as they come,
//! as tunnel blocks of messages. `mode tcp` streams have no messages and use
//! [`crate::tcp::pipe`].

use std::cell::Cell;
use std::time::Duration;

use hap_http::h1::Parser;
use hap_http::message::{Block, Message};
use hap_net::Transport;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

use super::client::{Request, RequestError, Response};
use super::{Outcome, Stream};
use crate::h1::{ReadError, Reader, write_all};
use crate::log;
use crate::runtime::Shared;
use crate::server::millis;

/// The tunnel ended other than by both sides closing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broken {
    Client,
    Server,
    /// Nothing passed for too long.
    Idle,
}

/// What the two directions and the watch over their idleness share.
struct Activity {
    /// When something last passed.
    last: Cell<Instant>,
    /// The client has closed its side.
    client_closed: Cell<bool>,
    /// The server has sent something since, which starts
    /// `timeout server-fin`.
    fin_running: Cell<bool>,
    changed: Notify,
}

impl Activity {
    fn new() -> Activity {
        Activity {
            last: Cell::new(Instant::now()),
            client_closed: Cell::new(false),
            fin_running: Cell::new(false),
            changed: Notify::new(),
        }
    }

    fn touch(&self) {
        self.last.set(Instant::now());
    }

    /// Ends when nothing has passed for `tunnel`, or after the client's close
    /// for `fin` between what the server sends: the mux gives up a half-closed
    /// connection (`h1_refresh_timeout`).
    async fn expired(&self, tunnel: Option<Duration>, fin: Option<Duration>) -> Broken {
        loop {
            let fin = fin.filter(|_| self.fin_running.get());
            let Some(limit) = tunnel.into_iter().chain(fin).min() else {
                self.changed.notified().await;
                continue;
            };
            let deadline = self.last.get() + limit;
            if deadline <= Instant::now() {
                return Broken::Idle;
            }
            tokio::select! {
                () = sleep_until(deadline) => {}
                () = self.changed.notified() => {}
            }
        }
    }
}

/// Client to server, then a half-close.
async fn up(
    shared: &Shared,
    client: &mut impl Request,
    server: &mut WriteHalf<Transport>,
    activity: &Activity,
    bytes: &Cell<u64>,
) -> Result<(), Broken> {
    let mut message = Message::new(shared.message_capacity());
    loop {
        match client.receive(&mut message, None).await {
            Ok(()) => activity.touch(),
            Err(RequestError::Closed) => {
                activity.client_closed.set(true);
                let _ = server.shutdown().await;
                return Ok(());
            }
            Err(_) => return Err(Broken::Client),
        }
        while let Some(block) = message.pop_front() {
            if let Block::Tunnel(data) = block {
                bytes.set(bytes.get() + data.len() as u64);
                write_all(server, &data, None)
                    .await
                    .map_err(|_| Broken::Server)?;
                activity.touch();
            }
        }
    }
}

/// Server to client, then a half-close.
async fn down(
    shared: &Shared,
    (server, parser): (&mut Reader<ReadHalf<Transport>>, &mut Parser),
    client: &mut impl Response,
    activity: &Activity,
    bytes: &Cell<u64>,
) -> Result<(), Broken> {
    let mut message = Message::new(shared.message_capacity());
    loop {
        while !server.buffer.is_empty() {
            let parsed = parser
                .parse(&mut server.buffer, &mut message, shared.payload_limit())
                .map_err(|_| Broken::Server)?;
            server.buffer.drain(..parsed.consumed);
            bytes.set(bytes.get() + log::payload(&message));
            client
                .send(&mut message, 0, None)
                .await
                .map_err(|_| Broken::Client)?;
            activity.touch();
        }
        match server.fill().await {
            Ok(_) => {
                activity.touch();
                if activity.client_closed.get() && !activity.fin_running.replace(true) {
                    activity.changed.notify_one();
                }
            }
            Err(ReadError::Closed) => {
                client.finish().await;
                return Ok(());
            }
            Err(_) => return Err(Broken::Server),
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
    let fin = millis(timeouts.server_fin).or_else(|| millis(timeouts.server));
    client_request.tunnel();
    parser.set_tunnel();
    let (sent, received) = (Cell::new(0), Cell::new(0));
    let activity = Activity::new();
    let both = async {
        tokio::try_join!(
            up(&shared, &mut client_request, &mut writer, &activity, &sent),
            down(
                &shared,
                (&mut reader, &mut parser),
                &mut client_response,
                &activity,
                &received
            ),
        )
        .map(|_| ())
    };
    let ended = tokio::select! {
        biased;
        ended = both => ended,
        idle = activity.expired(limit, fin) => Err(idle),
    };
    stream.record.bytes_in += sent.get();
    stream.record.bytes_out += received.get();
    stream.sent.req_out += sent.get();
    stream.sent.res_out += received.get();
    match ended {
        Ok(()) => {}
        Err(Broken::Client) => stream.end(b"CD"),
        Err(Broken::Server) => stream.end(b"SD"),
        // The side still open is the one that was waited for.
        Err(Broken::Idle) if activity.client_closed.get() => stream.end(b"sD"),
        Err(Broken::Idle) => stream.end(b"cD"),
    }
    Outcome::Close
}
