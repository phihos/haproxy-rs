//! After a `101` or an accepted `CONNECT`, bytes pass both ways as they come,
//! as tunnel blocks of messages. `mode tcp` streams have no messages and use
//! [`crate::tcp::pipe`].

use crate::h1::split::{ReadHalf, WriteHalf};
use std::cell::Cell;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::runtime::timer::sleep_until;
use hap_config::proxy::options::Flags;
use hap_http::h1::Parser;
use hap_http::message::{BLOCK_OVERHEAD, Block, Message};
use hap_net::{Probe, SpliceHandle, Transport};
use hap_sample::Direction;
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::client::{Kept, Request, RequestError, Response};
use super::count::{Forwarding, Mux, counting};
use super::ends::{Step, Steps};
use super::rarely::rarely;
use super::transfer::Parting;
use super::{Outcome, Stream};
use crate::h1::{ReadError, Reader, Talk, write_all};
use crate::h2::backend::Taken;
use crate::log;
use crate::runtime::Shared;
use crate::runtime::counters::H1Stream;
use crate::server::handle::Handle;
use crate::server::idle::Lease;
use crate::server::millis;
use crate::splicing::{self, Lane, Taken as Spliced};

/// The server's end of a tunnel.
pub(super) enum Server {
    H1(
        Reader<ReadHalf<Transport>>,
        Box<Parser>,
        WriteHalf<Transport>,
        Option<SpliceHandle>,
        (H1Stream, Box<Lease>),
    ),
    H2(Box<Handle>),
}

/// A tunnel which an exchange has ended with.
pub(crate) struct Standing {
    pub(super) server: Server,
    pub(super) kept: Kept,
}

/// The tunnel ended other than by both sides closing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broken {
    Client,
    Server,
    /// Nothing passed for too long.
    Idle,
    /// Not a failure: the client has closed its side, and `option nolinger`
    /// has the server's connection closed with it, not half-closed
    /// (`sc_shutdown`).
    Silenced,
}

/// What a tunnel adds to the events which wake its stream.
const TUNNEL: u8 = 0x40;

/// What the two directions and the watch over their idleness share.
struct Activity {
    /// When something last passed.
    last: Cell<Instant>,
    /// The client has closed its side.
    client_closed: Cell<bool>,
    /// `option nolinger` in the backend.
    nolinger: bool,
    /// The server has, and all of it is passed on.
    server_closed: Cell<bool>,
    /// The server has sent something since, which starts
    /// `timeout server-fin`.
    fin_running: Cell<bool>,
    changed: Notify,
    /// The server's end was seen before the client's, for `term_events`.
    server_first: Cell<bool>,
    /// The client is a stream of HTTP/2 or QUIC, whose connection may still
    /// close behind the end of what it sends.
    client_multiplexed: bool,
    /// Wakes the client's side once `server_closed` is set.
    server_ended: Notify,
    /// `timeout server` where it is shorter than the client's and no tunnel
    /// timeout rules.
    server_limit: Option<Duration>,
    /// It has run out.
    server_silent: Cell<bool>,
    /// `timeout client` has run out: the client is read no further, the
    /// server is told there is no more, and what it says still goes to the
    /// client. C: stream_handle_timeouts, sc_abort on the front side only.
    client_silent: Cell<bool>,
    /// Told so.
    cut: Notify,
    /// The server takes no more of the client's bytes: the client is not
    /// read, so only the time for a write to the server runs.
    stalled: Cell<bool>,
    write_limit: Option<Duration>,
    /// For `term_events`, with the sockets whose shutdowns are noted as they
    /// are made: those of HTTP/1, and only the client's makes steps.
    steps: Cell<Steps>,
    client_socket: Option<Probe>,
    server_socket: Option<Probe>,
    talk: Cell<Talk>,
}

impl Activity {
    /// Whether the tunnel goes on once the server has been told that the
    /// client is done.
    fn after_client(&self) -> Result<(), Broken> {
        match self.nolinger {
            true => Err(Broken::Silenced),
            false => Ok(()),
        }
    }

    fn new() -> Activity {
        Activity {
            last: Cell::new(Instant::now()),
            client_closed: Cell::new(false),
            nolinger: false,
            server_closed: Cell::new(false),
            server_first: Cell::new(false),
            fin_running: Cell::new(false),
            changed: Notify::new(),
            client_multiplexed: false,
            server_ended: Notify::new(),
            server_limit: None,
            server_silent: Cell::new(false),
            client_silent: Cell::new(false),
            cut: Notify::new(),
            stalled: Cell::new(false),
            write_limit: None,
            steps: Cell::default(),
            client_socket: None,
            server_socket: None,
            talk: Cell::default(),
        }
    }

    /// [`Talk::passed`]
    fn passed(&self, n: usize, server: bool) {
        let mut talk = self.talk.get();
        talk.passed(n as u64, server);
        self.talk.set(talk);
    }

    fn step(&self, step: Step) {
        let mut steps = self.steps.get();
        steps.push(step);
        self.steps.set(steps);
    }

    /// Sends to the server, noting while that has to wait.
    async fn written<F: Future>(&self, mut write: Pin<&mut F>) -> F::Output {
        tokio::select! {
            biased;
            done = &mut write => return done,
            () = std::future::ready(()) => {}
        }
        self.touch();
        self.stalled.set(true);
        self.changed.notify_one();
        let done = write.await;
        self.stalled.set(false);
        self.touch();
        self.changed.notify_one();
        done
    }

    /// The client is about to be told that there is no more. Its own end,
    /// which answers that, comes behind.
    fn shut_client(&self) {
        if (self.client_silent.get() || self.server_silent.get())
            && let Some(socket) = &self.client_socket
        {
            socket.report_close(false);
        }
    }

    fn touch(&self) {
        self.last.set(Instant::now());
    }

    /// The server has sent something.
    fn arrived(&self) {
        self.touch();
        if self.client_closed.get() && !self.fin_running.replace(true) {
            self.changed.notify_one();
        }
    }

    /// What `read` gives of the server, or `None` if nothing passes for
    /// `server_limit` first. Only a read is given up so: what has been taken
    /// from the server goes out however long the client needs for it.
    async fn hear<T>(&self, read: impl Future<Output = T>) -> Option<T> {
        let silence = async {
            let Some(limit) = self.server_limit else {
                return std::future::pending().await;
            };
            loop {
                let now = Instant::now();
                // While a write waits, only its own time runs.
                let until = match self.stalled.get() {
                    true => now + limit,
                    false => self.last.get() + limit,
                };
                if crate::runtime::timer::is_over(until) {
                    break;
                }
                sleep_until(until).await;
            }
        };
        tokio::select! {
            biased;
            heard = read => Some(heard),
            () = silence => {
                self.server_silent.set(true);
                self.step(Step::ServerSilent);
                None
            }
        }
    }

    /// Whether the client's silence ends only its own direction: the server
    /// has a timeout of its own to run, and neither side is closed.
    fn cut_client(&self) {
        self.step(Step::ClientSilent);
        if let Some(socket) = &self.server_socket {
            socket.report_close(true);
        }
        self.client_silent.set(true);
        self.client_closed.set(true);
        self.cut.notify_one();
    }

    /// Ends when nothing has passed for `tunnel`, or after the client's close
    /// for `fin` between what the server sends: the mux gives up a half-closed
    /// connection (`h1_refresh_timeout`).
    async fn expired(
        &self,
        open: Option<Duration>,
        half_closed: Option<Duration>,
        fin: Option<Duration>,
    ) -> Broken {
        loop {
            // Once the client has closed it is the server which is waited for.
            let tunnel = if self.stalled.get() {
                self.write_limit
            } else if self.client_closed.get() {
                half_closed
            } else {
                open
            };
            let fin = fin.filter(|_| self.fin_running.get());
            let Some(limit) = tunnel.into_iter().chain(fin).min() else {
                self.changed.notified().await;
                continue;
            };
            let deadline = self.last.get() + limit;
            if crate::runtime::timer::is_over(deadline) {
                return Broken::Idle;
            }
            tokio::select! {
                () = sleep_until(deadline) => {}
                () = self.changed.notified() => {}
            }
        }
    }
}

/// Counts `n` bytes more of a direction, which `show sess` reads. Each count has one writer.
fn add(count: &AtomicU64, n: u64) {
    count.store(count.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

/// What one direction needs to pass its bytes through pipes.
struct Splice<'a> {
    lane: Lane,
    /// The HTTP/1 server's socket.
    server: Option<&'a SpliceHandle>,
    /// The frontend's and the backend's place among the proxies.
    proxies: (usize, usize),
}

impl Splice<'_> {
    fn received(&mut self, shared: &Shared, n: usize) {
        let size = shared.global.tune.bufsize as usize;
        let reserve = shared.global.tune.max_rewrite.max(0) as usize;
        self.lane
            .streamer
            .received(n, size, size.saturating_sub(reserve));
    }
}

/// Where the client's bytes of a tunnel go.
enum To<'a> {
    H1(&'a mut WriteHalf<Transport>),
    H2(&'a Handle),
}

impl To<'_> {
    async fn send(&mut self, shared: &Shared, data: Vec<u8>) -> Result<(), Broken> {
        match self {
            To::H1(server) => write_all(*server, &data, None)
                .await
                .map_err(|_| Broken::Server),
            // In a box: every tunnel of HTTP/1 would hold its place.
            To::H2(stream) => {
                rarely(async {
                    let mut message = Message::new(shared.message_capacity());
                    // It came out of a message of the same size.
                    let mut rest = &data[..];
                    while !rest.is_empty() {
                        let taken = message.push_data(rest, true);
                        if taken == 0 {
                            return Err(Broken::Server);
                        }
                        rest = &rest[taken..];
                        stream
                            .send_body(&mut message, false, 0, None)
                            .await
                            .map_err(|_| Broken::Server)?;
                    }
                    Ok(())
                })
                .await
            }
        }
    }

    async fn finish(&mut self) {
        match self {
            To::H1(server) => {
                let _ = server.shutdown().await;
            }
            To::H2(stream) => stream.finish_writing(),
        }
    }
}

/// Gives back what an emptied message keeps: a tunnel which waits, as most do
/// most of the time, needs none of it.
fn release(message: &mut Message, shared: &Shared) {
    if message.is_empty() {
        *message = Message::new(shared.message_capacity());
    }
}

/// Client to server, then a half-close.
// Not `async fn`, which would hold the arguments twice, for as long as the
// tunnel stands.
#[expect(clippy::manual_async_fn)]
fn up(
    shared: &Shared,
    client: &mut impl Request,
    mut server: To<'_>,
    mut splice: Splice<'_>,
    activity: &Activity,
    bytes: &AtomicU64,
    mut forwarding: Option<Forwarding<'_>>,
) -> impl Future<Output = Result<(), Broken>> {
    async move {
        let mut message = Message::new(shared.message_capacity());
        // C: the first read goes through the stream's buffer, which a tunnel
        // fills to the last byte; an HTTP/2 server's multiplexer has the ones
        // behind it read into its own, a frame each (h1_fastfwd, h2_nego_ff).
        let mut framing = false;
        client.keep_free(0);
        loop {
            if splice.lane.wants()
                && let Some(to) = splice.server
                && let Some((from, count)) = client.splice_from()
            {
                let taken = tokio::select! {
                    biased;
                    () = activity.cut.notified() => break,
                    taken = shared.splicing.take(&from, count) => taken,
                };
                match taken {
                    Spliced::Data(pipe) => {
                        let n = pipe.len();
                        client.pass_body(n as u64);
                        add(bytes, n as u64);
                        splice.received(shared, n);
                        activity.passed(n, false);
                        activity.touch();
                        let (front, back) = (splice.proxies.0, splice.proxies.1);
                        shared.states[front].front.lock().spliced[0] += n as u64;
                        shared.states[front].h1_front.received(n as u64);
                        let back = &shared.states[back];
                        let sent = |n| {
                            back.back.lock().spliced[1] += n as u64;
                            back.h1_back.sent(n as u64);
                            activity.touch();
                        };
                        splicing::give(pipe, to, || None, sent)
                            .await
                            .map_err(|_| Broken::Server)?;
                    }
                    Spliced::Failed(_) => return Err(Broken::Client),
                    // Reading tells what has become of the client.
                    Spliced::NoPipe | Spliced::Unsupported | Spliced::Closed => {
                        splice.lane.give_up()
                    }
                }
                continue;
            }
            let mut framed = false;
            if let To::H2(stream) = &server
                && framing
                && shared.global.tune.fast_forward
            {
                // In a box, as in `To::send`: only a server of HTTP/2 has it.
                let reserve = std::pin::pin!(rarely(stream.reserve(u64::MAX, None)));
                let room = tokio::select! {
                    biased;
                    () = activity.cut.notified() => break,
                    room = activity.written(reserve) => room,
                };
                if let Some(room) = room.map_err(|_| Broken::Server)? {
                    client.receive_for(room);
                    message = Message::new(room + 2 * BLOCK_OVERHEAD);
                    framed = true;
                }
            }
            let left = client.unbuffered_body_left();
            let received = tokio::select! {
                biased;
                () = activity.cut.notified() => break,
                received = client.receive(&mut message, None) => received,
            };
            let read = client.take_read();
            if let Some(forwarding) = &mut forwarding {
                forwarding.read(read, left);
            }
            splice.received(shared, read);
            activity.passed(read, false);
            match received {
                Ok(()) => activity.touch(),
                Err(RequestError::Closed) => {
                    activity.step(Step::ClientEnd);
                    activity.client_closed.set(true);
                    server.finish().await;
                    activity.after_client()?;
                    // A multiplexed client whose connection closes before the
                    // response has ended has aborted.
                    if activity.client_multiplexed && !activity.server_closed.get() {
                        tokio::select! {
                            biased;
                            () = activity.server_ended.notified() => {}
                            () = client.gone(None) => return Err(Broken::Client),
                        }
                    }
                    return Ok(());
                }
                Err(_) => return Err(Broken::Client),
            }
            if let To::H2(stream) = &server
                && framed
            {
                let n = log::payload(&message);
                if n != 0 {
                    add(bytes, n);
                    // In a box, as in `To::send`.
                    activity
                        .written(std::pin::pin!(rarely(stream.send_body(
                            &mut message,
                            false,
                            0,
                            None
                        ))))
                        .await
                        .map_err(|_| Broken::Server)?;
                    activity.touch();
                }
                message = Message::new(shared.message_capacity());
                continue;
            }
            while let Some(block) = message.pop_front() {
                if let Block::Tunnel(data) = block {
                    add(bytes, data.len() as u64);
                    activity
                        .written(std::pin::pin!(server.send(shared, data)))
                        .await?;
                    activity.touch();
                    // Only HTTP/1 passes its socket's bytes on so.
                    framing = !activity.client_multiplexed;
                }
            }
            release(&mut message, shared);
        }
        server.finish().await;
        activity.after_client()
    }
}

/// Server to client, then a half-close.
// Not `async fn`, which would hold the arguments twice, for as long as the
// tunnel stands.
#[expect(clippy::manual_async_fn)]
fn down(
    shared: &Shared,
    (server, parser): (&mut Reader<ReadHalf<Transport>>, &mut Parser),
    client: &mut impl Response,
    mut splice: Splice<'_>,
    activity: &Activity,
    bytes: &AtomicU64,
    mut forwarding: Option<Forwarding<'_>>,
) -> impl Future<Output = Result<(), Broken>> {
    async move {
        let mut message = Message::new(shared.message_capacity());
        loop {
            while !server.buffer.is_empty() {
                let parsed = parser
                    .parse(&mut server.buffer, &mut message, shared.payload_limit())
                    .map_err(|_| Broken::Server)?;
                server.consume(parsed.consumed);
                add(bytes, log::payload(&message));
                client
                    .send(&mut message, 0, None)
                    .await
                    .map_err(|_| Broken::Client)?;
                activity.touch();
            }
            if splice.lane.wants()
                && let Some(from) = splice.server
                && let Some((to, count)) = client.splice_to()
            {
                let Some(taken) = activity.hear(shared.splicing.take(from, count)).await else {
                    activity.shut_client();
                    client.finish().await;
                    return Ok(());
                };
                match taken {
                    Spliced::Data(pipe) => {
                        let n = pipe.len();
                        client.pass_body(n as u64);
                        add(bytes, n as u64);
                        splice.received(shared, n);
                        activity.passed(n, true);
                        activity.arrived();
                        shared.states[splice.proxies.1].back.lock().spliced[0] += n as u64;
                        shared.states[splice.proxies.1].h1_back.received(n as u64);
                        let front = &shared.states[splice.proxies.0];
                        let sent = |n| {
                            front.front.lock().spliced[1] += n as u64;
                            front.h1_front.sent(n as u64);
                            activity.touch();
                        };
                        splicing::give(pipe, &to, || None, sent)
                            .await
                            .map_err(|_| Broken::Client)?;
                    }
                    Spliced::Failed(_) => return Err(Broken::Server),
                    // Reading tells what has become of the server.
                    Spliced::NoPipe | Spliced::Unsupported | Spliced::Closed => {
                        splice.lane.give_up()
                    }
                }
                continue;
            }
            release(&mut message, shared);
            client.release_output();
            let left = crate::h1::unread(parser, server);
            let Some(filled) = activity.hear(server.fill()).await else {
                activity.shut_client();
                client.finish().await;
                return Ok(());
            };
            match filled {
                Ok(n) => {
                    if let Some(forwarding) = &mut forwarding {
                        forwarding.read(n, left);
                    }
                    splice.received(shared, n);
                    activity.passed(n, true);
                    activity.arrived();
                }
                Err(ReadError::Closed) => {
                    activity.shut_client();
                    client.finish().await;
                    return Ok(());
                }
                Err(_) => return Err(Broken::Server),
            }
        }
    }
}

/// The same from a stream of HTTP/2.
// Not `async fn`, which would hold the arguments twice, for as long as the
// tunnel stands.
#[expect(clippy::manual_async_fn)]
fn down_stream(
    shared: &Shared,
    stream: &Handle,
    client: &mut impl Response,
    activity: &Activity,
    bytes: &AtomicU64,
) -> impl Future<Output = Result<(), Broken>> {
    async move {
        let mut message = Message::new(shared.message_capacity());
        loop {
            match stream.take(&mut message, true, shared.payload_limit()) {
                Taken::Something => {
                    let n = log::payload(&message);
                    add(bytes, n);
                    activity.passed(n as usize, true);
                    client
                        .send(&mut message, 0, None)
                        .await
                        .map_err(|_| Broken::Client)?;
                    activity.arrived();
                    // The next look takes what follows, or waits.
                }
                Taken::Nothing => {
                    release(&mut message, shared);
                    client.release_output();
                    if activity.hear(stream.readable()).await.is_none() {
                        activity.shut_client();
                        client.finish().await;
                        return Ok(());
                    }
                }
                Taken::Failed if stream.ended() => {
                    activity.shut_client();
                    client.finish().await;
                    return Ok(());
                }
                Taken::Failed | Taken::Invalid => return Err(Broken::Server),
            }
        }
    }
}

/// Whether the server has closed behind what has been read of it, as far as
/// can be told without waiting.
async fn has_closed(server: &mut Reader<ReadHalf<Transport>>) -> bool {
    loop {
        let read = tokio::select! {
            biased;
            read = server.fill_now() => read,
            () = std::future::ready(()) => return false,
        };
        if let Err(error) = read {
            return error == ReadError::Closed;
        }
    }
}

/// The tunnel of a server which had closed already when it was set up: C's
/// multiplexer has closed its connection by then. What the client sent with
/// its request cannot be passed on. Whether it had sent nothing.
// Not `async fn`, which would hold the arguments twice, for as long as the
// tunnel stands.
#[expect(clippy::manual_async_fn, clippy::too_many_arguments)]
fn server_gone(
    shared: &Shared,
    server: (&mut Reader<ReadHalf<Transport>>, &mut Parser),
    client_request: &mut impl Request,
    client_response: &mut impl Response,
    splice: Splice<'_>,
    activity: &Activity,
    (sent, received): (&AtomicU64, &AtomicU64),
    forwarding: Option<Forwarding<'_>>,
) -> impl Future<Output = Result<bool, Broken>> {
    async move {
        down(
            shared,
            server,
            client_response,
            splice,
            activity,
            received,
            forwarding,
        )
        .await?;
        activity.server_first.set(!activity.client_closed.get());
        activity.server_closed.set(true);
        let mut message = Message::new(shared.message_capacity());
        let mut unsent = 0;
        tokio::select! {
            biased;
            _ = client_request.receive(&mut message, None) => {}
            () = std::future::ready(()) => {}
        }
        while let Some(block) = message.pop_front() {
            if let Block::Tunnel(data) = block {
                unsent += data.len() as u64;
            }
        }
        add(sent, unsent);
        if unsent == 0 {
            Ok(true)
        } else {
            Err(Broken::Server)
        }
    }
}

/// Notes that the server's direction is over, as `ended` says.
fn closed(activity: &Activity, ended: Result<(), Broken>) -> Result<(), Broken> {
    // Not where it was given up for its silence.
    if !activity.server_silent.get() {
        activity.step(Step::ServerEnd(ended.is_err()));
    }
    activity.server_first.set(!activity.client_closed.get());
    activity.server_closed.set(true);
    activity.server_ended.notify_one();
    ended
}

/// Adds what has gone through to the stream's count, also where the stream is
/// ended in the middle.
struct Counted<'a, 's> {
    stream: &'a mut Stream<'s>,
    sent: &'a AtomicU64,
    received: &'a AtomicU64,
}

impl Counted<'_, '_> {
    /// What the tunnel has passed on, of the request and of the response: the counts began
    /// with what the stream had.
    fn passed(&self) -> (u64, u64) {
        let record = &self.stream.record;
        (
            self.sent.load(Ordering::Relaxed) - record.bytes_in,
            self.received.load(Ordering::Relaxed) - record.bytes_out,
        )
    }
}

impl Drop for Counted<'_, '_> {
    fn drop(&mut self) {
        let (sent, received) = self.passed();
        self.stream.record.bytes_in += sent;
        self.stream.record.bytes_out += received;
        self.stream.sent.req_out += sent;
        self.stream.sent.res_out += received;
    }
}

// Not `async fn`, which would hold the arguments twice, for as long as the
// tunnel stands.
#[expect(clippy::manual_async_fn)]
pub(super) fn run(
    stream: &mut Stream<'_>,
    mut client_request: impl Request,
    mut client_response: impl Response,
    mut server: Server,
) -> impl Future<Output = Outcome> {
    async move {
        let shared = stream.shared;
        let timeouts = shared.proxies[stream.backend].timeouts;
        stream.timeouts.tunnelled();
        // The response's head has gone: its blocks' room is not kept for as long
        // as the tunnel stands.
        release(&mut stream.response, shared);
        // Without a tunnel timeout each side keeps its own. The client's ends the
        // tunnel; the server's, when it runs out first, only ends what the client
        // is sent.
        let (client_limit, server_limit) =
            (stream.timeouts.client(), stream.timeouts.server(&timeouts));
        let (limit, server_first) = match stream.timeouts.tunnel(&timeouts) {
            Some(tunnel) => (Some(tunnel), None),
            None => match (client_limit, server_limit) {
                (client, Some(server)) if client.is_none_or(|client| server < client) => {
                    (client, Some(server))
                }
                (client, server) => (client.or(server), None),
            },
        };
        let half_closed = stream.timeouts.tunnel(&timeouts).or(server_limit);
        // `timeout client` is the shorter of the two, and no tunnel timeout.
        let client_alone = stream.timeouts.tunnel(&timeouts).is_none()
            && client_limit.is_some_and(|client| server_limit.is_none_or(|server| client < server));
        let fin = millis(timeouts.server_fin).or_else(|| stream.timeouts.server(&timeouts));
        client_request.tunnel();
        let proxies = (stream.session.frontend, stream.backend);
        let lane = |from| {
            Lane::new(shared.splicing.when(
                &shared.proxies[proxies.0],
                &shared.proxies[proxies.1],
                from,
                true,
            ))
        };
        let (lane_up, lane_down) = (lane(Direction::Request), lane(Direction::Response));
        if let Server::H1(_, parser, ..) = &mut server {
            parser.set_tunnel();
        }
        // In the stream's switch, which `show sess` reaches.
        let kill = Arc::clone(&stream.kill);
        let [sent, received] = &kill.passed;
        sent.store(stream.record.bytes_in, Ordering::Relaxed);
        received.store(stream.record.bytes_out, Ordering::Relaxed);
        stream.publish_tunnel();
        let (upward, downward) = {
            let multiplexed = match &server {
                Server::H1(..) => None,
                Server::H2(handle) => Some(&**handle),
            };
            let client = Some(Mux::of_client(&client_response));
            (
                stream
                    .forwarding(shared, Direction::Request, Mux::of_server(multiplexed))
                    .map(Forwarding::late),
                stream.forwarding(shared, Direction::Response, client),
            )
        };
        let contstats = stream.counts_running();
        let switched = stream.status == 101;
        let counted = Counted {
            stream: &mut *stream,
            sent,
            received,
        };
        let client_multiplexed = client_response.multiplexed();
        let mut activity = Activity::new();
        activity.server_limit = server_first;
        let backend = &counted.stream.shared.proxies[counted.stream.backend];
        activity.nolinger = backend.options.on.contains(Flags::NOLINGER);
        activity.write_limit = half_closed;
        activity.client_multiplexed = client_response.multiplexed();
        if !client_response.multiplexed() {
            activity.client_socket = counted.stream.session.probe.clone();
            if matches!(server, Server::H1(..)) {
                activity.server_socket = counted
                    .stream
                    .server_conn
                    .as_ref()
                    .and_then(|c| c.probe.clone());
            }
        }
        // Only an HTTP/1 client has been seen to matter.
        let gone = match &mut server {
            Server::H1(reader, ..) if !client_response.multiplexed() => has_closed(reader).await,
            _ => false,
        };
        // Both are pinned where they are made: a future which is moved into one
        // which awaits it is held twice.
        let ended = {
            let both = std::pin::pin!(async {
                match &mut server {
                    Server::H1(reader, parser, writer, socket, _) if gone => {
                        let silent = server_gone(
                            shared,
                            (reader, parser),
                            &mut client_request,
                            &mut client_response,
                            Splice {
                                lane: lane_down,
                                server: socket.as_ref(),
                                proxies,
                            },
                            &activity,
                            (sent, received),
                            downward,
                        )
                        .await?;
                        // Behind a `101` a client with nothing more is closed with the
                        // response; a `CONNECT` waits for it.
                        if silent && !switched {
                            let splice = Splice {
                                lane: lane_up,
                                server: socket.as_ref(),
                                proxies,
                            };
                            let server = To::H1(writer);
                            up(
                                shared,
                                &mut client_request,
                                server,
                                splice,
                                &activity,
                                sent,
                                upward,
                            )
                            .await?;
                        }
                        Ok(())
                    }
                    Server::H1(reader, parser, writer, socket, _) => tokio::try_join!(
                        up(
                            shared,
                            &mut client_request,
                            To::H1(writer),
                            Splice {
                                lane: lane_up,
                                server: socket.as_ref(),
                                proxies,
                            },
                            &activity,
                            sent,
                            upward
                        ),
                        // A future which takes another by value holds it twice.
                        async {
                            let ended = down(
                                shared,
                                (reader, parser),
                                &mut client_response,
                                Splice {
                                    lane: lane_down,
                                    server: socket.as_ref(),
                                    proxies,
                                },
                                &activity,
                                received,
                                downward,
                            )
                            .await;
                            closed(&activity, ended)
                        },
                    )
                    .map(|_| ()),
                    Server::H2(stream) => tokio::try_join!(
                        up(
                            shared,
                            &mut client_request,
                            To::H2(stream),
                            Splice {
                                lane: lane_up,
                                server: None,
                                proxies,
                            },
                            &activity,
                            sent,
                            upward
                        ),
                        async {
                            let ended = down_stream(
                                shared,
                                stream,
                                &mut client_response,
                                &activity,
                                received,
                            )
                            .await;
                            closed(&activity, ended)
                        },
                    )
                    .map(|_| ()),
                }
            });
            let ended = std::pin::pin!(async {
                tokio::select! {
                    biased;
                    ended = both => ended,
                    idle = async {
                        loop {
                            let idle = activity.expired(limit, half_closed, fin).await;
                            if !client_alone
                                || activity.stalled.get()
                                || activity.client_closed.get()
                                || activity.server_closed.get()
                            {
                                break idle;
                            }
                            activity.cut_client();
                        }
                    } => Err(idle),
                }
            });
            counting(ended, contstats, || {
                // `TUNNEL`: apart from what the transfer before has seen.
                let events = TUNNEL
                    | u8::from(activity.client_closed.get())
                    | u8::from(activity.server_closed.get()) << 1;
                let (due, next) = counted.stream.woken(events, true);
                if due {
                    let (sent, received) = counted.passed();
                    counted.stream.count_running((sent, sent), received);
                }
                Some(next)
            })
            .await
        };
        drop(counted);
        let silenced = ended == Err(Broken::Silenced);
        stream.ends.silenced = silenced && !activity.server_closed.get();
        let ended = if silenced { Ok(()) } else { ended };
        let stalled = ended == Err(Broken::Idle) && activity.stalled.get();
        if stalled {
            activity.step(Step::Stalled);
        } else if ended == Err(Broken::Idle) && !activity.server_silent.get() {
            activity.step(
                if activity.client_silent.get() || activity.client_closed.get() {
                    Step::ServerSilent
                } else if activity.server_closed.get() {
                    Step::ClientSilent
                } else {
                    Step::Silent
                },
            );
        }
        if !client_multiplexed || matches!(server, Server::H2(..)) {
            stream.ends.steps = activity.steps.get();
        }
        stream.ends.tunnelled = true;
        stream.ends.tunnel = ended.is_ok().then(|| activity.server_first.get());
        // A tunnel given up for its silence is closed towards the server, not reset.
        if ended == Err(Broken::Idle)
            && let Server::H1(_, _, writer, ..) = &mut server
        {
            let _ = writer.shutdown().await;
        }
        // C: process_stream counts the error of the server's side apart from the abort.
        if ended == Err(Broken::Server) && matches!(server, Server::H1(..)) {
            stream.both(|c| c.failed_responses += 1);
        }
        match ended {
            // The client ran out first, whatever ended the rest.
            _ if activity.client_silent.get() => stream.end(b"cD"),
            _ if stalled => stream.end(b"sD"),
            Ok(()) | Err(Broken::Idle) if activity.server_silent.get() => stream.end(b"sD"),
            Ok(()) | Err(Broken::Silenced) => {}
            Err(Broken::Client) => stream.end(b"CD"),
            Err(Broken::Server) => stream.end(b"SD"),
            // The side still open is the one that was waited for.
            Err(Broken::Idle) if activity.client_closed.get() => stream.end(b"sD"),
            Err(Broken::Idle) => stream.end(b"cD"),
        }
        if let Server::H1(reader, _, writer, _, (counted, lease)) = server {
            let transport = reader.into_inner().unsplit(writer);
            stream.parting = Some(Parting::new(counted, transport, lease));
        }
        Outcome::Close
    }
}
