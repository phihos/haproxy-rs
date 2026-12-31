//! The stream of a request: the caller of the client as the stream engine sees
//! it, in place of a connection.
//! C: http_client.c: httpclient_applet_init, httpclient_applet_io_handler

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::timeout;
use hap_config::proxy::http_rules::TimeoutKind;
use hap_core::addr::Address;
use hap_http::h1::Hardening;
use hap_http::message::{Block, Message};
use tokio::sync::mpsc;
use tokio::task::spawn_local;

use super::{Body, Event, Head, Request};
use crate::runtime::{Shared, ThreadInfo, hard_stopped};
use crate::session::{ClientMux, NO_LISTENER, Session};
use crate::stream::client::{self, Client, RequestError, SendError};
use crate::stream::{ForcedServer, Stream};
use crate::trace::session::internal;

/// Where a request is to go.
pub(super) struct Target {
    pub server: usize,
    /// `None` if the name has to be resolved.
    pub address: Option<(Address, u16)>,
    pub port: u16,
}

/// The session of a request, which has no connection from a client.
fn session(shared: &Shared, thread: ThreadInfo, proxy: usize) -> Session {
    Session {
        frontend: proxy,
        hardening: None,
        thread,
        source: None,
        destination: None,
        connected: Some(Box::new(hap_sample::Addresses {
            source: None,
            destination: None,
        })),
        accepted: crate::session::now(),
        accepted_at: tokio::time::Instant::now(),
        // C: neither was timed, so both are -1.
        handshake: -1,
        idle: None,
        client_socket: None,
        client_fd: None,
        listener: 0,
        // No listener counts it.
        socket: NO_LISTENER,
        vars: Default::default(),
        counters: Rc::new(shared.tables.slots()),
        glitches: Default::default(),
        private: Default::default(),
        prefer_last: Default::default(),
        tlvs: Vec::new(),
        tls: None,
        mux: ClientMux::H1(0),
        probe: None,
        rcvd_proxy: false,
        early: None,
        attach: None,
    }
}

pub(super) fn spawn(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    proxy: usize,
    head: Message,
    request: Request,
    target: Target,
    events: mpsc::Sender<Event>,
) {
    let shared = shared.clone();
    let mut caller = Caller {
        body: match request.body {
            Body::None => Source::Over,
            Body::Whole(bytes) => Source::Last(bytes.into()),
            Body::Pieces(pieces) => Source::Pieces(VecDeque::new(), pieces),
        },
        complete: false,
        received: 0,
        reserve: 0,
        events,
        head: Head::default(),
        interim: false,
        failed: false,
        done: false,
    };
    let mut message = head;
    // What C's buffer has of a whole body when the stream is made.
    if let Source::Over = caller.body {
        message.set_eom();
        caller.complete = true;
    } else if let Source::Last(_) = caller.body {
        caller.fill(&mut message);
    }
    let server_timeout = request.server_timeout;
    let job = Job::new(shared.clone());
    spawn_local(async move {
        let job = job;
        let mut session = session(&shared, thread, proxy);
        shared.totals.lock().connections += 1;
        crate::trace::session::opened(&shared, || internal(&job, proxy));
        let mut stream = Stream::new(shared.clone(), &mut session, message, true);
        // A request with an address does not need one from its rules; one
        // without has any address, which they replace.
        if target.address.is_none() {
            let unresolved = std::net::Ipv4Addr::UNSPECIFIED;
            stream.client.destination = Some((unresolved, target.port).into());
        }
        stream.forced = Some(Box::new(ForcedServer {
            server: target.server,
            address: target.address,
        }));
        if server_timeout != 0 {
            stream.timeouts.set(TimeoutKind::Server, server_timeout);
        }
        tokio::select! {
            _ = stream.run(&mut caller) => {}
            () = hard_stopped() => {}
        }
        crate::trace::session::closed(&shared, || internal(&job, proxy));
    });
}

/// What a soft stop waits for while a request is under way, as it does for any session.
struct Job(Arc<Shared>);

impl Job {
    fn new(shared: Arc<Shared>) -> Job {
        shared.jobs.fetch_add(1, Ordering::AcqRel);
        Job(shared)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.0.jobs.fetch_sub(1, Ordering::AcqRel);
        self.0.released.notify_waiters();
    }
}

/// What is left of the request's body.
enum Source {
    Over,
    /// The rest of it.
    Last(VecDeque<u8>),
    /// The piece in hand, and those to come.
    Pieces(VecDeque<u8>, mpsc::Receiver<Vec<u8>>),
}

/// Moves at most `most` bytes from the front of `piece` into `message`, and says how many it was.
fn push(message: &mut Message, piece: &mut VecDeque<u8>, most: usize) -> usize {
    let (front, _) = piece.as_slices();
    let taken = message.push_data(&front[..front.len().min(most)], false);
    piece.drain(..taken);
    taken
}

/// The caller's end of the stream.
pub(super) struct Caller {
    body: Source,
    /// The whole request has been given out.
    complete: bool,
    received: u64,
    /// Room which data leaves free in a message.
    reserve: usize,
    events: mpsc::Sender<Event>,
    /// The head of the response as it comes in.
    head: Head,
    /// It is that of an interim response, which the caller does not see.
    interim: bool,
    /// The response is the proxy's answer to an error.
    failed: bool,
    done: bool,
}

impl Caller {
    /// Moves what is in hand into `message`, and says whether that was
    /// anything.
    fn fill(&mut self, message: &mut Message) -> bool {
        let room = message.free_data().saturating_sub(self.reserve);
        let (piece, last) = match &mut self.body {
            Source::Over => return false,
            Source::Last(piece) => (piece, true),
            Source::Pieces(piece, _) => (piece, false),
        };
        if piece.is_empty() && !last {
            return false;
        }
        let taken = match piece.len().min(room) {
            0 => 0,
            most => push(message, piece, most),
        };
        self.received += taken as u64;
        if last && piece.is_empty() {
            self.body = Source::Over;
            self.complete = true;
            message.set_eom();
            return true;
        }
        taken > 0
    }
}

impl Client for Caller {
    type Request<'a> = CallerRequest<'a>;
    type Response<'a> = CallerResponse<'a>;

    fn split(&mut self) -> (CallerRequest<'_>, CallerResponse<'_>) {
        // The two halves are used one after the other or side by side, so the
        // state they do not share is borrowed apart.
        let request = CallerRequest {
            gone: self.events.clone(),
            body: &mut self.body,
            complete: &mut self.complete,
            received: &mut self.received,
            reserve: &mut self.reserve,
        };
        let response = CallerResponse {
            events: &mut self.events,
            head: &mut self.head,
            interim: &mut self.interim,
            failed: &mut self.failed,
            done: &mut self.done,
        };
        (request, response)
    }

    fn keeps_alive(&self) -> bool {
        false
    }

    fn close_after(&mut self) {}

    fn drains(&self) -> bool {
        false
    }
}

pub(super) struct CallerRequest<'a> {
    /// Tells when the caller has let go of the exchange.
    gone: mpsc::Sender<Event>,
    body: &'a mut Source,
    complete: &'a mut bool,
    received: &'a mut u64,
    reserve: &'a mut usize,
}

impl client::Request for CallerRequest<'_> {
    async fn receive(
        &mut self,
        message: &mut Message,
        inactivity: Option<Duration>,
    ) -> Result<(), RequestError> {
        if *self.complete {
            return Ok(());
        }
        loop {
            let room = message.free_data().saturating_sub(*self.reserve);
            match self.body {
                Source::Over => {
                    *self.complete = true;
                    message.set_eom();
                    return Ok(());
                }
                Source::Last(piece) | Source::Pieces(piece, _) if !piece.is_empty() => {
                    let taken = match piece.len().min(room) {
                        0 => 0,
                        most => push(message, piece, most),
                    };
                    *self.received += taken as u64;
                    if taken > 0 {
                        return Ok(());
                    }
                    // No room: the message has to be sent first.
                    tokio::task::yield_now().await;
                    return Ok(());
                }
                Source::Last(_) => *self.body = Source::Over,
                Source::Pieces(piece, pieces) => {
                    let next = async {
                        tokio::select! {
                            next = pieces.recv() => Ok(next),
                            () = self.gone.closed() => Err(RequestError::Closed),
                        }
                    };
                    let next = match inactivity {
                        Some(limit) => timeout(limit, next)
                            .await
                            .map_err(|_| RequestError::TimedOut)??,
                        None => next.await?,
                    };
                    match next {
                        Some(next) => *piece = next.into(),
                        None => *self.body = Source::Over,
                    }
                }
            }
        }
    }

    fn complete(&self) -> bool {
        *self.complete
    }

    fn keep_free(&mut self, bytes: usize) {
        *self.reserve = bytes;
    }

    fn announced(&self) -> u64 {
        0
    }

    fn body_size(&self) -> u64 {
        *self.received
    }

    async fn gone(&mut self, _sent: Option<&Cell<bool>>) {
        self.gone.closed().await;
    }

    fn tunnel(&mut self) {}

    fn hardening(&self) -> (Hardening, Hardening) {
        Default::default()
    }
}

pub(super) struct CallerResponse<'a> {
    events: &'a mut mpsc::Sender<Event>,
    head: &'a mut Head,
    interim: &'a mut bool,
    failed: &'a mut bool,
    done: &'a mut bool,
}

impl CallerResponse<'_> {
    /// Hands `event` to the caller, which takes one at a time.
    async fn give(&self, event: Event, inactivity: Option<Duration>) -> Result<(), SendError> {
        let sent = self.events.send(event);
        let sent = match inactivity {
            Some(limit) => timeout(limit, sent)
                .await
                .map_err(|_| SendError::TimedOut)?,
            None => sent.await,
        };
        sent.map_err(|_| SendError::Gone)
    }
}

impl client::Response for CallerResponse<'_> {
    async fn send(
        &mut self,
        message: &mut Message,
        _announced: u64,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        let ended = message.eom();
        // What one receive brought goes to the caller in one piece.
        let mut body = Vec::new();
        while let Some(block) = message.pop_front() {
            match block {
                Block::Response(line) => {
                    // An upgrade is not supported.
                    if line.status == 101 {
                        return Err(SendError::Gone);
                    }
                    *self.interim = line.status < 200;
                    *self.head = Head {
                        status: if *self.failed { 0 } else { line.status },
                        version: line.version.into(),
                        reason: line.reason.into(),
                        headers: Vec::new(),
                    };
                }
                Block::Header(field) if !*self.interim => {
                    self.head
                        .headers
                        .push((field.name.into(), field.value.into()));
                }
                Block::EndOfHeaders if !*self.interim => {
                    let head = std::mem::take(self.head);
                    self.give(Event::Head(head), inactivity).await?;
                    if ended {
                        tokio::task::yield_now().await;
                    }
                }
                Block::Data(data) | Block::Tunnel(data) => {
                    if body.is_empty() {
                        body = data;
                    } else {
                        body.extend_from_slice(&data);
                    }
                }
                _ => {}
            }
        }
        if !body.is_empty() {
            let last = ended && !*self.interim;
            self.give(Event::Body { data: body, last }, inactivity)
                .await?;
            // As in C, the caller acts on the whole answer before the stream
            // ends and writes its log line.
            if last {
                tokio::task::yield_now().await;
            }
        }
        *self.done |= ended && !*self.interim;
        Ok(())
    }

    fn complete(&self) -> bool {
        *self.done
    }

    fn is_tunnel(&self) -> bool {
        false
    }

    fn takes_interim(&self) -> bool {
        true
    }

    fn no_delay(&mut self) {}

    fn early_data(&mut self) {}

    fn failed(&mut self) {
        *self.failed = true;
    }

    async fn finish(&mut self) {}
}
