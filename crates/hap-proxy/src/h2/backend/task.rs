//! The task of a connection to a server: reads and writes its frames, and
//! waits with it while it has no stream.

use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::runtime::timer::{sleep_until, timeout};
use hap_core::term_events::event;
use hap_http::h2::PREFACE;
use hap_net::{Connecting, Detached, DetachedConnecting, Transport};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

use super::super::conn::{Config, Conn, ErrorCode, Link, Phase, retire};
use super::super::demux::{Demux, Events, Parsing};
use super::super::ping::{Expiry, Ping};
use super::super::{ReadTurn, read_room};
use super::State;
use crate::h1::next_turn;
use crate::h1::split::{WriteHalf, split};
use crate::runtime::counters::{H2_COUNTERS, h2};
use crate::runtime::{Shared, ThreadInfo};
use crate::server::idle::{Claim, Handed, Lease, Place, Waiting};
use crate::server::millis;
use crate::server::mux::{self, Server};
use crate::trace::h2 as h2t;

/// Output of no more than this waits while more input is there to be read.
const DEFERRED: usize = 512;

/// The sending side of the socket, which the task writes to and, where
/// nothing of the connection waits for it, the stream which has something to
/// say.
pub type Sending = RefCell<WriteHalf<Transport>>;

/// The task's hold on [`Sending`], borrowed for one poll at a time.
struct Writer(Rc<Sending>);

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_shutdown(cx)
    }
}

/// Writes what is queued now, in the call of the stream which queued it
/// (`h2_snd_buf` has `h2_send` do so), where the task has nothing of it in
/// hand and nothing else to do first. Only for a stream which has the
/// connection to itself: with more of them the task takes what they queue in
/// one write, where C writes for each. True if the task has nothing to be
/// told.
pub(super) fn write_at_once(server: &Server, conn: &mut Conn) -> bool {
    if conn.attached != 1
        || conn.writing != 0
        || conn.held_up
        || conn.err_pending
        || conn.broken
        || conn.goaway_failed
        || conn.phase >= Phase::Error
    {
        return false;
    }
    let Some(state) = conn.server.as_mut() else {
        return false;
    };
    if state.closed || state.closing {
        return false;
    }
    let Some(writer) = server.direct.borrow().upgrade() else {
        return false;
    };
    let mut writer = writer.borrow_mut();
    // The task waits for no room while it has nothing to write, so nobody is
    // to be woken for it.
    let mut context = Context::from_waker(Waker::noop());
    let mut sent = 0;
    while sent < conn.out.len() {
        match Pin::new(&mut *writer).poll_write(&mut context, &conn.out[sent..]) {
            Poll::Ready(Ok(n)) if n > 0 => sent += n,
            Poll::Ready(result) => {
                state.write_failed = true;
                if let Err(error) = result
                    && let Some(errno) = error.raw_os_error()
                {
                    state.failure = Some(hap_net::ErrorCode::from_errno(errno));
                }
                break;
            }
            Poll::Pending => break,
        }
    }
    let failed = state.write_failed;
    conn.out.drain(..sent);
    if sent != 0 {
        conn.wake_sender();
    }
    !failed && conn.out.is_empty()
}

/// A connection without streams on its way to the stream which takes it.
pub struct Parked {
    transport: Moving,
    conn: Box<Conn>,
    demux: Demux,
    output: Vec<u8>,
}

enum Moving {
    Here(Transport),
    Away(Detached),
    /// Still on its way to the server.
    Connecting(DetachedConnecting),
}

impl Parked {
    /// The lease of the connection, which the lists give its count back.
    pub fn lease(&mut self) -> Option<&mut Lease> {
        self.conn.server.as_mut().and_then(|s| s.lease.as_mut())
    }
}

/// A new connection to a server of the backend `proxy` (`h2_init`).
fn traced(conn: &mut Conn, shared: &Arc<Shared>, proxy: usize) {
    conn.tracing = Some(h2t::Tracing {
        shared: shared.clone(),
        session: 0,
        proxy,
        listener: 0,
    });
    conn.trace(&h2t::NEW_CONNECTION, None);
}

/// A connection which is being made, and can be shared already: C puts HTTP/2
/// on it before it is connected. Dropped without [`Pending::established`], it
/// never comes to be.
pub struct Pending {
    server: Option<(Rc<Server>, Link)>,
}

impl Pending {
    pub fn new(shared: &Arc<Shared>, lease: Lease, max_reuse: i32) -> Pending {
        let config = Config::backend(shared);
        let place = lease.place;
        let mut state = State::new(&config, max_reuse, place, Some(lease));
        state.connecting = Some(Arc::default());
        let mut conn = Conn::new(config);
        conn.server = Some(Box::new(state));
        traced(&mut conn, shared, place.backend);
        let link: Link = Rc::new(RefCell::new(conn));
        Pending {
            server: Some((Server::h2(shared, link.clone()), link)),
        }
    }

    pub fn server(&self) -> Option<&Rc<Server>> {
        self.server.as_ref().map(|(server, _)| server)
    }

    /// Starts HTTP/2 on the connection, `learn` adding what is known of it
    /// now.
    pub fn established(
        mut self,
        transport: Transport,
        learn: impl FnOnce(&mut Lease),
    ) -> Option<Rc<Server>> {
        let (server, link) = self.server.take()?;
        let connecting = {
            let mut conn = link.borrow_mut();
            let conn = &mut *conn;
            let state = conn.server.as_mut()?;
            if let Some(lease) = &mut state.lease {
                learn(lease);
            }
            let connecting = state.connecting.take();
            greet(conn);
            connecting
        };
        if let Some(connecting) = connecting {
            connecting.notify_waiters();
        }
        launch(
            &server,
            &link,
            transport,
            Demux::new(Vec::new()),
            Vec::new(),
        );
        Some(server)
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let Some((server, link)) = self.server.take() else {
            return;
        };
        server.unlist();
        let connecting = {
            let mut conn = link.borrow_mut();
            conn.phase = Phase::Failed;
            conn.server.as_mut().and_then(|state| {
                state.closed = true;
                state.closing = true;
                state.connecting.take()
            })
        };
        if let Some(connecting) = connecting {
            connecting.notify_waiters();
        }
    }
}

/// The preface is ours to send, and the server's SETTINGS are awaited.
fn greet(conn: &mut Conn) {
    conn.preface_seen = true;
    conn.phase = Phase::Settings;
    let mut first = PREFACE.to_vec();
    first.extend_from_slice(&conn.config.settings());
    conn.out.splice(0..0, first);
    conn.count(h2::OPEN_CONNECTIONS);
    conn.count(h2::CONNECTIONS);
}

/// What comes between a connection which is made and HTTP/2 on it, told of
/// one which cannot be made; `None` if there is nothing to go on with.
pub type Setup = Box<
    dyn FnOnce(
        Result<Transport, hap_net::ErrorCode>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Transport>>>>,
>;

/// HTTP/2 over a TCP connection which is still being made. As in C requests are
/// written at once, and a server which cannot be reached fails them as one
/// which closes does; no `timeout connect` runs. `first` goes out ahead of the
/// preface.
pub fn start_connecting(
    shared: &Arc<Shared>,
    lease: Lease,
    max_reuse: i32,
    connecting: Connecting,
    first: Vec<u8>,
    setup: Option<Setup>,
) -> Rc<Server> {
    let config = Config::backend(shared);
    let place = lease.place;
    let mut state = State::new(&config, max_reuse, place, Some(lease));
    state.unconnected = true;
    let mut conn = Conn::new(config);
    conn.server = Some(Box::new(state));
    traced(&mut conn, shared, place.backend);
    greet(&mut conn);
    conn.out.splice(0..0, first);
    let link: Link = Rc::new(RefCell::new(conn));
    let server = Server::h2(shared, link.clone());
    flush_counts(shared, &link);
    spawn_local(connect(server.clone(), link, connecting, setup));
    server
}

async fn connect(server: Rc<Server>, link: Link, mut connecting: Connecting, setup: Option<Setup>) {
    let wake = link.borrow().wake.clone();
    let write_limit = link
        .borrow()
        .server
        .as_ref()
        .and_then(|s| millis(server.shared().proxies[s.place.backend].timeouts.server));
    // Since when no stream has waited for what cannot go out yet.
    let mut stalled: Option<Instant> = None;
    let transport = loop {
        let (unwanted, mut parked) = {
            let mut conn = link.borrow_mut();
            (unwanted(&conn), take_parked(&mut conn))
        };
        if unwanted {
            break None;
        }
        let deadline = left_alone(&link, &mut stalled, write_limit);
        let event = tokio::select! {
            biased;
            claimed = claimed(&mut parked) => Connect::Claimed(claimed),
            result = connecting.ready() => Connect::Done(result.map_err(|why| why.code())),
            () = wake.notified() => Connect::Woken,
            () = expired(deadline) => Connect::TimedOut,
        };
        if let Some(state) = link.borrow_mut().server.as_mut() {
            // A stream of the thread has taken the connection back: what was
            // listened with is stale.
            if std::mem::take(&mut state.reclaimed) {
                parked = None;
                if matches!(event, Connect::Claimed(_)) {
                    continue;
                }
            }
            // Put back what was not answered; a stream may have had it wait
            // anew in the meantime.
            if !matches!(event, Connect::Claimed(_))
                && let Some(parked) = parked.take()
            {
                state.parked = Some(parked);
            }
        }
        match event {
            // What is still to be done here cannot go to another thread: the
            // connection, which no stream has, is given up and whoever asked
            // makes its own.
            Connect::Claimed(Some(_)) if setup.is_some() => break None,
            Connect::Claimed(Some(claim)) => {
                return hand_over(
                    &server,
                    &link,
                    Moving::Connecting(connecting.detach()),
                    claim,
                );
            }
            // Purged or cleared.
            Connect::Claimed(None) => break None,
            Connect::Done(established) => {
                break Some(established.map(|()| connecting.into_transport()));
            }
            Connect::Woken => {}
            Connect::TimedOut => break None,
        }
    };
    if let Some(Err(why)) = &transport
        && let Some(state) = link.borrow_mut().server.as_mut()
    {
        state.failure = Some(*why);
    }
    let transport = match (transport, setup) {
        (Some(made), Some(setup)) => {
            let mut setting = setup(made);
            loop {
                if unwanted(&link.borrow()) {
                    break None;
                }
                let deadline = left_alone(&link, &mut stalled, write_limit);
                tokio::select! {
                    biased;
                    done = &mut setting => break done,
                    () = wake.notified() => {}
                    () = expired(deadline) => break None,
                }
            }
        }
        (made, _) => made.and_then(Result::ok),
    };
    let Some(mut transport) = transport else {
        server.unlist();
        {
            let mut conn = link.borrow_mut();
            conn.phase = Phase::Failed;
            // One which was given up has no error to tell of.
            if conn.attached != 0 {
                conn.note(event::SND_ERR);
                conn.note(event::TRUNCATED_RCV_ERR);
            }
            conn.counts[h2::OPEN_CONNECTIONS] -= 1;
            if let Some(state) = conn.server.as_mut() {
                state.closed = true;
                state.closing = true;
                state.settled.notify_waiters();
            }
            conn.abort_streams(true);
        }
        // A stream which left while it was being made has had it wait for
        // the next one.
        forget(&server, &link, &mut None);
        flush_counts(server.shared(), &link);
        return;
    };
    if let Some(state) = link.borrow_mut().server.as_mut() {
        state.unconnected = false;
        if let Some(lease) = &mut state.lease {
            lease.probe = Some(transport.probe());
        }
    }
    launch(
        &server,
        &link,
        transport,
        Demux::new(Vec::new()),
        Vec::new(),
    );
}

/// By when a connection still being made is given up: without a stream, what
/// waits to be written has `timeout server` to go (`h2c_update_timeout`).
fn left_alone(
    link: &Link,
    since: &mut Option<Instant>,
    limit: Option<Duration>,
) -> Option<Instant> {
    if link.borrow().attached == 0 {
        since.get_or_insert_with(Instant::now).checked_add(limit?)
    } else {
        *since = None;
        None
    }
}

async fn expired(deadline: Option<Instant>) {
    match deadline {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Whether nobody is left for whom a connection is still being made.
fn unwanted(conn: &Conn) -> bool {
    conn.attached == 0 && conn.server.as_ref().is_none_or(|s| s.closing)
}

enum Connect {
    Claimed(Option<Claim>),
    Done(Result<(), hap_net::ErrorCode>),
    Woken,
    TimedOut,
}

/// What the task is to listen for while the connection waits.
fn take_parked(conn: &mut Conn) -> Option<Waiting> {
    let state = conn.server.as_mut()?;
    let parked = state.parked.take();
    // One which is there is newer than any taking back.
    state.reclaimed &= parked.is_none();
    parked
}

/// The claim of the connection, while it waits for its next stream.
async fn claimed(parked: &mut Option<Waiting>) -> Option<Claim> {
    match parked {
        Some((receiver, _)) => receiver.await.ok(),
        None => std::future::pending().await,
    }
}

/// Gives a waiting connection to the stream of another thread which asked for
/// it. One still connecting goes as readily as any (`h2_takeover`).
fn hand_over(server: &Server, link: &Link, transport: Moving, claim: Claim) {
    crate::server::mux::unparked(server.id);
    let config = link.borrow().config;
    let mut conn = std::mem::replace(&mut *link.borrow_mut(), Conn::new(config));
    if let Some(state) = conn.server.as_mut() {
        state.parked = None;
    }
    let parked = Parked {
        transport,
        conn: Box::new(conn),
        demux: Demux::new(Vec::new()),
        output: Vec::new(),
    };
    // Nobody waits any more: the connection goes with the reply.
    let _ = claim
        .reply
        .send(Handed::Multiplexed(Box::new(mux::Parked::H2(parked))));
}

/// Keeps what the system said of the connection (`conn_set_errno`).
fn note_error(link: &Link, error: &std::io::Error) {
    if let Some(state) = link.borrow_mut().server.as_mut()
        && let Some(errno) = error.raw_os_error()
    {
        state.failure = Some(hap_net::ErrorCode::from_errno(errno));
    }
}

/// HTTP/2 on the connection of a health check. With `lease` it is one of the
/// server's, which others may use after the check (`check-reuse-pool`);
/// without one it serves the check alone.
pub fn start_check(
    shared: &Arc<Shared>,
    transport: Transport,
    place: Place,
    lease: Option<Lease>,
) -> Rc<Server> {
    let config = Config::backend(shared);
    let mut conn = Conn::new(config);
    let max_reuse = lease.as_ref().map_or(-1, |_| {
        shared.proxies[place.backend].servers[place.server]
            .settings
            .max_reuse
    });
    conn.server = Some(Box::new(State::new(&config, max_reuse, place, lease)));
    traced(&mut conn, shared, place.backend);
    greet(&mut conn);
    spawn(shared, transport, conn, Demux::new(Vec::new()), Vec::new())
}

/// Makes a connection which a frontend had into one to a server, which waits
/// for the first request among the idle ones ([`crate::rhttp`]). One which
/// is not wanted there is told so and closed. What the peer was told as to a
/// client stays: the streams it may have at once and their buffers.
#[allow(clippy::too_many_arguments)]
pub fn reversed(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    transport: Transport,
    mut conn: Conn,
    demux: Demux,
    output: Vec<u8>,
    lease: Lease,
    max_reuse: i32,
) {
    let frontend = conn.config;
    conn.config = Config {
        streams: frontend.streams,
        rx_buffers: frontend.rx_buffers,
        ..Config::backend(shared)
    };
    // Our stream ids start over.
    conn.max_id = 0;
    let place = lease.place;
    let mut state = State::new(&conn.config, max_reuse, place, Some(lease));
    state.accepted = true;
    conn.server = Some(Box::new(state));
    conn.count(h2::OPEN_CONNECTIONS);
    conn.count(h2::CONNECTIONS);
    let link: Link = Rc::new(RefCell::new(conn));
    let server = Server::h2(shared, link.clone());
    // It has not been used yet: `detached()` parks it or closes it.
    server.detached(thread);
    {
        let mut conn = link.borrow_mut();
        if conn.server.as_ref().is_none_or(|s| s.closing) {
            conn.fail(ErrorCode::InternalError);
        }
    }
    launch(&server, &link, transport, demux, output);
}

/// Takes up a connection which was waiting; `None` if it cannot be.
pub fn resume(shared: &Arc<Shared>, parked: Parked) -> Option<Rc<Server>> {
    let Parked {
        transport,
        conn,
        demux,
        output,
    } = parked;
    let transport = match transport {
        Moving::Here(transport) => transport,
        Moving::Away(detached) => detached.attach().ok()?,
        Moving::Connecting(detached) => {
            let connecting = detached.attach().ok()?;
            let link: Link = Rc::new(RefCell::new(*conn));
            let server = Server::h2(shared, link.clone());
            flush_counts(shared, &link);
            // One with a setup to come is not handed over.
            spawn_local(connect(server.clone(), link, connecting, None));
            return Some(server);
        }
    };
    Some(spawn(shared, transport, *conn, demux, output))
}

fn launch(
    server: &Rc<Server>,
    link: &Link,
    mut transport: Transport,
    demux: Demux,
    output: Vec<u8>,
) {
    // Unsent data is not waited for with more.
    let _ = transport.more_flag();
    flush_counts(server.shared(), link);
    spawn_local(run(server.clone(), link.clone(), transport, demux, output));
}

fn spawn(
    shared: &Arc<Shared>,
    transport: Transport,
    conn: Conn,
    demux: Demux,
    output: Vec<u8>,
) -> Rc<Server> {
    let link: Link = Rc::new(RefCell::new(conn));
    let server = Server::h2(shared, link.clone());
    launch(&server, &link, transport, demux, output);
    server
}

/// Adds what the connection has counted to its backend's statistics.
pub(super) fn flush_counts(shared: &Shared, link: &Link) {
    let (counts, backend) = {
        let mut conn = link.borrow_mut();
        // Looked at before it is taken out: most turns have counted nothing.
        if conn.counts == [0; H2_COUNTERS] {
            return;
        }
        let counts = std::mem::take(&mut conn.counts);
        let backend = conn.server.as_ref().map(|s| s.place.backend);
        (counts, backend)
    };
    let Some(backend) = backend else {
        return;
    };
    let mut counters = shared.states[backend].back.lock();
    for (total, n) in counters.h2.iter_mut().zip(counts) {
        // A gauge goes below zero after `clear counters`, as C's does.
        *total = total.wrapping_add_signed(n);
    }
}

enum Event {
    Read(usize),
    Wrote(usize),
    /// The other tasks of the thread had their turn since the last read.
    Turn,
    Woken,
    /// What waited for more input leaves now.
    Flush,
    Claimed(Option<Claim>),
    TimedOut,
}

async fn run(
    server: Rc<Server>,
    link: Link,
    transport: Transport,
    mut demux: Demux,
    mut output: Vec<u8>,
) {
    let shared = server.shared().clone();
    let config = link.borrow().config;
    let Some(place) = link.borrow().server.as_ref().map(|s| s.place) else {
        return;
    };
    let write_limit = millis(shared.proxies[place.backend].timeouts.server);
    let server_line = &shared.proxies[place.backend].servers[place.server];
    link.borrow_mut().ping.interval = Ping::new(server_line.settings.idle_ping).interval;
    let parsing = Parsing::server(&shared, place);
    let wake = link.borrow().wake.clone();
    let plain = !transport.is_tls();
    let descriptor = transport.as_raw_fd();
    let (mut reader, writer) = split(transport);
    let mut writer = Writer(Rc::new(RefCell::new(writer)));
    // What TLS has of its own to wait for is the task's.
    if plain {
        *server.direct.borrow_mut() = Rc::downgrade(&writer.0);
    }
    let limit = config.bufsize + hap_http::h2::FRAME_HEADER_SIZE + 1;
    let mut written = 0;
    let mut aborted = false;
    // Since when what is left to write has not moved, with no stream to wait
    // for it.
    let mut stalled: Option<Instant> = None;
    // The claim of who took the connection over, to be answered.
    let mut claim: Option<Claim> = None;
    // By when the peer of a connection without streams is asked, or given up
    // (`idle-ping`), and whether something happened that sets this anew.
    let mut ping_at: Option<Instant> = None;
    let mut active = true;
    let mut reads = ReadTurn::default();
    // The last read took all there was room for: more of it is likely there.
    let mut more = false;
    let _listed = crate::cli::muxes::list(descriptor, &link);
    loop {
        let mut events = Events::default();
        // A stream's write has failed: as one of the task's own.
        let mut failed = false;
        let (mut parked, closed) = {
            let mut conn = link.borrow_mut();
            let conn = &mut *conn;
            let closed = conn.server.as_ref().is_none_or(|s| s.closed);
            conn.discard_output();
            let running = conn.phase < Phase::Error;
            demux.run(conn, &parsing, closed, &mut events);
            conn.held_up = demux.held_up;
            reads.looked_at(demux.in_progress());
            if closed && running && demux.exhausted {
                conn.note_end(demux.in_progress());
            }
            if conn.phase == Phase::Error {
                conn.goaway();
                conn.phase = Phase::Failed;
            }
            // The server's close counts once what it sent before has been gone
            // through (`H2_CF_END_REACHED`).
            conn.goaway_failed |= closed && demux.exhausted && conn.err_pending;
            let ended = closed && demux.exhausted || conn.goaway_failed && !demux.held_up;
            if !aborted && (ended || conn.phase == Phase::Failed) {
                aborted = true;
                conn.abort_streams(conn.phase == Phase::Failed);
            }
            if (conn.phase != Phase::Settings || aborted)
                && let Some(state) = conn.server.as_ref()
                && state.awaited
            {
                state.settled.notify_waiters();
            }
            conn.discard_output();
            if written == output.len() && !conn.out.is_empty() {
                output = std::mem::take(&mut conn.out);
                written = 0;
                conn.writing = output.len();
            } else if output.len() - written <= DEFERRED && !conn.out.is_empty() {
                // What was queued while the window updates below waited goes
                // with them: nothing else asks for it once they have left.
                output.append(&mut conn.out);
                conn.writing = output.len() - written;
            }
            let parked = take_parked(conn);
            if let Some(state) = conn.server.as_mut() {
                failed = std::mem::take(&mut state.write_failed);
            }
            (parked, closed)
        };
        flush_counts(&shared, &link);
        let room = read_room(config.bufsize, demux.buffer.len());
        let reading = !closed && !reads.spent && room != 0 && link.borrow().phase < Phase::Error;
        // While there is more to read, a few window updates wait for what
        // follows them, so that they leave in one write (C: h2_io_cb).
        let defer = (reading || reads.spent)
            && more
            && !failed
            && output.len() - written <= DEFERRED
            && link.borrow().attached != 0;
        // What the socket takes at once is written here: the loop goes round
        // again only for what waits, or for frames which waited for room.
        if !failed && !defer && written < output.len() && !demux.held_up {
            match write_now(&mut writer, &output[written..]).await {
                Some(Ok(n)) if n > 0 => {
                    active = true;
                    wrote(&link, n, &mut output, &mut written);
                    stalled = None;
                    // And what was queued behind more than a few of them.
                    if output.is_empty() && !link.borrow().out.is_empty() {
                        continue;
                    }
                }
                Some(result) => {
                    failed = true;
                    if let Err(error) = result {
                        note_error(&link, &error);
                    }
                }
                None => {}
            }
        }
        let (done, attached) = {
            let conn = link.borrow();
            let closing = conn.server.as_ref().is_none_or(|s| s.closing);
            let gone = closed && demux.exhausted
                || conn.goaway_failed && !demux.held_up
                || conn.phase == Phase::Failed;
            // A server which has said goodbye is left once nothing of ours
            // waits for it.
            let done =
                conn.attached == 0 && (closing || gone || conn.done_for() && conn.pending() == 0);
            (done, conn.attached)
        };
        if done {
            forget(&server, &link, &mut parked);
            break;
        }
        let writing = written < output.len();
        {
            let mut conn = link.borrow_mut();
            let ping = &mut conn.ping;
            let changed = std::mem::take(&mut ping.stale) | std::mem::take(&mut active);
            if ping.interval.is_none() || attached != 0 {
                ping.disarm();
                ping_at = None;
            } else if changed {
                ping.disarm();
                ping_at = if writing {
                    None
                } else {
                    ping.arm(None, None, shared.closing(place.backend))
                };
            }
        }
        if attached == 0 && writing {
            stalled.get_or_insert_with(Instant::now);
        } else {
            stalled = None;
        }
        demux
            .buffer
            .reserve(limit.saturating_sub(demux.buffer.len()));
        let mut limited = (&mut reader).take(room as u64);
        let deadline = stalled.zip(write_limit).map(|(since, limit)| since + limit);
        let deadline = deadline.into_iter().chain(ping_at).min();
        {
            let mut conn = link.borrow_mut();
            conn.in_frame = demux.in_progress();
            conn.unread = demux.buffer.len();
            conn.expires = deadline;
        }
        let event = tokio::select! {
            biased;
            () = std::future::ready(()), if failed => Event::Wrote(0),
            claimed = claimed(&mut parked) => Event::Claimed(claimed),
            wrote = writer.write(&output[written..]), if writing && !defer => {
                Event::Wrote(wrote.unwrap_or_else(|error| {
                    note_error(&link, &error);
                    0
                }))
            }
            () = wake.notified() => Event::Woken,
            () = yield_now(), if events.yielded && !reads.spent => Event::Woken,
            () = next_turn(), if reads.spent => Event::Turn,
            read = limited.read_buf(&mut demux.buffer), if reading => {
                if let Err(error) = &read {
                    let mut conn = link.borrow_mut();
                    conn.broken = true;
                    drop(conn);
                    note_error(&link, error);
                }
                Event::Read(read.unwrap_or(0))
            }
            // Nothing to read after all.
            () = std::future::ready(()), if defer && writing && !reads.spent => Event::Flush,
            () = expired(deadline) => Event::TimedOut,
        };
        // A stream of the thread has taken the connection back: what was
        // listened with is stale.
        let reclaimed = link
            .borrow_mut()
            .server
            .as_mut()
            .is_some_and(|s| std::mem::take(&mut s.reclaimed));
        if reclaimed {
            parked = None;
            if matches!(event, Event::Claimed(_)) {
                // Who took it back has woken the task as well, which would be
                // one more round for nothing.
                tokio::select! {
                    biased;
                    () = wake.notified() => {}
                    () = std::future::ready(()) => {}
                }
                continue;
            }
        }
        // Put back what was not answered.
        let claimed = matches!(event, Event::Claimed(_));
        if !claimed
            && let Some(parked) = parked.take()
            && let Some(state) = link.borrow_mut().server.as_mut()
        {
            state.parked.get_or_insert(parked);
        }
        match event {
            Event::Read(0) => {
                let mut conn = link.borrow_mut();
                if let Some(state) = conn.server.as_mut() {
                    state.closed = true;
                }
                let idle = conn.attached == 0;
                drop(conn);
                if idle {
                    server.unlist();
                }
                forget(&server, &link, &mut parked);
            }
            Event::Flush => more = false,
            Event::Read(n) => {
                more = n == room;
                active = true;
                reads.read(n, room, config.bufsize);
            }
            Event::Turn => reads = ReadTurn::default(),
            Event::Woken => {}
            Event::Wrote(0) => {
                // Reading goes on to the end or an error of the socket: what
                // the server sent before it closed is still to come.
                let mut conn = link.borrow_mut();
                conn.err_pending = true;
                conn.out.clear();
                conn.writing = 0;
                output.clear();
                written = 0;
                conn.wake_sender();
                let idle = conn.attached == 0;
                drop(conn);
                if idle {
                    server.unlist();
                }
                forget(&server, &link, &mut parked);
            }
            Event::Wrote(n) => {
                active = true;
                wrote(&link, n, &mut output, &mut written);
                stalled = None;
            }
            // Purged or cleared.
            Event::Claimed(None) => break,
            Event::Claimed(Some(asked)) => {
                let conn = link.borrow();
                // One which has failed is no use to anyone.
                if !conn.done_for() {
                    claim = Some(asked);
                }
                break;
            }
            Event::TimedOut => {
                if !ping_at.is_some_and(crate::runtime::timer::is_over) {
                    break;
                }
                let mut conn = link.borrow_mut();
                // A stream which has said nothing yet keeps the connection.
                if conn.attached != 0 {
                    ping_at = None;
                    continue;
                }
                match conn.ping.expired() {
                    Expiry::Ping => {
                        if conn.phase < Phase::Error && conn.phase >= Phase::Settings {
                            conn.send_ping();
                        }
                        ping_at = conn.ping.interval.map(|i| Instant::now() + i);
                    }
                    // One GOAWAY and the end.
                    Expiry::Unanswered => {
                        conn.error = ErrorCode::NoError;
                        conn.last_sid = Some(conn.max_id);
                        conn.goaway();
                        break;
                    }
                    Expiry::Other => break,
                }
            }
        }
    }
    if claim.is_none() {
        finish(&server, &link, &mut reader, &mut writer, &output[written..]).await;
    }
    *server.direct.borrow_mut() = std::rc::Weak::new();
    // The streams borrow it within a call, and the list has no hold on it.
    let writer = Rc::into_inner(writer.0).expect("the task alone keeps the sending side");
    let mut transport = reader.unsplit(writer.into_inner());
    let Some(claim) = claim else {
        let reset = link
            .borrow()
            .server
            .as_ref()
            .is_some_and(|s| !s.closed && !s.accepted);
        if reset {
            transport.set_linger_risk(true);
        }
        return;
    };
    crate::server::mux::unparked(server.id);
    // Those which wait here are done with: the state goes to the taker.
    let mut conn = std::mem::replace(&mut *link.borrow_mut(), Conn::new(config));
    if let Some(state) = conn.server.as_mut() {
        state.parked = None;
    }
    let here = conn.server.as_ref().map(|s| s.thread);
    let transport = if Some(claim.thread) == here {
        Moving::Here(transport)
    } else {
        Moving::Away(transport.detach())
    };
    let parked = Parked {
        transport,
        conn: Box::new(conn),
        demux,
        output: output.split_off(written),
    };
    // Nobody waits any more: the connection goes with the reply.
    let _ = claim
        .reply
        .send(Handed::Multiplexed(Box::new(mux::Parked::H2(parked))));
}

/// One try to write, which does not wait; `None` if the socket takes nothing
/// now.
async fn write_now<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Option<std::io::Result<usize>> {
    tokio::select! {
        biased;
        result = writer.write(data) => Some(result),
        () = std::future::ready(()) => None,
    }
}

/// `n` bytes of `output` have gone: the streams which wait for room are told.
fn wrote(link: &Link, n: usize, output: &mut Vec<u8>, written: &mut usize) {
    let mut conn = link.borrow_mut();
    *written += n;
    conn.writing = output.len() - *written;
    if *written == output.len() {
        retire(output);
        *written = 0;
    }
    conn.wake_sender();
}

/// Takes the name of a parked connection off the lists.
fn forget(
    server: &Server,
    link: &Link,
    parked: &mut Option<(tokio::sync::oneshot::Receiver<Claim>, u64)>,
) {
    crate::server::mux::unparked(server.id);
    let (parked, name) = match link.borrow_mut().server.as_mut() {
        Some(state) => (
            parked.take().or_else(|| state.parked.take()),
            state.name.take(),
        ),
        None => (parked.take(), None),
    };
    if let Some(id) = name.or(parked.map(|(_, id)| id)) {
        let place = link.borrow().server.as_ref().map(|s| s.place);
        if let Some(place) = place {
            crate::server::idle::unpark(server.shared(), place, id);
        }
    }
}

/// The last frames, without insisting, and the counts of the connection.
async fn finish<R, W>(server: &Server, link: &Link, reader: &mut R, writer: &mut W, rest: &[u8])
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    server.unlist();
    let mut none = None;
    forget(server, link, &mut none);
    let mut last = rest.to_vec();
    {
        let mut conn = link.borrow_mut();
        last.append(&mut conn.out);
        conn.counts[h2::OPEN_CONNECTIONS] -= 1;
        if let Some(state) = conn.server.as_mut() {
            state.closing = true;
            state.settled.notify_waiters();
        }
    }
    flush_counts(server.shared(), link);
    if !last.is_empty() {
        let _ = timeout(Duration::from_millis(100), writer.write_all(&last)).await;
    }
    // What has arrived is taken, so that the end is not one more reset than
    // it has to be. One poll: a timeout of nothing waits for the next tick of
    // the timer, and the source port is held until then.
    let mut scratch = [0; 4096];
    tokio::select! {
        biased;
        _ = reader.read(&mut scratch) => {}
        () = std::future::ready(()) => {}
    }
}
