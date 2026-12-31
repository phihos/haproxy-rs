//! One connection with a peer, made or accepted: the handshake, then messages
//! both ways.
//! C: peers.c: peer_io_handler(), peer_session_init(), init_connected_peer()

use std::future::poll_fn;
use std::os::fd::AsRawFd;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

use hap_core::freq::tick;
use hap_core::number::strtol;
use hap_net::{ConnectOptions, Transport, connect};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::yield_now;
use crate::runtime::timer::{sleep, sleep_until, timeout};
use tokio::time::Instant;

use super::teach::Output;
use super::turn::{Turn, place, turn};
use super::wire;
use super::{AppState, Peer, Section, SessionRef, flag};
use crate::Owner;
use crate::log::receive::Stream;
use crate::runtime::{Shared, at_once};
use crate::server;
use crate::stream::registry::{Entry, Internal, Listing, Role};
use crate::trace::peers::{Applet, Of, St, event};

/// The timeouts C gives its frontend of peers.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// And how often a connection is tried again.
const RETRIES: u32 = 3;
/// `PEER_HEARTBEAT_TIMEOUT`
pub(super) const HEARTBEAT: u32 = 3000;

/// How a session ends.
pub(super) enum End {
    /// Closed without a word.
    Close,
    /// Also without waiting for the peer to close: a timeout of the stream
    /// has run out.
    Expired,
    /// The same, after a read which has failed: what was taken stays taken.
    Broken,
    /// With an error message of the protocol.
    Protocol,
    TooLong,
}

/// What has been received and not been taken.
pub(super) struct Input {
    pub(super) buffer: Vec<u8>,
    /// `tune.bufsize`
    pub(super) room: usize,
    /// Reading has failed, as when what came is no TLS or a fatal alert. C
    /// closes such a connection at once: one whose peer goes on sending is
    /// reset, not waited for.
    broken: bool,
}

impl Input {
    fn new(room: usize) -> Input {
        Input {
            buffer: Vec::new(),
            room,
            broken: false,
        }
    }

    /// The bytes it takes more: a buffer and the head of one message.
    fn space(&self) -> usize {
        (self.room + 2 + wire::MAX_LENGTH_BYTES).saturating_sub(self.buffer.len())
    }

    /// Waits for something to read and takes all that is there, as far as
    /// there is room: C reads up to a buffer before the messages are taken,
    /// and what has arrived together is learnt together. False at the end of
    /// the stream.
    async fn read(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> bool {
        if !self.read_once(reader).await {
            return false;
        }
        // An end found now is found again by the next call.
        while !self.broken && self.space() > 0 {
            if at_once(self.read_once(reader)).await != Some(true) {
                break;
            }
        }
        true
    }

    async fn read_once(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> bool {
        if self.broken {
            return false;
        }
        let space = self.space();
        self.buffer.reserve(space.min(4096));
        let read = reader.take(space as u64).read_buf(&mut self.buffer).await;
        // An end without the close of TLS leaves nothing to wait for either.
        self.broken = read.is_err();
        matches!(read, Ok(1..))
    }

    /// The next line, without its end. `Err` if there will be none, true if
    /// time ran out.
    async fn line(&mut self, reader: &mut Transport) -> Result<Vec<u8>, bool> {
        loop {
            let seen = &self.buffer[..self.buffer.len().min(self.room)];
            if let Some(end) = seen.iter().position(|&c| c == b'\n') {
                let mut line = self.buffer[..end].to_vec();
                self.buffer.drain(..=end);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                // C strings.
                if let Some(nul) = line.iter().position(|&c| c == 0) {
                    line.truncate(nul);
                }
                return Ok(line);
            }
            if seen.len() >= self.room {
                return Err(false);
            }
            match timeout(IDLE_TIMEOUT, self.read(reader)).await {
                Ok(true) => {}
                Ok(false) => return Err(false),
                Err(_) => return Err(true),
            }
        }
    }
}

async fn say(transport: &mut Transport, text: &[u8]) -> bool {
    let written = async {
        transport.write_all(text).await?;
        transport.flush().await
    };
    matches!(timeout(IDLE_TIMEOUT, written).await, Ok(Ok(())))
}

fn status_line(status: i32) -> Vec<u8> {
    format!("{status}\n").into_bytes()
}

/// `peer_get_version()`
fn version(text: &[u8]) -> Option<(u32, u32)> {
    fn number(text: &[u8]) -> (u32, usize) {
        let digits = text.iter().take_while(|c| c.is_ascii_digit()).count();
        let value = text[..digits].iter().fold(0u32, |n, &c| {
            n.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
        });
        (value, digits)
    }
    let (major, used) = number(text);
    let rest = text.get(used..)?.strip_prefix(b".")?;
    let (minor, end) = number(rest);
    (used > 0 && end > 0 && end == rest.len()).then_some((major, minor))
}

/// Ends the connection so that what was said arrives: a socket closed with
/// unread input is reset. The stream of C shuts its side, takes what the peer
/// sends next, a buffer at most, and is gone: what is left or comes later is
/// refused.
async fn close(transport: &mut Transport, room: usize) {
    let _ = timeout(IDLE_TIMEOUT, async {
        let _ = transport.shutdown().await;
        hear(transport, room).await;
    })
    .await;
}

/// As [`close`], but what the peer sends is read and dropped until it closes.
async fn drain(transport: &mut Transport) {
    let _ = timeout(IDLE_TIMEOUT, async {
        let _ = transport.shutdown().await;
        let mut unread = [0; 4096];
        while matches!(transport.read(&mut unread).await, Ok(1..)) {}
    })
    .await;
}

/// Waits for the peer to send or close, and takes what it has sent, up to
/// `room` bytes. True if it has sent something.
async fn hear(transport: &mut Transport, room: usize) -> bool {
    let mut unread = vec![0; room];
    matches!(transport.read(&mut unread).await, Ok(1..))
}

/// The handshake of a peer which has connected to us: which of the peers it
/// is and the minor version it speaks, or the status it is refused with.
async fn hello(
    section: &Section,
    of: Of<'_>,
    transport: &mut Transport,
    input: &mut Input,
) -> Result<Result<(usize, u32), i32>, bool> {
    // What is wrong with a line, said before the status is sent.
    let failed = |status: i32, at, message| {
        let applet = of.applet.map(|a| Applet {
            state: St::Exit,
            st1: status as u32,
            ..a
        });
        let events = event::IO | event::RX | event::PROTO_ERR;
        Of { applet, ..of }.error(events, at, message);
        Ok(Err(status))
    };
    of.run_starts();
    of.state(event::IO, "src/peers.c:3164", "get version line");
    of.line_asked();
    let line = input.line(transport).await?;
    of.line_taken();
    let Some(text) = line.strip_prefix(b"HAProxyS ") else {
        let message = "protocol error: invalid version line";
        return failed(wire::BAD_PROTOCOL, "src/peers.c:2979", message);
    };
    let minor = match version(text) {
        Some((major, minor))
            if u64::from(major) == wire::MAJOR && u64::from(minor) <= wire::MINOR =>
        {
            minor
        }
        _ => {
            let message = "protocol error: invalid version";
            return failed(wire::BAD_VERSION, "src/peers.c:2986", message);
        }
    };
    of.data(event::IO, "src/peers.c:2990", "version line received");
    of.state(event::IO, "src/peers.c:3180", "get host line");
    of.line_asked();
    let line = input.line(transport).await?;
    of.line_taken();
    if line != section.local_name {
        let message = "protocol error: wrong host";
        return failed(wire::BAD_HOST, "src/peers.c:3014", message);
    }
    of.data(event::IO, "src/peers.c:3018", "host line received");
    of.state(event::IO, "src/peers.c:3192", "get peer line");
    of.line_asked();
    let line = input.line(transport).await?;
    of.line_taken();
    let Some(space) = line.iter().position(|&c| c == b' ') else {
        let message = "protocol error: invalid peer line";
        return failed(wire::BAD_PROTOCOL, "src/peers.c:3047", message);
    };
    let name = &line[..space];
    let Some(at) = section.peers.iter().position(|p| p.name == name) else {
        let message = "protocol error: unknown peer";
        return failed(wire::BAD_PEER, "src/peers.c:3062", message);
    };
    {
        let state = section.state.lock();
        let found = Of::peer(of.shared, section, at, &state.peers[at], state.flags);
        let asking = of.applet.map(|a| Applet {
            state: St::GetPeer,
            st1: minor,
            ..a
        });
        Of {
            applet: asking,
            ..found
        }
        .data(event::IO, "src/peers.c:3067", "peer line received");
    }
    Ok(Ok((at, minor)))
}

/// Serves a connection which a peer has made.
pub(crate) async fn accepted(
    shared: Arc<Shared>,
    section: Arc<Section>,
    transport: Transport,
    tls: bool,
) {
    let _stream = Stream::new(&shared);
    let listed = list(&shared, &section, None, Some(&transport));
    serve(&shared, &section, &listed.entry, transport, tls).await;
}

/// Lists the stream C has for a connection with a peer: the one it has made,
/// or ours to the peer at `to`.
fn list(
    shared: &Shared,
    section: &Arc<Section>,
    to: Option<usize>,
    transport: Option<&Transport>,
) -> Listing {
    let socket = shared.listeners.iter().position(|listener| {
        matches!(listener.owner, Owner::Peers { section: at, .. }
            if Arc::ptr_eq(&shared.peers.sections[at], section))
    });
    let internal = Internal {
        role: if to.is_some() {
            Role::PeerOut
        } else {
            Role::PeerIn
        },
        // C names it after the local peer.
        frontend: section.peers[section.local].name.clone(),
        frontend_id: u32::MAX,
        mode: "peers",
        listener: None,
        server: to.map(|at| (section.peers[at].name.clone(), 0)),
        timeout: 5000,
        proxy: None,
    };
    let inet = |end: std::io::Result<hap_net::Peer>| end.ok().and_then(|end| end.inet());
    let accepted = transport.filter(|_| to.is_none());
    shared.streams.add_internal(
        internal,
        match to {
            Some(_) => 0,
            None => shared.logs.requests.load(Ordering::Relaxed).wrapping_sub(1),
        },
        accepted.and_then(|t| inet(t.peer_address())),
        accepted.and_then(|t| inet(t.destination_address())),
        socket.filter(|_| to.is_none()),
        accepted.map(AsRawFd::as_raw_fd),
    )
}

async fn serve(
    shared: &Arc<Shared>,
    section: &Arc<Section>,
    entry: &Entry,
    mut transport: Transport,
    tls: bool,
) {
    let shared = shared.clone();
    let section = section.clone();
    let mut input = Input::new(shared.global.tune.bufsize as usize);
    let id = section.next_id();
    let new = Of::connection(&shared, &section, Applet::new(id, true, St::GetVersion));
    let found = match hello(&section, new, &mut transport, &mut input).await {
        Ok(found) => found,
        // A timeout ends the stream at once, and so does a failed read.
        Err(true) => return,
        Err(false) if input.broken => return,
        Err(false) => {
            let gone = new.on(id, true, St::End);
            gone.error(
                event::IO | event::RX_ERR,
                "src/peers.c:1295",
                "failed to receive data (channel closed or full)",
            );
            terminated(gone);
            gone.run_ends();
            // The line was not taken, and the stream of C then takes all that
            // comes until the peer closes.
            drain(&mut transport).await;
            return;
        }
    };
    let (at, minor) = match found {
        Ok(found) => found,
        Err(status) => {
            let of = new.on(id, true, St::Exit);
            of.state(
                event::IO | event::ERR,
                "src/peers.c:3432",
                "send status error message",
            );
            of.proto(
                event::IO | event::TX | event::PROTO_ERR,
                "src/peers.c:1388",
                "send status error message",
            );
            of.sent();
            let gone = new.on(id, true, St::End);
            terminated(gone);
            gone.run_ends();
            say(&mut transport, &status_line(status)).await;
            close(&mut transport, input.room).await;
            return;
        }
    };
    let notify = Arc::new(Notify::new());
    let shown = |address: std::io::Result<hap_net::Peer>| {
        address
            .ok()
            .and_then(|a| a.inet())
            .map(|a| format!("{}:{}", a.ip(), a.port()))
    };
    let addresses = shown(transport.peer_address()).zip(shown(transport.local_address()));
    let taken = {
        let now = crate::stick::now(shared.clock);
        let mut state = section.state.lock();
        let flags = state.flags;
        let peer = &mut state.peers[at];
        // What the handshake says is kept by the applet until it is over.
        let mut asking = Applet::new(id, true, St::GetPeer);
        asking.st1 = minor;
        if peer.session.is_some() && section.peers[at].local {
            let exit = Applet {
                state: St::Exit,
                st1: wire::TRY_AGAIN as u32,
                ..asking
            };
            Of::peer(&shared, &section, at, peer, flags)
                .with(exit)
                .state(
                    event::IO | event::END,
                    "src/peers.c:3206",
                    "local connection, retry",
                );
            Of::peer(&shared, &section, at, peer, flags)
                .with(exit)
                .state(
                    event::IO | event::ERR,
                    "src/peers.c:3432",
                    "send status error message",
                );
            let of = new.on(id, true, St::Exit);
            of.proto(
                event::IO | event::TX | event::PROTO_ERR,
                "src/peers.c:1388",
                "send status error message",
            );
            of.sent();
            let gone = Applet {
                state: St::End,
                ..exit
            };
            Of::peer(&shared, &section, at, peer, flags)
                .with(gone)
                .state(
                    event::IO | event::END,
                    "src/peers.c:3464",
                    "Terminate peer session",
                );
            Of::peer(&shared, &section, at, peer, flags)
                .with(gone)
                .run_ends();
            false
        } else {
            if peer.session.is_some() {
                Of::peer(&shared, &section, at, peer, flags)
                    .with(asking)
                    .state(
                        event::IO | event::END,
                        "src/peers.c:3210",
                        "release old session",
                    );
                // The other end would do the same at once, and so on.
                peer.reconnect = tick::add(now, 50 + super::sync::random() % 2000);
                section.shut_down(&shared, at, peer, flags);
                peer.heartbeat = 0;
                peer.collisions += 1;
            }
            if minor == 0 {
                peer.flags |= flag::DOWNGRADE;
            } else {
                peer.flags &= !flag::DOWNGRADE;
            }
            peer.flags |= flag::ALIVE;
            peer.session = Some(SessionRef {
                id,
                notify: notify.clone(),
                accepted: true,
                connected: false,
                started: true,
                ended: false,
                stream_state: "EST",
                turns: 0,
                addresses,
                tls,
            });
            section
                .counts
                .active
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            true
        }
    };
    if !taken {
        say(&mut transport, &status_line(wire::TRY_AGAIN)).await;
        close(&mut transport, input.room).await;
        return;
    }
    // C is connected as soon as the status is in its buffer: the section's
    // task sees nothing between the two.
    let sending = Applet::new(id, true, St::SendSuccess);
    {
        let now = crate::stick::now(shared.clock);
        let mut state = section.state.lock();
        let flags = state.flags;
        let peer = &mut state.peers[at];
        if !is_current(peer, id) {
            return;
        }
        let of = Of::peer(&shared, &section, at, peer, flags).with(sending);
        of.state(event::IO, "src/peers.c:3250", "send success");
        of.proto(
            event::IO | event::TX | event::SUCCESS,
            "src/peers.c:1371",
            "send status success message",
        );
        of.sent();
        peer.status = wire::SUCCESS;
        peer.last_handshake = now;
        connected(&shared, &section, at, peer, flags, sending, now);
        let of = Of::peer(&shared, &section, at, peer, flags);
        of.state(
            event::IO,
            "src/peers.c:3267",
            "connected, now wait for messages",
        );
        waits(of);
        of.run_ends();
    }
    if !say(&mut transport, &status_line(wire::SUCCESS)).await {
        end_now(&shared, &section, at, id, true, Left::Silent);
        return;
    }
    tokio::select! {
        () = messages(&shared, &section, at, id, &notify, transport, input) => {}
        // `shutdown session`
        _ = entry.kill.told() => end_now(&shared, &section, at, id, true, Left::Terminated),
    }
}

/// What a stream which connects holds of the process (`jobs`).
struct Connecting<'a>(&'a Shared);

impl<'a> Connecting<'a> {
    fn new(shared: &'a Shared) -> Self {
        shared
            .peers
            .counts
            .connecting
            .fetch_add(1, Ordering::Relaxed);
        shared.jobs.fetch_add(1, Ordering::AcqRel);
        Connecting(shared)
    }
}

impl Drop for Connecting<'_> {
    fn drop(&mut self) {
        self.0.jobs.fetch_sub(1, Ordering::AcqRel);
        self.0
            .peers
            .counts
            .connecting
            .fetch_sub(1, Ordering::Relaxed);
        self.0.released.notify_waiters();
    }
}

/// Connects to the peer at `at` for the session `id`.
pub(super) async fn outgoing(
    shared: Arc<Shared>,
    section: Arc<Section>,
    at: usize,
    id: u64,
    notify: Arc<Notify>,
) {
    // What C connects with is a stream, and counts as a connection made.
    let _stream = Stream::new(&shared);
    shared.totals.lock().connections += 1;
    let current = || is_current(&section.state.lock().peers[at], id);
    // C writes its hello into the buffer of a stream which has yet to
    // connect: a connect which fails leaves this status, one worth retrying.
    {
        let mut state = section.state.lock();
        let flags = state.flags;
        let peer = &mut state.peers[at];
        let current = is_current(peer, id);
        if let Some(session) = &mut peer.session
            && session.id == id
        {
            session.started = true;
        }
        let of = Of::peer(&shared, &section, at, peer, flags).on(id, false, St::Connect);
        of.devel(
            event::NEW,
            "peer_session_init",
            "src/peers.c:1178",
            "entering",
        );
        of.devel(
            event::NEW,
            "peer_session_init",
            "src/peers.c:1200",
            "leaving",
        );
        of.run_starts();
        // Another has taken its place before it has run.
        if !current {
            of.state(
                event::IO | event::END,
                "src/peers.c:3276",
                "release old session",
            );
            let gone = of.on(id, false, St::End);
            terminated(gone);
            gone.run_ends();
            drop(state);
            // Its stream goes, and nothing else of what counts it.
            section.counts.outgoing.fetch_sub(1, Ordering::Relaxed);
            release(&shared, &section, at, id, false, Left::Terminated);
            return;
        }
        of.state(event::IO, "src/peers.c:3282", "send hello message");
        of.proto(
            event::IO | event::TX | event::HELLO,
            "src/peers.c:1358",
            "send hello message",
        );
        of.sent();
        if peer.status == wire::CONNECTING {
            peer.status = wire::CONNECTED;
        }
        let of = Of::peer(&shared, &section, at, peer, flags).on(id, false, St::GetStatus);
        of.state(event::IO, "src/peers.c:3306", "get status");
        of.line_asked();
        of.line_taken();
        of.run_ends();
    }
    // One which is replaced meanwhile still connects and says hello: C has
    // written it into the buffer of the stream, which outlives its applet.
    // `hard-stop-after` does not cut this short either.
    let connecting = Connecting::new(&shared);
    let listed = list(&shared, &section, Some(at), None);
    let opened = open(&shared, &section, at, id).await;
    drop(connecting);
    let Some(mut transport) = opened else {
        end_now(&shared, &section, at, id, false, Left::Silent);
        return;
    };
    listed.entry.doing.lock().server_fd = Some(transport.as_raw_fd());
    transport.set_linger_risk(false);
    let mut input = Input::new(shared.global.tune.bufsize as usize);
    // The hello is under way before anything is asked.
    let greeted = tokio::select! {
        biased;
        greeted = greet(&shared, &section, at, id, &mut transport, &mut input) => greeted,
        () = gone(&notify, &current) => {
            if shared.logs.trace.on(crate::trace::peers::SOURCE) {
                requeue().await;
            }
            // As once it speaks the protocol: it is reset.
            transport.set_linger_risk(true);
            end(&shared, &section, at, id, false, Left::Terminated);
            if shared.logs.trace.on(crate::trace::peers::SOURCE) {
                yield_now().await;
                yield_now().await;
            }
            release(&shared, &section, at, id, false, Left::Terminated);
            return;
        }
    };
    if !greeted {
        let left = match input.broken {
            true => Left::Silent,
            false => Left::Terminated,
        };
        end_now(&shared, &section, at, id, false, left);
        return;
    }
    tokio::select! {
        () = messages(&shared, &section, at, id, &notify, transport, input) => {}
        _ = listed.entry.kill.told() => end_now(&shared, &section, at, id, false, Left::Terminated),
    }
}

/// The turns the section's task and the session it assigns take before the one
/// which was replaced is gone.
const REPLACED_GOES_AFTER: usize = 4;

/// Goes behind the tasks which have been woken. `yield_now()` would also let
/// those go first which they wake.
async fn requeue() {
    let mut polled = false;
    poll_fn(|context| {
        if std::mem::replace(&mut polled, true) {
            return Poll::Ready(());
        }
        context.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Returns once the session has been ended from outside.
async fn gone(notify: &Notify, current: &impl Fn() -> bool) {
    while current() {
        notify.notified().await;
    }
}

async fn open(shared: &Shared, section: &Section, at: usize, id: u64) -> Option<Transport> {
    let config = &section.peers[at];
    let options = ConnectOptions {
        max_fd: shared.max_fd,
        // The hello goes with the acknowledgement of the peer's answer to the connection
        // (`option tcp-smart-connect`, which `peers_setup_frontend` sets).
        delay_ack: true,
        ..config.options.clone()
    };
    if config.no_address {
        return None;
    }
    for retries in (0..=RETRIES).rev() {
        let connecting = match connect(&config.address, config.port, &options) {
            Ok(connecting) => connecting,
            Err(error) => {
                // C names it after the local peer.
                let local = &section.peers[section.local].name;
                drop(server::connect::say(shared, local, error));
                // As for a ring's server: at once, or not at all.
                if error.stream_error() == hap_net::StreamError::Internal {
                    break;
                }
                continue;
            }
        };
        let connecting = async {
            let mut transport = connecting.established().await.ok()?;
            if let Some((client, name)) = &config.tls {
                let permit = shared.tls.connections.take()?;
                let mut prepared =
                    client.connect(crate::runtime::current_thread().index, name.as_deref());
                prepared.offer();
                let mut transcript = hap_net::Transcript::default();
                let done = transport
                    .connect_tls(
                        prepared.config.clone(),
                        prepared.name.clone(),
                        &mut transcript,
                    )
                    .await;
                if done.is_err() {
                    prepared.failed();
                    return None;
                }
                transport.set_tls_guard(Box::new(permit));
            }
            Some(transport)
        };
        match timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(Some(transport)) => return Some(transport),
            // The next one follows at once after a timeout.
            Ok(None) if retries > 0 => {
                show_state(section, at, id, "TAR");
                sleep(CONNECT_TIMEOUT).await;
                show_state(section, at, id, "CON");
            }
            _ => {}
        }
    }
    None
}

/// Notes what `show peers` says of the stream which connects.
fn show_state(section: &Section, at: usize, id: u64, what: &'static str) {
    let mut state = section.state.lock();
    if let Some(session) = &mut state.peers[at].session
        && session.id == id
    {
        session.stream_state = what;
    }
}

/// Says hello and takes the answer. False if the session is over.
async fn greet(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    transport: &mut Transport,
    input: &mut Input,
) -> bool {
    let minor = {
        let state = section.state.lock();
        if state.peers[at].flags & flag::DOWNGRADE != 0 {
            0
        } else {
            wire::MINOR
        }
    };
    let mut text = format!("HAProxyS {}.{minor}\n", wire::MAJOR).into_bytes();
    text.extend_from_slice(&section.peers[at].name);
    text.push(b'\n');
    text.extend_from_slice(&section.local_name);
    text.extend_from_slice(format!(" {} 1\n", std::process::id()).as_bytes());
    if !say(transport, &text).await {
        return false;
    }
    {
        let mut state = section.state.lock();
        let peer = &mut state.peers[at];
        if !is_current(peer, id) {
            return false;
        }
        if let Some(session) = &mut peer.session {
            session.stream_state = "EST";
        }
    }
    let asking = Applet::new(id, false, St::GetStatus);
    let waiting = |state: &super::State| {
        let of = Of::peer(shared, section, at, &state.peers[at], state.flags).with(asking);
        of.run_starts();
        of.state(event::IO, "src/peers.c:3306", "get status");
        of.line_asked();
    };
    let Ok(line) = input.line(transport).await else {
        if !input.broken {
            let state = section.state.lock();
            waiting(&state);
            let of = Of::peer(shared, section, at, &state.peers[at], state.flags).with(asking);
            of.error(
                event::IO | event::RX_ERR,
                "src/peers.c:1295",
                "failed to receive data (channel closed or full)",
            );
        }
        return false;
    };
    // `atoi()`
    let status = strtol(&line, 10).0 as i32;
    let now = crate::stick::now(shared.clock);
    let mut state = section.state.lock();
    waiting(&state);
    let flags = state.flags;
    let peer = &mut state.peers[at];
    Of::peer(shared, section, at, peer, flags)
        .with(asking)
        .line_taken();
    if !is_current(peer, id) {
        return false;
    }
    peer.status = status;
    peer.last_handshake = now;
    section.wake.notify_one();
    if status != wire::SUCCESS {
        if status == wire::BAD_VERSION {
            peer.flags |= flag::DOWNGRADE;
        }
        return false;
    }
    connected(shared, section, at, peer, flags, asking, now);
    let of = Of::peer(shared, section, at, peer, flags);
    of.state(
        event::IO,
        "src/peers.c:3335",
        "connected, now wait for messages",
    );
    waits(of);
    of.run_ends();
    true
}

pub(super) fn is_current(peer: &Peer, id: u64) -> bool {
    peer.session.as_ref().is_some_and(|s| s.id == id)
}

/// Nothing is read before the section's task has seen to the peer.
fn waits(of: Of<'_>) {
    of.state(
        event::IO,
        "src/peers.c:3358",
        "peer is waiting for sync task",
    );
}

fn terminated(of: Of<'_>) {
    of.state(
        event::IO | event::END,
        "src/peers.c:3464",
        "Terminate peer session",
    );
}

/// What the applet sees of the end of its connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    /// The peer has closed: what was to come has not.
    Closed,
    /// It is the applet which ends the session.
    Terminated,
    /// A reset or a timeout: its stream is gone before it has run.
    Silent,
}

/// Ends the session `id` whose stream goes with it.
fn end_now(shared: &Shared, section: &Section, at: usize, id: u64, accepted: bool, left: Left) {
    end(shared, section, at, id, accepted, left);
    release(shared, section, at, id, accepted, left);
}

/// The applet of the session `id` has run for the last time. Its session
/// lasts until [`release`].
fn end(shared: &Shared, section: &Section, at: usize, id: u64, accepted: bool, left: Left) {
    let mut state = section.state.lock();
    let flags = state.flags;
    let peer = &mut state.peers[at];
    let current = is_current(peer, id);
    // A reset or a timeout leaves the applet where it was.
    let ran_on = match () {
        _ if left != Left::Silent => St::End,
        _ if peer.session.as_ref().is_some_and(|s| s.connected) => St::WaitMsg,
        _ => St::GetStatus,
    };
    let applet = Applet::new(id, accepted, ran_on);
    if left == Left::Closed && current {
        // The run which finds it has yet to say so.
        let before = Of::peer(shared, section, at, peer, flags).with(Applet {
            state: St::WaitMsg,
            ..applet
        });
        before.run_starts();
        before.devel(
            event::IO | event::RX,
            "peer_recv_msg",
            "src/peers.c:2607",
            "entering",
        );
        let of = Of::peer(shared, section, at, peer, flags).with(applet);
        of.error(
            event::IO | event::RX_ERR,
            "src/peers.c:2667",
            "error or message truncated",
        );
    }
    if left != Left::Silent {
        let of = Of::peer(shared, section, at, peer, flags).with(applet);
        // One which another has replaced runs for this alone.
        if !current {
            of.run_starts();
        }
        terminated(of);
        // `APPCTX_FL_EOS`
        of.with(Applet { fl: 0x20, ..applet }).run_ends();
    }
    // The lines of one which takes its place find it ended.
    if left != Left::Silent
        && current
        && let Some(session) = &mut peer.session
    {
        session.ended = true;
    }
}

/// The stream of the session `id` is gone, and with it the session unless it
/// has been ended (`peer_session_release()`).
fn release(shared: &Shared, section: &Section, at: usize, id: u64, accepted: bool, left: Left) {
    let mut state = section.state.lock();
    let flags = state.flags;
    let peer = &mut state.peers[at];
    let current = is_current(peer, id);
    let ran_on = match () {
        _ if left != Left::Silent => St::End,
        _ if peer.session.as_ref().is_some_and(|s| s.connected) => St::WaitMsg,
        _ => St::GetStatus,
    };
    let mut applet = Applet::new(id, accepted, ran_on);
    if current {
        section.deinit(shared, at, peer, flags);
    }
    // One whose stream is gone before it has run again has no flag.
    if left != Left::Silent {
        applet.fl = 0x20;
    }
    Of::peer(shared, section, at, peer, flags)
        .with(applet)
        .state(event::END, "src/peers.c:1238", "peer session released");
}

/// The handshake is over (`init_connected_peer`).
fn connected(
    shared: &Shared,
    section: &Section,
    at: usize,
    peer: &mut Peer,
    flags: u32,
    applet: Applet,
    now: u32,
) {
    let events = event::IO | event::NEW;
    Of::peer(shared, section, at, peer, flags)
        .with(applet)
        .devel(
            events,
            "init_connected_peer",
            "src/peers.c:3080",
            "entering",
        );
    let Some(session) = &mut peer.session else {
        return;
    };
    session.connected = true;
    let accepted = session.accepted;
    section
        .counts
        .connected
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    peer.heartbeat = tick::add(now, HEARTBEAT);
    for state in &mut peer.tables {
        (state.last_get, state.last_acked) = (0, 0);
        let local = section.tables[state.at].table.local_update();
        if (local.wrapping_sub(state.update) as i32) < 0 {
            state.update = local.wrapping_add(1 << 31);
        }
        state.teaching_origin = state.update;
        state.last_pushed = state.update;
        state.flags = 0;
    }
    section.wake.notify_one();
    peer.confirm = 0;
    peer.flags &= !flag::TEACH;
    // A process which connects to the one replacing it teaches it.
    if section.peers[at].local && !accepted {
        peer.flags |= flag::TEACH_PROCESS;
        Of::peer(shared, section, at, peer, flags)
            .with(applet)
            .state(
                event::NEW | event::RESYNC,
                "src/peers.c:3118",
                "peer elected to teach lesson to local peer",
            );
    }
    peer.flags |= flag::WAIT_SYNC_ACK;
    peer.app_state = AppState::Starting;
    Of::peer(shared, section, at, peer, flags)
        .with(applet)
        .state(event::NEW, "src/peers.c:3124", "peer session starting");
    Of::peer(shared, section, at, peer, flags)
        .with(applet)
        .devel(events, "init_connected_peer", "src/peers.c:3125", "leaving");
}

/// The lines of an error message which ends the session.
fn refused(shared: &Shared, section: &Section, at: usize, peer: &Peer, flags: u32, ending: &End) {
    let (state, state_at, proto_at, message) = match ending {
        End::Protocol => (
            St::ErrProto,
            "src/peers.c:3453",
            "src/peers.c:1598",
            ("send proto error message", "send protocol error message"),
        ),
        End::TooLong => (
            St::ErrSize,
            "src/peers.c:3441",
            "src/peers.c:1581",
            ("send error size message", "send error size limit message"),
        ),
        _ => return,
    };
    let mut of = Of::peer(shared, section, at, peer, flags);
    if let Some(applet) = &mut of.applet {
        applet.state = state;
    }
    of.state(event::IO | event::ERR, state_at, message.0);
    of.proto(
        event::IO | event::TX | event::PROTO_ERR,
        proto_at,
        message.1,
    );
    of.sent();
}

/// Speaks the protocol until the session is over.
async fn messages(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    notify: &Notify,
    transport: Transport,
    mut input: Input,
) {
    let (mut reader, mut writer) = tokio::io::split(transport);
    let mut out = Output {
        bytes: Vec::new(),
        room: input.room,
    };
    let mut heard = Instant::now();
    let mut written = Instant::now();
    let mut closed = false;
    let mut later = Vec::new();
    let accepted = section.state.lock().peers[at]
        .session
        .as_ref()
        .is_some_and(|s| s.id == id && s.accepted);
    let ending = loop {
        if out.bytes.is_empty() {
            written = Instant::now();
        }
        match turn(shared, section, at, id, &mut input, &mut out, &mut later) {
            Turn::End(end) => break end,
            Turn::Again => {
                yield_now().await;
                // C's stream fills the buffer up between the turns, so that
                // each has its full number of messages.
                if !closed && input.space() > 0 {
                    match at_once(input.read(&mut reader)).await {
                        Some(true) => heard = Instant::now(),
                        Some(false) if input.broken => break End::Broken,
                        Some(false) => closed = true,
                        None => {}
                    }
                }
                if !out.bytes.is_empty() {
                    // as much as goes without waiting
                    match at_once(writer.write(&out.bytes)).await {
                        Some(Ok(n @ 1..)) => {
                            out.bytes.drain(..n);
                            written = Instant::now();
                            let _ = at_once(writer.flush()).await;
                        }
                        // The peer does not take it.
                        None => place(section, &mut later),
                        Some(_) => {}
                    }
                    if written.elapsed() < IDLE_TIMEOUT {
                        continue;
                    }
                    break End::Close;
                }
                continue;
            }
            // What has arrived has been taken, and no more will come.
            Turn::Wait if closed && out.bytes.is_empty() => break End::Close,
            // The section's task has yet to take note of the session, also
            // of one which has sent all it will.
            Turn::Wait | Turn::Held => {}
        }
        // What is not written at once is waited for.
        if !later.is_empty() {
            if out.bytes.is_empty() {
                place(section, &mut later);
            } else {
                match at_once(writer.write(&out.bytes)).await {
                    Some(Ok(n @ 1..)) => {
                        out.bytes.drain(..n);
                        written = Instant::now();
                        let _ = at_once(writer.flush()).await;
                        yield_now().await;
                        continue;
                    }
                    None => place(section, &mut later),
                    Some(_) => break End::Close,
                }
            }
        }
        let space = input.space();
        // Half a buffer or more has gone one way: there may well be another.
        let mut bulk = false;
        tokio::select! {
            more = input.read(&mut reader), if !closed && space > 0 => {
                if more {
                    heard = Instant::now();
                    bulk = input.buffer.len() >= input.room / 2;
                } else if input.broken {
                    break End::Broken;
                } else {
                    closed = true;
                }
            }
            sent = writer.write(&out.bytes), if !out.bytes.is_empty() => {
                match sent {
                    Ok(n @ 1..) => {
                        out.bytes.drain(..n);
                        written = Instant::now();
                        bulk = n >= out.room / 2;
                        if out.bytes.is_empty()
                            && !matches!(timeout(IDLE_TIMEOUT, writer.flush()).await, Ok(Ok(())))
                        {
                            break End::Close;
                        }
                    }
                    _ => break End::Close,
                }
            }
            () = notify.notified() => {}
            () = sleep_until(heard + IDLE_TIMEOUT) => break End::Expired,
            () = sleep_until(written + IDLE_TIMEOUT), if !out.bytes.is_empty() => {
                break End::Expired;
            }
        }
        // C: a session does one buffer each time the scheduler comes to it. A
        // socket which takes and gives at once would hold the thread until
        // tokio's budget is spent, over a hundred buffers.
        if bulk {
            yield_now().await;
        }
    };
    place(section, &mut later);
    let message = match ending {
        End::Close | End::Expired | End::Broken => None,
        End::Protocol => Some(wire::PROTOCOL_ERROR),
        End::TooLong => Some(wire::SIZE_LIMIT),
    };
    let left = match ending {
        End::Close if closed => Left::Closed,
        End::Close | End::Protocol | End::TooLong => Left::Terminated,
        End::Expired | End::Broken => Left::Silent,
    };
    {
        let mut state = section.state.lock();
        let flags = state.flags;
        let peer = &mut state.peers[at];
        let current = is_current(peer, id);
        if current {
            if matches!(ending, End::Protocol) {
                peer.protocol_errors += 1;
            }
            refused(shared, section, at, peer, flags, &ending);
        }
    }
    // A connection to a peer which something else has ended is reset at once
    // (`SC_FL_NOLINGER` on the stream's server side), and its stream is gone.
    let replaced = !accepted && !is_current(&section.state.lock().peers[at], id);
    let ousted = !is_current(&section.state.lock().peers[at], id);
    // C: one which another has replaced runs after the section's task, which
    // the other has woken.
    if ousted && shared.logs.trace.on(crate::trace::peers::SOURCE) {
        requeue().await;
    }
    end(shared, section, at, id, accepted, left);
    // An applet which the peer has connected to is released with its stream,
    // which lasts until the peer has closed too or something wakes the
    // applet; one which has connected takes its stream with it.
    let lasts = left == Left::Terminated && accepted;
    // What has been asked of it before is seen to.
    let _ = at_once(notify.notified()).await;
    if !lasts {
        // C: the stream of one which another has replaced goes after what
        // that one has to say.
        if replaced && shared.logs.trace.on(crate::trace::peers::SOURCE) {
            yield_now().await;
        }
        release(shared, section, at, id, accepted, left);
    }
    if replaced {
        reader.unsplit(writer).set_linger_risk(true);
        return;
    }
    // While something does not go out, the write timeout of the stream runs
    // on, whatever else ends the session.
    let limit = if out.bytes.is_empty() {
        Instant::now() + 2 * IDLE_TIMEOUT
    } else {
        written + IDLE_TIMEOUT
    };
    let limit = sleep_until(limit);
    let mut limit = pin!(limit);
    let room = input.room;
    let mut transport = reader.unsplit(writer);
    let last = async {
        if let Some(kind) = message {
            out.bytes
                .extend_from_slice(&wire::control(wire::ERROR, kind));
            let said = async {
                transport.write_all(&out.bytes).await?;
                transport.shutdown().await
            };
            let _ = timeout(IDLE_TIMEOUT, said).await;
        }
        if matches!(ending, End::Expired | End::Broken) {
            return;
        }
        let _ = transport.shutdown().await;
        // What the peer does next wakes the stream.
        hear(&mut transport, room).await;
    };
    let woken = tokio::select! {
        () = last => false,
        () = notify.notified(), if lasts => true,
        () = &mut limit => false,
    };
    if lasts {
        // C: one which another has replaced is released once its stream has
        // run, by when the section's task has assigned the other.
        if !is_current(&section.state.lock().peers[at], id)
            && shared.logs.trace.on(crate::trace::peers::SOURCE)
        {
            for _ in 0..REPLACED_GOES_AFTER {
                yield_now().await;
            }
        }
        release(shared, section, at, id, accepted, left);
    }
    // The applet has been woken, and the stream goes on waiting for the peer.
    if woken {
        tokio::select! {
            () = close(&mut transport, input.room) => {}
            () = &mut limit => {}
        }
    }
}
