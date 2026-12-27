//! One connection with a peer, made or accepted: the handshake, then messages
//! both ways.
//! C: peers.c: peer_io_handler(), peer_session_init(), init_connected_peer()

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hap_core::freq::tick;
use hap_core::number::strtol;
use hap_net::{ConnectOptions, Transport, connect};
use hap_stick::Later;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use super::teach::{Output, Stop, Teaching};
use super::wire::{self, Framed};
use super::{AppState, LearnState, Peer, Section, SessionRef, flag, learn};
use crate::log::receive::Stream;
use crate::runtime::Shared;
use crate::server;

/// The timeouts C gives its frontend of peers.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// And how often a connection is tried again.
const RETRIES: u32 = 3;
/// `PEER_HEARTBEAT_TIMEOUT`
pub(super) const HEARTBEAT: u32 = 3000;

/// How a session ends.
enum End {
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
struct Input {
    buffer: Vec<u8>,
    /// `tune.bufsize`
    room: usize,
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
            let mut more = pin!(self.read_once(reader));
            let read = poll_fn(|context| match more.as_mut().poll(context) {
                Poll::Ready(read) => Poll::Ready(read),
                Poll::Pending => Poll::Ready(false),
            });
            if !read.await {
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
/// unread input is reset. What still comes is read and dropped until the peer
/// closes too, as the stream of C does, and no longer than it is waited for.
async fn close(transport: &mut Transport) {
    let drain = async {
        let _ = transport.shutdown().await;
        let mut unread = [0; 4096];
        while matches!(transport.read(&mut unread).await, Ok(1..)) {}
    };
    let _ = timeout(IDLE_TIMEOUT, drain).await;
}

/// The handshake of a peer which has connected to us: which of the peers it
/// is and the minor version it speaks, or the status it is refused with.
async fn hello(
    section: &Section,
    transport: &mut Transport,
    input: &mut Input,
) -> Result<Result<(usize, u32), i32>, bool> {
    let line = input.line(transport).await?;
    let Some(text) = line.strip_prefix(b"HAProxyS ") else {
        return Ok(Err(wire::BAD_PROTOCOL));
    };
    let minor = match version(text) {
        Some((major, minor))
            if u64::from(major) == wire::MAJOR && u64::from(minor) <= wire::MINOR =>
        {
            minor
        }
        _ => return Ok(Err(wire::BAD_VERSION)),
    };
    if input.line(transport).await? != section.local_name {
        return Ok(Err(wire::BAD_HOST));
    }
    let line = input.line(transport).await?;
    let Some(space) = line.iter().position(|&c| c == b' ') else {
        return Ok(Err(wire::BAD_PROTOCOL));
    };
    let name = &line[..space];
    Ok(section
        .peers
        .iter()
        .position(|p| p.name == name)
        .map(|at| (at, minor))
        .ok_or(wire::BAD_PEER))
}

/// Serves a connection which a peer has made.
pub(crate) async fn accepted(
    shared: Arc<Shared>,
    section: Arc<Section>,
    mut transport: Transport,
    tls: bool,
) {
    let _stream = Stream::new(&shared);
    let mut input = Input::new(shared.global.tune.bufsize as usize);
    let found = match hello(&section, &mut transport, &mut input).await {
        Ok(found) => found,
        // A timeout ends the stream at once, and so does a failed read.
        Err(true) => return,
        Err(false) if input.broken => return,
        Err(false) => {
            close(&mut transport).await;
            return;
        }
    };
    let (at, minor) = match found {
        Ok(found) => found,
        Err(status) => {
            say(&mut transport, &status_line(status)).await;
            close(&mut transport).await;
            return;
        }
    };
    let notify = Arc::new(Notify::new());
    let id = section.next_id();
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
        let peer = &mut state.peers[at];
        if peer.session.is_some() && section.peers[at].local {
            false
        } else {
            if peer.session.is_some() {
                // The other end would do the same at once, and so on.
                peer.reconnect = tick::add(now, 50 + super::sync::random() % 2000);
                section.shut_down(peer);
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
        close(&mut transport).await;
        return;
    }
    if !say(&mut transport, &status_line(wire::SUCCESS)).await {
        end(&section, at, id);
        return;
    }
    {
        let now = crate::stick::now(shared.clock);
        let mut state = section.state.lock();
        let peer = &mut state.peers[at];
        if !is_current(peer, id) {
            return;
        }
        peer.status = wire::SUCCESS;
        peer.last_handshake = now;
        connected(&section, at, peer, now);
    }
    messages(&shared, &section, at, id, &notify, transport, input).await;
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
    // One which is replaced meanwhile still connects and says hello: C has
    // written it into the buffer of the stream, which outlives its applet.
    let Some(mut transport) = open(&shared, &section, at, id).await else {
        end(&section, at, id);
        return;
    };
    transport.set_linger_risk(false);
    let mut input = Input::new(shared.global.tune.bufsize as usize);
    // The hello is under way before anything is asked.
    let greeted = tokio::select! {
        biased;
        greeted = greet(&shared, &section, at, id, &mut transport, &mut input) => greeted,
        () = gone(&notify, &current) => return,
    };
    if !greeted {
        end(&section, at, id);
        return;
    }
    messages(&shared, &section, at, id, &notify, transport, input).await;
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
                let mut prepared = client.connect(name.as_deref());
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
    let Ok(line) = input.line(transport).await else {
        return false;
    };
    // `atoi()`
    let status = strtol(&line, 10).0 as i32;
    let now = crate::stick::now(shared.clock);
    let mut state = section.state.lock();
    let peer = &mut state.peers[at];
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
    connected(section, at, peer, now);
    true
}

fn is_current(peer: &Peer, id: u64) -> bool {
    peer.session.as_ref().is_some_and(|s| s.id == id)
}

/// Ends the session `id`, unless it has been.
fn end(section: &Section, at: usize, id: u64) {
    let mut state = section.state.lock();
    let peer = &mut state.peers[at];
    if is_current(peer, id) {
        section.deinit(peer);
    }
}

/// The handshake is over (`init_connected_peer`).
fn connected(section: &Section, at: usize, peer: &mut Peer, now: u32) {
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
    }
    peer.flags |= flag::WAIT_SYNC_ACK;
    peer.app_state = AppState::Starting;
}

/// What one turn over the session has come to.
enum Turn {
    /// Nothing more to do before something happens.
    Wait,
    /// There is more to do.
    Again,
    End(End),
    /// Nothing is read or written until the section's task has seen to the
    /// peer.
    Held,
}

/// How many entries may wait for their place while a lesson is written: a peer
/// which asks for a new one with every turn would have them wait for ever.
const MOST_WAITING: usize = 1 << 16;

/// Gives the entries learnt their places among the updates.
fn place(section: &Section, waiting: &mut Vec<Later>) {
    if !waiting.is_empty() {
        for entry in waiting.drain(..) {
            entry.place();
        }
        // Other peers may be taught them.
        section.wake.notify_one();
    }
}

/// Takes the messages received and writes what there is to write. What has been
/// learnt takes its place among the updates only afterwards, and a lesson which
/// is written over several turns does not get it: C's task which places the
/// entries does not run between them unless the lesson has to wait for the
/// peer.
/// C: stick_table.c: stktable_add_pend_updates()
fn turn(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    input: &mut Input,
    out: &mut Output,
    later: &mut Vec<Later>,
) -> Turn {
    let outcome = exchange(shared, section, at, id, input, out, later);
    let teaching = matches!(outcome, Turn::Wait | Turn::Again)
        && is_teaching(&section.state.lock().peers[at]);
    if !teaching || later.len() >= MOST_WAITING {
        place(section, later);
    }
    outcome
}

/// A lesson is on its way.
fn is_teaching(peer: &Peer) -> bool {
    peer.flags & (flag::TEACH_PROCESS | flag::TEACH_FINISHED) == flag::TEACH_PROCESS
}

fn exchange(
    shared: &Shared,
    section: &Section,
    at: usize,
    id: u64,
    input: &mut Input,
    out: &mut Output,
    later: &mut Vec<Later>,
) -> Turn {
    let now = crate::stick::now(shared.clock);
    let config = &section.peers[at];
    let mut state = section.state.lock();
    let flags = state.flags;
    let peer = &mut state.peers[at];
    if !is_current(peer, id) {
        return Turn::End(End::Close);
    }
    if let Some(session) = &mut peer.session {
        session.turns = session.turns.wrapping_add(1);
    }
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        return Turn::Held;
    }
    if peer.learn_state == LearnState::Assigned && config.local {
        peer.learn_state = LearnState::Processing;
    }
    let mut taken = 0;
    let mut used = 0;
    let mut outcome = Turn::Wait;
    while taken < section.max_updates {
        match wire::next_message(&input.buffer[used..], input.room) {
            Framed::Partial => break,
            Framed::BadLength => return Turn::End(End::Protocol),
            Framed::TooLong => return Turn::End(End::TooLong),
            Framed::Message {
                class,
                kind,
                body,
                total,
            } => {
                let body = &input.buffer[used + body.0..used + body.1];
                used += total;
                taken += 1;
                match class {
                    wire::CONTROL => match kind {
                        wire::RESYNC_REQUEST => learn::resync_requested(peer),
                        wire::RESYNC_FINISHED | wire::RESYNC_PARTIAL => {
                            if learn::lesson_over(peer, kind == wire::RESYNC_PARTIAL) {
                                section.wake.notify_one();
                            }
                        }
                        wire::RESYNC_CONFIRM => {
                            if shared.stopping() {
                                peer.flags |= flag::LOCAL_TEACH_COMPLETE;
                                return Turn::End(End::Close);
                            }
                            learn::lesson_confirmed(peer);
                        }
                        wire::HEARTBEAT => {
                            peer.reconnect = tick::add(now, 5000);
                            peer.rx_heartbeats += 1;
                        }
                        _ => {}
                    },
                    wire::STICKTABLE => {
                        if learn::table_message(section, peer, kind, body, now, later).is_err() {
                            return Turn::End(End::Protocol);
                        }
                    }
                    wire::RESERVED => return Turn::End(End::Protocol),
                    _ => {}
                }
                peer.flags |= flag::ALIVE;
                if peer.flags & flag::WAIT_SYNC_ACK != 0 {
                    break;
                }
            }
        }
    }
    input.buffer.drain(..used);
    if taken != 0 {
        section.wake.notify_one();
    }
    if taken >= section.max_updates {
        outcome = Turn::Again;
    }
    if peer.flags & flag::WAIT_SYNC_ACK != 0 {
        return outcome;
    }
    if peer.flags & flag::HEARTBEAT != 0 {
        if out
            .put(&wire::control(wire::CONTROL, wire::HEARTBEAT))
            .is_err()
        {
            return outcome;
        }
        peer.flags &= !flag::HEARTBEAT;
        peer.tx_heartbeats += 1;
    }
    let mut teaching = Teaching {
        section,
        config,
        peer,
        out,
        now,
    };
    match teaching.messages(flags, section.old_processes) {
        Ok(()) | Err(Stop::Full) => outcome,
        Err(Stop::Turn) => Turn::Again,
        Err(Stop::TooLong) => Turn::End(End::Close),
    }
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
                    match timeout(Duration::ZERO, input.read(&mut reader)).await {
                        Ok(true) => heard = Instant::now(),
                        Ok(false) if input.broken => break End::Broken,
                        Ok(false) => closed = true,
                        Err(_) => {}
                    }
                }
                if !out.bytes.is_empty() {
                    // as much as goes without waiting
                    match timeout(Duration::ZERO, writer.write(&out.bytes)).await {
                        Ok(Ok(n @ 1..)) => {
                            out.bytes.drain(..n);
                            written = Instant::now();
                            let _ = timeout(Duration::ZERO, writer.flush()).await;
                        }
                        // The peer does not take it.
                        Err(_) => place(section, &mut later),
                        Ok(_) => {}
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
                match timeout(Duration::ZERO, writer.write(&out.bytes)).await {
                    Ok(Ok(n @ 1..)) => {
                        out.bytes.drain(..n);
                        written = Instant::now();
                        let _ = timeout(Duration::ZERO, writer.flush()).await;
                        continue;
                    }
                    Err(_) => place(section, &mut later),
                    Ok(_) => break End::Close,
                }
            }
        }
        let space = input.space();
        tokio::select! {
            more = input.read(&mut reader), if !closed && space > 0 => {
                if more {
                    heard = Instant::now();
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
    };
    place(section, &mut later);
    let message = match ending {
        End::Close | End::Expired | End::Broken => None,
        End::Protocol => Some(wire::PROTOCOL_ERROR),
        End::TooLong => Some(wire::SIZE_LIMIT),
    };
    {
        let mut state = section.state.lock();
        let peer = &mut state.peers[at];
        if is_current(peer, id) {
            if matches!(ending, End::Protocol) {
                peer.protocol_errors += 1;
            }
            section.deinit(peer);
        }
    }
    // While something does not go out, the write timeout of the stream runs
    // on, whatever else ends the session.
    let limit = if out.bytes.is_empty() {
        Instant::now() + 2 * IDLE_TIMEOUT
    } else {
        written + IDLE_TIMEOUT
    };
    let last = async {
        if let Some(kind) = message {
            out.bytes
                .extend_from_slice(&wire::control(wire::ERROR, kind));
            let said = async {
                writer.write_all(&out.bytes).await?;
                writer.shutdown().await
            };
            let _ = timeout(IDLE_TIMEOUT, said).await;
        }
        if !matches!(ending, End::Expired | End::Broken) {
            close(&mut reader.unsplit(writer)).await;
        }
    };
    let _ = timeout_at(limit, last).await;
}
