//! Bytes between a client and a server: two connections, what each has sent
//! and the other has not taken yet, the two half-closes and the timeouts.
//! C: stream.c: process_stream, stream_handle_timeouts; stconn.c: sc_abort,
//! sc_shutdown, sc_conn_eos
//!
//! A [`Pipe`] starts with the client alone, so that rules can look at what it
//! sends before there is a server. Everything that happens to the two
//! connections happens in [`Pipe::step`]; the caller looks at the result and
//! steps again.

use crate::h1::{Talk, small_ones_wait};
use crate::server::shutdown::Kill;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::task::yield_now;

use crate::runtime::timer::sleep_until;
use hap_net::{Pipe as KernelPipe, SpliceHandle, Transport};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::Instant;

use crate::splicing::{Splicing, Streamer, Taken, When};

/// One of the two connections, which is also the direction of what it sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    fn other(self) -> Side {
        match self {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        }
    }
}

/// The inactivity timeouts of one connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Timeouts {
    /// `timeout client` or `server`.
    pub idle: Option<Duration>,
    /// `timeout client-fin` or `server-fin`: once one direction is closed.
    pub fin: Option<Duration>,
    /// `option independent-streams`: what is sent does not count as activity
    /// of the connection.
    pub independent: bool,
}

/// How many empty buffers a thread keeps for the next who reads.
const KEPT: usize = 8;
/// One which has grown beyond this goes back to the system.
const LARGEST: usize = 1024 * 1024;

thread_local! {
    static SPARE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// What a connection has sent and the other has not taken. A buffer which
/// holds nothing has no room of its own: a tunnel which waits costs none.
/// C: channels give their buffers back to the pool (`stream_release_buffers`)
#[derive(Debug, Default)]
struct Buffer {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl Buffer {
    fn data(&self) -> &[u8] {
        &self.bytes[self.start..self.end]
    }

    fn len(&self) -> usize {
        self.end - self.start
    }

    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Gives the room to the next who reads, if nothing is held.
    fn release(&mut self) {
        if !self.is_empty() || self.bytes.capacity() == 0 {
            return;
        }
        self.start = 0;
        self.end = 0;
        let bytes = std::mem::take(&mut self.bytes);
        if bytes.capacity() <= LARGEST {
            let _ = SPARE.try_with(|spare| {
                let mut spare = spare.borrow_mut();
                if spare.len() < KEPT {
                    spare.push(bytes);
                }
            });
        }
    }

    /// Replaces `remove` bytes at `at` of what is held by `insert`.
    fn splice(&mut self, at: usize, remove: usize, insert: &[u8]) {
        // What has been taken must not stay in front of what is added: a peer
        // which reads slowly never lets the buffer run empty.
        if self.start > 0 {
            self.bytes.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let from = self.start + at.min(self.len());
        let to = (from + remove).min(self.end);
        let tail = self.bytes[to..self.end].to_vec();
        self.bytes.truncate(from);
        self.bytes.extend_from_slice(insert);
        self.bytes.extend_from_slice(&tail);
        self.end = self.bytes.len();
        self.release();
    }

    /// The free room, at most `limit` minus what is held.
    fn room(&mut self, limit: usize) -> &mut [u8] {
        let room = limit.saturating_sub(self.len());
        if self.bytes.capacity() == 0 && room > 0 {
            // It keeps its length, so that nothing is cleared again.
            self.bytes = SPARE
                .try_with(|s| s.borrow_mut().pop())
                .ok()
                .flatten()
                .unwrap_or_default();
        }
        if self.bytes.len() - self.end < room {
            self.bytes.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
            if self.bytes.len() - self.end < room {
                // Not to twice the size, which a buffer asked for a little less before would take.
                self.bytes.reserve_exact(self.end + room - self.bytes.len());
                self.bytes.resize(self.end + room, 0);
            }
        }
        &mut self.bytes[self.end..self.end + room]
    }

    fn filled(&mut self, n: usize) {
        self.end += n;
    }

    fn consume(&mut self, n: usize) {
        self.start += n;
        self.release();
    }

    fn clear(&mut self) {
        self.end = self.start;
        self.release();
    }
}

#[derive(Debug, Default)]
struct End {
    io: Option<Transport>,
    /// The connection once it is closed: the descriptor goes with the stream, behind the line of
    /// the log (`mux_pt_shut` only shuts, `stream_free` closes).
    done: Option<Transport>,
    received: Buffer,
    /// What it has sent and is in a pipe of the kernel, on its way to the
    /// other. Nothing more is read while there is some.
    spliced: Option<KernelPipe>,
    /// Writing a pipe to it has failed with nothing left to read from it: as
    /// in C, that shows only when there is more to send.
    unnoticed: bool,
    /// Its socket, where it can be spliced.
    handle: Option<SpliceHandle>,
    /// Under which condition what it sends is spliced.
    when: When,
    streamer: Streamer,
    /// How much of `received` a script has sent on already (`co_data`): it goes out although rules still
    /// look, and they see only what comes after it.
    forwarded: usize,
    /// All that has been read from it, and written to it.
    total: u64,
    written: u64,
    timeouts: Timeouts,
    /// The peer has closed its sending side.
    eos: bool,
    /// Nothing more is read, although the peer has not closed.
    aborted: bool,
    /// The sending side is to be closed once all is out.
    shut_wanted: bool,
    /// The sending side is closed.
    shut: bool,
    /// A filter still has something of what this side has sent.
    held_by_filter: bool,
    no_linger: bool,
    /// The connection is closed.
    closed: bool,
    /// The last time it was active.
    last_read: Option<Instant>,
    /// Since when it has not taken all there is to send.
    blocked: Option<Instant>,
}

impl End {
    fn ended(&self) -> bool {
        self.eos || self.aborted
    }

    /// Whether all it has sent has been passed on.
    fn all_gone(&self) -> bool {
        self.received.is_empty() && self.spliced.is_none()
    }

    fn discard(&mut self) {
        self.spliced = None;
        self.received.clear();
        self.forwarded = 0;
    }

    fn close(&mut self) {
        if let Some(mut io) = self.io.take() {
            if !self.no_linger && self.eos {
                // The peer has closed; C still says that the data is over.
                io.close_notify();
            } else if !self.no_linger {
                let _ = io.shutdown_write();
            }
            self.done = Some(io);
        }
        self.closed = true;
        self.shut = true;
        self.shut_wanted = false;
        self.aborted |= !self.eos;
    }
}

/// Which timeout ran out.
#[derive(Debug, Clone, Copy, Default)]
struct Expired {
    client_read: bool,
    client_write: bool,
    server_read: bool,
    server_write: bool,
}

#[derive(Debug)]
pub struct Pipe {
    client: End,
    server: End,
    /// A service answers the client in place of a server.
    served: bool,
    /// `tune.bufsize`
    bufsize: usize,
    /// What the rules which are still to run want free
    /// (`tune.maxrewrite`).
    reserve: usize,
    /// Rules still look at the request.
    request_held: bool,
    /// Rules still look at the response.
    response_held: bool,
    /// Filters decide what goes on of what the client and the server send.
    filtered: [bool; 2],
    /// Room for what a filter adds is kept free of what the sides send.
    reserved: [bool; 2],
    tunnel: Option<Duration>,
    /// Set once both connections are there and something may be spliced.
    splicing: Option<Arc<Splicing>>,
    /// Who ended it first, as the first letter of a termination state: `C`
    /// and `S` for the connection of the client or server failing, `c` and `s`
    /// for a timeout of theirs.
    cause: Option<u8>,
    /// The server closed its sending side before the client did.
    server_left_first: bool,
    talk: Talk,
    /// What had been read of both sides when the others last had a turn.
    turn_at: u64,
}

impl Pipe {
    /// Notes what has been read of both sides, which `show sess` shows of a tunnel. Called
    /// ahead of each wait.
    pub(crate) fn note_passed(&self, kill: &Kill) {
        kill.passed[0].store(self.client.total, Ordering::Relaxed);
        kill.passed[1].store(self.server.total, Ordering::Relaxed);
    }

    /// A pipe with a client only, which is held for the rules. `received` is
    /// what has been read from it already.
    pub fn new(
        client: Transport,
        received: &[u8],
        timeouts: Timeouts,
        bufsize: usize,
        reserve: usize,
    ) -> Pipe {
        let mut end = End {
            io: Some(client),
            timeouts,
            last_read: Some(Instant::now()),
            ..End::default()
        };
        let room = end.received.room(received.len());
        room.copy_from_slice(received);
        end.received.filled(received.len());
        end.total = received.len() as u64;
        Pipe {
            client: end,
            server: End::default(),
            served: false,
            bufsize,
            reserve: reserve.min(bufsize),
            request_held: true,
            response_held: false,
            filtered: [false; 2],
            reserved: [false; 2],
            tunnel: None,
            splicing: None,
            cause: None,
            server_left_first: false,
            talk: Talk::default(),
            turn_at: 0,
        }
    }

    fn end(&self, side: Side) -> &End {
        match side {
            Side::Client => &self.client,
            Side::Server => &self.server,
        }
    }

    fn end_mut(&mut self, side: Side) -> &mut End {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    fn ends(&mut self, side: Side) -> (&mut End, &mut End) {
        match side {
            Side::Client => (&mut self.client, &mut self.server),
            Side::Server => (&mut self.server, &mut self.client),
        }
    }

    /// What `side` has sent and is not forwarded yet.
    pub fn received(&self, side: Side) -> &[u8] {
        let end = self.end(side);
        &end.received.data()[end.forwarded..]
    }

    /// The bytes of `side` a script has sent on which are still here.
    pub fn output(&self, side: Side) -> usize {
        self.end(side).forwarded
    }

    /// What `side`'s buffer can still take (`c_room`).
    pub fn room(&self, side: Side) -> usize {
        self.bufsize.saturating_sub(self.end(side).received.len())
    }

    /// Whether `side`'s bytes can still be passed on: the other connection takes some.
    pub fn takes_from(&self, side: Side) -> bool {
        !self.end(side.other()).shut
    }

    /// Changes what `side` has sent and is not forwarded: `remove` bytes at `at` become `insert`.
    pub fn rewrite(&mut self, side: Side, at: usize, remove: usize, insert: &[u8]) {
        let end = self.end_mut(side);
        end.received.splice(end.forwarded + at, remove, insert);
    }

    /// Adds `data` to what goes out as if `side` had sent it and it had been forwarded.
    pub fn send(&mut self, side: Side, data: &[u8]) {
        let end = self.end_mut(side);
        end.received.splice(end.forwarded, 0, data);
        end.forwarded += data.len();
    }

    /// Adds to what goes to the client what a service has made, which counts as what the server side has sent.
    pub fn produce(&mut self, data: &[u8]) {
        self.send(Side::Server, data);
        self.server.total += data.len() as u64;
    }

    /// What a service has made, kept until [`Pipe::forward`] as what a server
    /// has sent is while rules look at it.
    pub fn offer(&mut self, data: &[u8]) {
        let at = self.server.received.len() - self.server.forwarded;
        self.rewrite(Side::Server, at, 0, data);
        self.server.total += data.len() as u64;
    }

    /// Takes `count` bytes of what the client has sent for a service, which counts as passed on to a server.
    pub fn consume(&mut self, count: usize) {
        self.rewrite(Side::Client, 0, count, &[]);
        self.server.written += count as u64;
    }

    /// Closes the sending side of the client's connection, for a service which is done; all of its bytes
    /// are out.
    pub fn end_sending(&mut self) {
        self.shut(Side::Client);
    }

    /// Sends on the next `count` bytes of `side`, whatever rules still have to look.
    pub fn forward(&mut self, side: Side, count: usize) {
        let end = self.end_mut(side);
        end.forwarded = (end.forwarded + count).min(end.received.len());
    }

    /// How many bytes `side` has sent.
    pub fn total(&self, side: Side) -> u64 {
        self.end(side).total
    }

    /// How many bytes `side` has been sent.
    pub fn written(&self, side: Side) -> u64 {
        self.end(side).written
    }

    /// Whether `side` will not send anything more.
    pub fn ended(&self, side: Side) -> bool {
        self.end(side).ended()
    }

    pub(crate) fn server_left_first(&self) -> bool {
        self.server_left_first
    }

    pub fn closed(&self, side: Side) -> bool {
        self.end(side).closed
    }

    pub fn connected(&self) -> bool {
        self.server.io.is_some() || self.server.closed
    }

    /// Nothing is left to do.
    pub fn finished(&self) -> bool {
        self.client.closed && (self.server.closed || !self.connected())
    }

    /// See [`Pipe::cause`].
    pub fn cause(&self) -> Option<u8> {
        self.cause
    }

    fn note(&mut self, cause: u8) {
        self.cause.get_or_insert(cause);
    }

    /// The most that may be held of what one side sends.
    pub fn limit(&self, side: Side) -> usize {
        let held = match side {
            Side::Client => self.request_held || !(self.connected() || self.served),
            Side::Server => self.response_held,
        };
        if held || self.reserved[side as usize] || self.filtered[side as usize] {
            // What filters have forwarded and is not yet written no longer needs room kept free for rewriting it
            // (`channel_recv_limit`).
            let passed = match self.filtered[side as usize] {
                true => self.end(side).forwarded,
                false => 0,
            };
            self.bufsize - self.reserve.saturating_sub(passed)
        } else {
            self.bufsize
        }
    }

    /// Whether no more of what `side` sends can be taken in (`channel_full`).
    pub fn full(&self, side: Side) -> bool {
        self.end(side).received.len() >= self.bufsize - self.reserve
    }

    /// The rules are done, and a service takes what the client sends.
    pub fn serve(&mut self) {
        self.served = true;
        self.release_request();
    }

    /// The rules are done with what the client sends.
    pub fn release_request(&mut self) {
        self.request_held = false;
        self.settle();
    }

    /// Keeps what the server sends until [`Pipe::release_response`].
    pub fn hold_response(&mut self) {
        self.response_held = true;
    }

    pub fn release_response(&mut self) {
        self.response_held = false;
        self.settle();
    }

    /// Keeps `tune.maxrewrite` free of what `side` sends.
    pub fn reserve_room(&mut self, side: Side) {
        self.reserved[side as usize] = true;
    }

    /// Whether a filter still has something of what `side` has sent, whose end
    /// is not passed on before.
    pub fn hold_end(&mut self, side: Side, held: bool) {
        let end = self.end_mut(side);
        if std::mem::replace(&mut end.held_by_filter, held) != held {
            self.settle();
        }
    }

    /// From now on only what [`Pipe::forward`] names goes on of what `side` sends.
    pub fn filter(&mut self, side: Side) {
        self.filtered[side as usize] = true;
    }

    /// `timeout tunnel`, for when no rules are left.
    pub fn set_tunnel(&mut self, timeout: Option<Duration>) {
        self.tunnel = timeout;
    }

    /// The connection to the server is there.
    pub fn connect(&mut self, mut server: Transport, timeouts: Timeouts) {
        // C: mux_pt announces no end but by a shutdown which is not silent,
        // and every shutdown under `option nolinger` is (`SC_FL_NOLINGER`).
        server.drop_unannounced();
        self.server.no_linger = server.shutdowns_silenced();
        self.server.io = Some(server);
        self.server.timeouts = timeouts;
        self.server.last_read = Some(Instant::now());
        // What waits for it goes out at once, before any rule looks at what it
        // says.
        let mut cx = Context::from_waker(Waker::noop());
        self.poll_forward(Side::Server, &mut cx);
        self.settle();
    }

    /// Passes through a pipe what the sides send, as `when` says of the
    /// client's and the server's bytes, once nothing holds them.
    pub fn splice(&mut self, splicing: Arc<Splicing>, when: [When; 2]) {
        if when == [When::Never; 2] {
            return;
        }
        for (end, when) in [&mut self.client, &mut self.server].into_iter().zip(when) {
            end.handle = end.io.as_ref().and_then(Transport::pipe_handle);
            end.when = when;
        }
        // Both ends have to be raw, or about to be: the kernel doing the
        // records is as good.
        let may = |end: &End| end.io.as_ref().is_some_and(Transport::may_splice);
        if may(&self.client) && may(&self.server) {
            self.splicing = Some(splicing);
        }
    }

    /// Whether what `side` sends next goes through a pipe.
    fn splices(&self, side: Side) -> bool {
        let end = self.end(side);
        let held = match side {
            Side::Client => self.request_held,
            Side::Server => self.response_held,
        };
        self.splicing.is_some()
            && match end.when {
                When::Never => false,
                When::Always => true,
                When::Streamer => end.streamer.fast(),
            }
            && !held
            && !self.filtered[side as usize]
            && end.received.is_empty()
            && !self.end(side.other()).shut
    }

    /// Splices what has arrived from `side` into a pipe. `None` where it is
    /// to be copied instead.
    fn poll_splice(&mut self, side: Side, cx: &mut Context<'_>) -> Option<bool> {
        let splicing = self.splicing.clone()?;
        // The kernel may only just have been handed the records of an end.
        for end in [&mut self.client, &mut self.server] {
            if end.handle.is_none() {
                end.handle = end.io.as_ref().and_then(Transport::pipe_handle);
            }
        }
        self.end(side.other()).handle.as_ref()?;
        let handle = self.end(side).handle.clone()?;
        let taken = match splicing.poll_take(cx, &handle, u64::MAX) {
            Poll::Pending => return Some(false),
            Poll::Ready(taken) => taken,
        };
        let size = self.bufsize;
        let limit = size - self.reserve;
        let end = self.end_mut(side);
        match taken {
            Taken::Data(pipe) => {
                end.total += pipe.len() as u64;
                end.streamer.received(pipe.len(), size, limit);
                end.last_read = Some(Instant::now());
                end.spliced = Some(pipe);
            }
            // A record which is not data stops a splice from the kernel's
            // TLS: it is read, and splicing goes on.
            Taken::Unsupported if end.io.as_ref().is_some_and(Transport::kernel_records) => {
                return None;
            }
            // Neither is tried again for this direction.
            Taken::NoPipe | Taken::Unsupported => {
                end.when = When::Never;
                return None;
            }
            Taken::Closed => {
                if let Some(io) = &mut end.io {
                    io.set_linger_risk(false);
                }
                self.eos(side);
            }
            Taken::Failed(_) => self.error(side),
        }
        Some(true)
    }

    /// Writes to `side` what is in the pipe from the other one. True if
    /// something happened.
    fn poll_drain(&mut self, side: Side, cx: &mut Context<'_>) -> bool {
        let (end, peer) = self.ends(side);
        if end.unnoticed && !peer.all_gone() {
            self.error(side);
            return true;
        }
        let (Some(pipe), Some(handle)) = (&mut peer.spliced, &end.handle) else {
            return false;
        };
        if end.shut {
            return false;
        }
        match pipe.poll_drain(cx, handle) {
            Poll::Pending => {
                end.blocked.get_or_insert_with(Instant::now);
                false
            }
            Poll::Ready(Ok(n)) => {
                end.written += n as u64;
                end.blocked = (!pipe.is_empty()).then(Instant::now);
                if pipe.is_empty() {
                    peer.spliced = None;
                }
                if !end.timeouts.independent {
                    end.last_read = Some(Instant::now());
                }
                true
            }
            Poll::Ready(Err(_)) if end.eos => {
                end.unnoticed = true;
                end.blocked = None;
                peer.spliced = None;
                true
            }
            Poll::Ready(Err(_)) => {
                self.error(side);
                true
            }
        }
    }

    /// Takes the client's connection back, with what it has sent.
    pub fn into_client(self) -> (Option<Transport>, Vec<u8>) {
        let received = self.client.received.data().to_vec();
        (self.client.io, received)
    }

    /// Closes the server's connection at once (`tcp-response content close`);
    /// what it has sent is lost.
    pub fn close_server(&mut self) {
        self.server.discard();
        self.server.no_linger = true;
        self.server.aborted |= !self.server.eos;
        self.server.close();
        self.settle();
    }

    /// Writes what there is for the client as far as it takes it at once, before a script ends the stream.
    pub fn flush_to_client(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        self.poll_forward(Side::Client, &mut cx);
    }

    /// Lets go of the server's connection, which C's `stream_free()` does ahead of the client's.
    pub fn release_server(&mut self) {
        self.server.done = None;
    }

    /// Drops everything, closing both connections as a refused stream does.
    pub fn abort(&mut self) {
        self.client.close();
        self.server.close();
        self.client.discard();
        self.server.discard();
    }

    fn idle_timeout(&self, side: Side) -> Option<Duration> {
        let end = self.end(side);
        let Timeouts { idle, fin, .. } = end.timeouts;
        let tunnel = self
            .tunnel
            .filter(|_| !self.request_held && !self.response_held && self.connected());
        match tunnel {
            Some(tunnel) if end.ended() || end.shut => fin.or(Some(tunnel)),
            Some(tunnel) => Some(tunnel),
            None if end.shut => fin.or(idle),
            None => idle,
        }
    }

    /// When the client is given up for its silence, if it is being read.
    pub fn client_expiry(&self) -> Option<Instant> {
        self.read_deadline(Side::Client)
    }

    fn read_deadline(&self, side: Side) -> Option<Instant> {
        let end = self.end(side);
        let waiting = end.io.is_some()
            && !end.ended()
            && end.spliced.is_none()
            && end.received.len() < self.limit(side);
        let since = end.last_read.filter(|_| waiting)?;
        Some(since + self.idle_timeout(side)?)
    }

    fn write_deadline(&self, side: Side) -> Option<Instant> {
        let end = self.end(side);
        let since = end.blocked.filter(|_| end.io.is_some() && !end.shut)?;
        Some(since + self.idle_timeout(side)?)
    }

    fn next_deadline(&self) -> Option<Instant> {
        [Side::Client, Side::Server]
            .into_iter()
            .flat_map(|s| [self.read_deadline(s), self.write_deadline(s)])
            .flatten()
            .min()
    }

    /// The connection of `side` failed.
    fn error(&mut self, side: Side) {
        self.note(if side == Side::Client { b'C' } else { b'S' });
        let (end, other) = self.ends(side);
        end.aborted = true;
        end.no_linger = true;
        end.close();
        other.discard();
        if side == Side::Client {
            other.no_linger = true;
        }
    }

    /// The peer of `side` has closed its sending side.
    fn eos(&mut self, side: Side) {
        self.server_left_first |= side == Side::Server && !self.client.eos;
        let end = self.end_mut(side);
        if end.ended() {
            return;
        }
        end.eos = true;
        end.last_read = Some(Instant::now());
        if end.shut {
            end.close();
        }
    }

    /// Stops reading from `side` (`sc_abort`).
    fn stop_reading(&mut self, side: Side) {
        let end = self.end_mut(side);
        if end.ended() {
            return;
        }
        end.aborted = true;
        if end.shut {
            end.close();
        }
    }

    /// Closes the sending side of `side` (`sc_shutdown`).
    fn shut(&mut self, side: Side) {
        let end = self.end_mut(side);
        end.shut_wanted = false;
        if end.shut {
            return;
        }
        end.shut = true;
        end.blocked = None;
        let ended = end.ended();
        match &mut end.io {
            Some(io) if !end.no_linger && !ended => {
                let _ = io.shutdown_write();
            }
            _ => end.close(),
        }
    }

    /// Passes on what one side's state means for the other, until nothing
    /// changes.
    fn settle(&mut self) {
        if !self.connected() {
            return;
        }
        loop {
            let before = self.state();
            for side in [Side::Client, Side::Server] {
                let other = side.other();
                let held = match side {
                    Side::Client => self.request_held,
                    Side::Server => self.response_held,
                };
                let (end, peer) = self.ends(side);
                // The end of one direction is passed on once all of it is out.
                if !held && end.ended() && !peer.shut {
                    peer.shut_wanted = true;
                }
                if peer.shut_wanted && !peer.shut && end.all_gone() && !end.held_by_filter {
                    self.shut(other);
                }
                // Nothing more can be written to `side`, so what the other one
                // sends has nowhere to go.
                if self.end(side).shut && !self.request_held && !self.response_held {
                    self.stop_reading(other);
                }
                if self.end(side).closed {
                    self.end_mut(other).discard();
                }
            }
            if before == self.state() {
                return;
            }
        }
    }

    /// The flags of both ends, to tell whether anything changed.
    fn state(&self) -> [[bool; 5]; 2] {
        [&self.client, &self.server].map(|e| [e.eos, e.aborted, e.shut_wanted, e.shut, e.closed])
    }

    /// Reads what `side` has sent, as far as there is room.
    fn poll_receive(&mut self, side: Side, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        loop {
            let limit = self.limit(side);
            let timer = self.splicing.as_ref().map(|s| s.idle_timer());
            let end = self.end_mut(side);
            if end.ended() || end.spliced.is_some() || end.received.len() >= limit {
                return progressed;
            }
            if let Some(timer) = timer
                && end.received.is_empty()
            {
                end.streamer.pause(timer);
            }
            if self.splices(side)
                && let Some(happened) = self.poll_splice(side, cx)
            {
                return progressed | happened;
            }
            let (size, reserve) = (self.bufsize, self.reserve);
            let end = self.end_mut(side);
            let Some(io) = &mut end.io else {
                return progressed;
            };
            let mut space = ReadBuf::new(end.received.room(limit));
            match Pin::new(io).poll_read(cx, &mut space) {
                Poll::Pending => {
                    end.received.release();
                    return progressed;
                }
                Poll::Ready(Ok(())) => {
                    let n = space.filled().len();
                    if n == 0 {
                        end.received.release();
                        self.eos(side);
                        return true;
                    }
                    end.total += n as u64;
                    end.received.filled(n);
                    end.streamer.received(n, size, size - reserve);
                    end.last_read = Some(Instant::now());
                    progressed = true;
                }
                Poll::Ready(Err(_)) => {
                    end.received.release();
                    self.error(side);
                    return true;
                }
            }
        }
    }

    /// Takes in what has arrived from `side` without waiting, as a stream
    /// does before it first looks (`sc_sync_recv`).
    pub fn sync_receive(&mut self, side: Side) {
        loop {
            let limit = self.limit(side);
            let end = self.end_mut(side);
            if end.ended() || end.received.len() >= limit {
                return;
            }
            let Some(io) = &mut end.io else {
                return;
            };
            let space = end.received.room(limit);
            let asked = space.len();
            let read = io.try_read(space);
            if !matches!(read, Ok(n) if n > 0) {
                end.received.release();
            }
            match read {
                Ok(0) => self.eos(side),
                Ok(n) => {
                    // A short read of a socket has taken all there was, and
                    // what has come behind it is for the next look, a reset
                    // included (`raw_sock_to_buf`).
                    let drained = n < asked && !io.is_tls();
                    end.total += n as u64;
                    end.received.filled(n);
                    end.last_read = Some(Instant::now());
                    if drained {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => self.error(side),
            }
        }
    }

    /// Writes at once to the other side what of `side` may go, without reading, as a stream does before it
    /// looks again (`sc_sync_send`). Says whether anything went.
    pub fn sync_send(&mut self, side: Side) -> bool {
        let before = self.written(side.other());
        let mut cx = Context::from_waker(Waker::noop());
        self.poll_forward(side.other(), &mut cx);
        self.settle();
        self.written(side.other()) != before
    }

    /// Writes to `side` what the other one has sent.
    fn poll_forward(&mut self, side: Side, cx: &mut Context<'_>) -> bool {
        let held = match side {
            Side::Client => self.response_held || self.filtered[Side::Server as usize],
            Side::Server => self.request_held || self.filtered[Side::Client as usize],
        };
        // What is in a pipe was there first.
        let mut progressed = self.poll_drain(side, cx);
        if self.end(side.other()).spliced.is_some() {
            return progressed;
        }
        loop {
            let (end, peer) = self.ends(side);
            let ready = if held {
                peer.forwarded
            } else {
                peer.received.len()
            };
            if end.shut || ready == 0 {
                return progressed;
            }
            let Some(io) = &mut end.io else {
                return progressed;
            };
            match io.poll_send(cx, &peer.received.data()[..ready], false) {
                Poll::Pending => {
                    end.blocked.get_or_insert_with(Instant::now);
                    return progressed;
                }
                Poll::Ready(Ok(n)) if n > 0 => {
                    end.written += n as u64;
                    peer.received.consume(n);
                    peer.forwarded = peer.forwarded.saturating_sub(n);
                    end.blocked = (n < ready).then(Instant::now);
                    if !end.timeouts.independent {
                        end.last_read = Some(Instant::now());
                    }
                    progressed = true;
                }
                Poll::Ready(result) => {
                    if result.map_err(|e| e.kind()) != Err(io::ErrorKind::Interrupted) {
                        self.error(side);
                    }
                    return true;
                }
            }
        }
    }

    fn poll_io(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut progressed = false;
        for side in [Side::Client, Side::Server] {
            progressed |= self.poll_receive(side, cx);
            progressed |= self.poll_forward(side.other(), cx);
        }
        if progressed {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// `stream_handle_timeouts()`
    fn expire(&mut self) {
        let due = |at: Option<Instant>| at.is_some_and(crate::runtime::timer::is_over);
        let expired = Expired {
            client_read: due(self.read_deadline(Side::Client)),
            client_write: due(self.write_deadline(Side::Client)),
            server_read: due(self.read_deadline(Side::Server)),
            server_write: due(self.write_deadline(Side::Server)),
        };
        if expired.client_read {
            self.note(b'c');
        }
        if expired.server_write || expired.server_read {
            self.note(b's');
        }
        if expired.client_write {
            self.note(b'c');
        }
        if expired.server_write {
            self.server.no_linger = true;
            self.shut(Side::Server);
        }
        if expired.client_read {
            self.stop_reading(Side::Client);
        }
        if expired.client_write {
            self.client.no_linger = true;
            self.shut(Side::Client);
        }
        if expired.server_read {
            self.stop_reading(Side::Server);
        }
    }

    /// Waits until something happens to one of the connections, or until
    /// `until`, and deals with it. True if `until` has come.
    pub async fn step(&mut self, until: Option<Instant>) -> bool {
        // C reads one buffer for each busy connection between two looks for
        // events. Beside small exchanges, which wait that often behind all of
        // them, a turn ends here behind a buffer too; alone it is the runtime's.
        let read = self.client.total + self.server.total;
        if read - self.turn_at > self.bufsize as u64 && small_ones_wait() {
            yield_now().await;
            self.turn_at = read;
        }
        let before = (self.client.total, self.server.total);
        let deadline = self.next_deadline().into_iter().chain(until).min();
        let expired = async {
            match deadline {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = poll_fn(|cx| self.poll_io(cx)) => {}
            () = expired => self.expire(),
        }
        self.settle();
        self.talk.passed(self.client.total - before.0, false);
        self.talk.passed(self.server.total - before.1, true);
        until.is_some_and(crate::runtime::timer::is_over)
    }
}

#[cfg(test)]
mod tests {
    use super::Buffer;

    #[test]
    fn an_empty_buffer_has_no_room_of_its_own() {
        let mut buffer = Buffer::default();
        buffer.room(100)[..2].copy_from_slice(b"ab");
        buffer.filled(2);
        buffer.consume(1);
        assert!(buffer.bytes.capacity() > 0);
        buffer.consume(1);
        assert_eq!(buffer.bytes.capacity(), 0);
        // The next takes it over, and grows it to what is asked only.
        assert_eq!(buffer.room(128).len(), 128);
        assert_eq!(buffer.bytes.capacity(), 128);
        buffer.release();
        assert_eq!(buffer.bytes.capacity(), 0);
    }

    #[test]
    fn a_buffer_is_edited_in_place() {
        let mut buffer = Buffer::default();
        buffer.room(8)[..6].copy_from_slice(b"abcdef");
        buffer.filled(6);
        buffer.consume(1);
        buffer.splice(1, 2, b"XYZ");
        assert_eq!(buffer.data(), b"bXYZef");
        buffer.splice(6, 0, b"!");
        buffer.splice(0, 100, b"");
        assert!(buffer.is_empty());
        assert_eq!(buffer.room(3).len(), 3);
    }

    #[test]
    fn what_was_taken_does_not_pile_up_in_front_of_what_is_added() {
        let mut buffer = Buffer::default();
        buffer.splice(0, 0, b"ab");
        for _ in 0..100 {
            buffer.splice(buffer.len(), 0, b"cd");
            buffer.consume(2);
        }
        assert_eq!(buffer.data(), b"cd");
        assert!(buffer.bytes.len() <= 4);
    }

    #[test]
    fn a_buffer_moves_what_is_left_to_make_room() {
        let mut buffer = Buffer::default();
        let room = buffer.room(8);
        room[..6].copy_from_slice(b"abcdef");
        buffer.filled(6);
        buffer.consume(4);
        assert_eq!(buffer.data(), b"ef");
        let room = buffer.room(8);
        assert_eq!(room.len(), 6);
        room[..6].copy_from_slice(b"ghijkl");
        buffer.filled(6);
        assert_eq!(buffer.data(), b"efghijkl");
        assert!(buffer.room(8).is_empty());
        buffer.consume(8);
        assert!(buffer.is_empty());
        assert_eq!(buffer.room(3).len(), 3);
    }
}
