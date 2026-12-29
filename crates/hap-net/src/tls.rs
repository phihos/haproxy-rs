//! TLS between a [`Transport`] and its socket: the handshake, and the records
//! of the data that the transport's users read and write.
//! C: ssl_sock.c: ssl_sock_handshake(), ssl_sock_to_buf(),
//! ssl_sock_from_buf(), ssl_sock_shutw()
//!
//! Nothing is taken from a writer before its records are out, so that a
//! connection which is left alone has nothing waiting here, and one call
//! holds at most one piece of [`PIECE`] bytes.

use std::any::Any;
use std::collections::VecDeque;
use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker, ready};

use rustls::pki_types::ServerName;
use rustls::server::{Acceptor, ClientHello};
use rustls::{
    ClientConfig, ClientConnection, CommonState, Connection, ProtocolVersion, ServerConfig,
};
use socket2::Socket;
use tokio::io::ReadBuf;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;

use crate::meter;

pub(crate) mod kernel;
pub(crate) mod turn;
pub use kernel::limit_key_updates;
/// The most plaintext one write turns into records.
const PIECE: usize = 32 * 1024;
/// How much of a client's first bytes is kept to tell what it spoke.
const FIRST: usize = 11;
/// How much of each side's handshake is kept.
const TRANSCRIPT: usize = 64 * 1024;

/// The bytes of a handshake as they were on the wire, the plaintext messages
/// of which say what rustls does not tell.
#[derive(Debug, Default)]
pub struct Transcript {
    pub received: Vec<u8>,
    pub sent: Vec<u8>,
}

fn keep(into: &mut Vec<u8>, bytes: &[u8]) {
    let room = TRANSCRIPT.saturating_sub(into.len()).min(bytes.len());
    into.extend_from_slice(&bytes[..room]);
}

/// A socket of which what goes through is kept.
struct Recorded<'a> {
    wire: Wire<'a>,
    into: Option<&'a mut Vec<u8>>,
    /// Keeps what is read to one record, where the kernel may take over.
    frame: Option<&'a mut kernel::Frame>,
}

impl Read for Recorded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let room = self
            .frame
            .as_ref()
            .map_or(buf.len(), |f| f.want().min(buf.len()));
        let buf = &mut buf[..room];
        let read = self.wire.read(buf)?;
        if let Some(frame) = &mut self.frame {
            frame.took(&buf[..read]);
        }
        if let Some(into) = &mut self.into {
            keep(into, &buf[..read]);
        }
        Ok(read)
    }
}

impl Write for Recorded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.wire.write(buf)?;
        if let Some(into) = &mut self.into {
            keep(into, &buf[..written]);
        }
        Ok(written)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        // Only what is recorded, the handshake, goes gathered: data keeps one
        // record to a send, which leaves room for `close_notify` after it.
        let Some(into) = &mut self.into else {
            let first = bufs.iter().find(|b| !b.is_empty());
            return self.wire.write(first.map_or(&[][..], |b| b));
        };
        // As OpenSSL sends a flight: a peer which refuses its first record
        // closes before a second send.
        let written = self
            .wire
            .socket
            .send_vectored_with_flags(bufs, self.wire.flags())?;
        meter::count_sent(written);
        let mut left = written;
        for buf in bufs {
            let taken = left.min(buf.len());
            keep(into, &buf[..taken]);
            left -= taken;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The socket as rustls reads and writes it, without waiting.
struct Wire<'a> {
    socket: &'a Socket,
    /// `MSG_MORE`
    more: bool,
}

impl Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut socket = self.socket;
        socket.read(buf)
    }
}

impl Wire<'_> {
    fn flags(&self) -> libc::c_int {
        libc::MSG_NOSIGNAL | if self.more { libc::MSG_MORE } else { 0 }
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let sent = self.socket.send_with_flags(buf, self.flags())?;
        meter::count_sent(sent);
        Ok(sent)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A handshake in which early data was taken, as far as others ask about it.
#[derive(Debug, Default)]
pub struct EarlyData {
    /// Shared with what the fetches are told.
    pub complete: Arc<AtomicBool>,
    completed: Notify,
    failed: AtomicBool,
}

impl EarlyData {
    /// The handshake ended without completing: the connection has an error.
    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    /// Returns once the handshake has ended. Somebody has to read or write on
    /// the connection meanwhile.
    pub async fn completed(&self) {
        let notified = self.completed.notified();
        if !self.is_complete() {
            notified.await;
        }
    }

    /// The handshake has ended: those which wait for it go on.
    pub fn finish(&self) {
        self.complete.store(true, Ordering::Release);
        self.completed.notify_waiters();
    }
}

/// How a handshake ended which was still going on when the connection was
/// handed over.
pub struct Ended<'a> {
    pub outcome: Outcome<'a>,
    pub connection: &'a CommonState,
    /// Of a client which has sent early data: the handshake as it went over
    /// the wire. Empty on a server's side.
    pub transcript: &'a Transcript,
}

#[derive(Debug, Clone, Copy)]
pub enum Outcome<'a> {
    Completed,
    /// It has completed, and the server has not taken the early data: the
    /// connection is of no use (`CO_ER_SSL_EARLY_FAILED`).
    Rejected,
    /// It failed, because of TLS if there is an error of it.
    Failed(Option<&'a rustls::Error>),
}

/// Told how such a handshake ended.
pub type Completion = Box<dyn FnOnce(Ended<'_>) + Send>;

/// What is left of a handshake after its early data has been handed over.
#[derive(Default)]
struct Pending {
    done: Option<Completion>,
    read: Option<Waker>,
    write: Option<Waker>,
    /// The place in the line of the step which is next.
    turn: turn::Turn,
    /// A client's, which may send early data.
    client: Option<Sending>,
}

/// What a client's handshake with early data does where the session takes
/// none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Without {
    /// It is like any other: the caller waits for it.
    Wait,
    /// What is written is kept until it has completed, while reads and writes
    /// go on.
    Go,
    /// Likewise, and reads and writes are not told that it has failed: the
    /// connection stays silent until whoever uses it gives up.
    Unheard,
}

/// How much of what is written is kept until a handshake with early data has
/// completed (`tune.bufsize`, the buffer of a mux).
const HELD: usize = 16384;

/// The handshake of a client with early data.
struct Sending {
    /// Nothing has been written yet: what is, goes as early data, with the
    /// ClientHello.
    unsent: bool,
    /// Early data has gone out.
    sent: bool,
    without: Without,
    /// What is to go after the handshake.
    held: Vec<u8>,
    transcript: Transcript,
}

/// What the TLS of a connection does once it is watched, for the lines of C's
/// `ssl_sock.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Records have arrived from the socket.
    Woken,
    /// A read which gave `bytes`; `more` if it had room for more.
    Read {
        bytes: usize,
        more: bool,
    },
    /// A read which gave early data.
    EarlyRead(usize),
    /// A read which found nothing.
    Empty,
    /// A read which found the peer's `close_notify`.
    Notified,
    /// A read which found the end of the connection without one.
    Ended,
    /// A read which failed: a record which is none, or the socket.
    ReadFailed {
        tls: bool,
    },
    Written(usize),
    /// Written as early data.
    EarlyWritten(usize),
    WriteFailed,
    /// `close_notify` has been sent.
    Shutdown,
    /// The connection is let go of.
    Closed,
}

/// Who is told of them.
pub type Watch = Box<dyn FnMut(Step) + Send>;

/// Told of the end when the TLS state goes.
struct Watching(Watch);

impl Drop for Watching {
    fn drop(&mut self) {
        (self.0)(Step::Closed);
    }
}

/// The TLS state of a connection.
pub(crate) struct Tls {
    conn: Connection,
    /// Plaintext which has been encrypted and whose writer has not been told.
    unreported: usize,
    /// The peer has closed, with `close_notify` or without.
    eof: bool,
    closing: bool,
    /// Early data which has arrived and has not been read, no more than
    /// `max_early_data_size` of the configuration.
    early: VecDeque<u8>,
    /// There once early data has arrived.
    taken: Option<Arc<EarlyData>>,
    /// There while the handshake of early data handed over goes on.
    pending: Option<Box<Pending>>,
    /// The server has refused the early data: nothing more is passed on.
    refused: bool,
    /// The handshake has failed and nobody is told ([`Without::Unheard`]).
    deaf: bool,
    /// There while the connection is to be handed to the kernel.
    kernel: Option<Box<kernel::Wanted>>,
    /// Held as long as the connection lives, for the caller's accounting.
    _guard: Option<Box<dyn Any + Send>>,
    /// There while the connection is traced.
    watch: Option<Box<Watching>>,
}

/// An error of the TLS layer, as an I/O error.
fn broken(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl Tls {
    #[inline]
    fn note(&mut self, step: Step) {
        if let Some(watch) = &mut self.watch {
            (watch.0)(step);
        }
    }

    /// Tells `watch` what the connection does from now on.
    pub(crate) fn watch(&mut self, watch: Watch) {
        self.watch = Some(Box::new(Watching(watch)));
    }

    /// Writes records until nothing is left or the socket is full.
    fn try_flush(&mut self, socket: &Socket) -> io::Result<()> {
        while self.conn.wants_write() {
            let mut wire = Recorded {
                wire: Wire {
                    socket,
                    more: false,
                },
                into: Self::record(&mut self.pending).map(|t| &mut t.sent),
                frame: None,
            };
            match self.conn.write_tls(&mut wire) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Where the handshake of a client with early data is kept.
    fn record(pending: &mut Option<Box<Pending>>) -> Option<&mut Transcript> {
        let client = pending.as_mut()?.client.as_mut()?;
        Some(&mut client.transcript)
    }

    pub(crate) fn poll_flush(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        more: bool,
    ) -> Poll<io::Result<()>> {
        self.poll_flush_keeping(cx, io, more, None)
    }

    /// [`Tls::poll_flush`], with what goes out copied to `sent`.
    fn poll_flush_keeping(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        more: bool,
        mut sent: Option<&mut Vec<u8>>,
    ) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            let mut guard = ready!(io.poll_write_ready(cx))?;
            let conn = &mut self.conn;
            let into = match sent.as_deref_mut() {
                Some(sent) => Some(sent),
                None => Self::record(&mut self.pending).map(|t| &mut t.sent),
            };
            let written = guard.try_io(|io| {
                conn.write_tls(&mut Recorded {
                    wire: Wire {
                        socket: io.get_ref(),
                        more,
                    },
                    into,
                    frame: None,
                })
            });
            match written {
                Ok(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => {}
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Puts into `buf` what can be read without the socket; `Some` once there
    /// is data or the end. Nothing of `buf` is written otherwise: it is large,
    /// and most calls find nothing.
    fn buffered(&mut self, buf: &mut ReadBuf<'_>) -> Option<io::Result<()>> {
        if !self.early.is_empty() {
            let before = buf.filled().len();
            while buf.remaining() > 0 && !self.early.is_empty() {
                let (first, _) = self.early.as_slices();
                let n = first.len().min(buf.remaining());
                buf.put_slice(&first[..n]);
                self.early.drain(..n);
            }
            if self.early.is_empty() {
                self.early = VecDeque::new();
            }
            self.note(Step::EarlyRead(buf.filled().len() - before));
            return Some(Ok(()));
        }
        if self.refused {
            return Some(Err(refusal()));
        }
        // A handshake which cannot complete any more has failed.
        if self.eof && self.pending.is_some() {
            self.end_handshake(Outcome::Failed(None));
            if self.deaf {
                return None;
            }
            return Some(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let before = buf.filled().len();
        // rustls gives a record at a time.
        while buf.remaining() > 0 {
            let mut reader = self.conn.reader();
            let failed = match reader.fill_buf() {
                Ok([]) => None,
                Ok(chunk) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    reader.consume(n);
                    continue;
                }
                Err(e) => Some(e),
            };
            // What came first is given now, the end or the error next time.
            if buf.filled().len() > before {
                break;
            }
            match failed {
                None => {
                    self.eof = true;
                    self.note(Step::Notified);
                }
                Some(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return self.eof.then_some(Ok(()));
                }
                // The peer closed without `close_notify`, which C takes as
                // the end all the same.
                Some(e) if e.kind() == io::ErrorKind::UnexpectedEof => self.note(Step::Ended),
                Some(e) => {
                    self.note(Step::ReadFailed { tls: true });
                    return Some(Err(e));
                }
            }
            return Some(Ok(()));
        }
        if buf.filled().len() > before
            && let Some(kernel) = &mut self.kernel
        {
            kernel.read = true;
        }
        if buf.filled().len() > before {
            let bytes = buf.filled().len() - before;
            let more = buf.remaining() > 0;
            self.note(Step::Read { bytes, more });
        }
        Some(Ok(()))
    }

    /// Handles the records `read_tls` has taken.
    fn process(&mut self, read: usize, socket: &Socket) -> io::Result<()> {
        self.eof |= read == 0;
        match self.conn.process_new_packets() {
            Ok(_) => {
                self.take_early();
                if !self.conn.is_handshaking() && !self.early_refused() {
                    self.send_held()?;
                }
                let _ = self.try_flush(socket);
                if !self.conn.is_handshaking() {
                    if self.early_refused() {
                        self.refused = true;
                        self.end_handshake(Outcome::Rejected);
                        return Err(refusal());
                    }
                    self.end_handshake(Outcome::Completed);
                }
                Ok(())
            }
            Err(e) => {
                // The alert, if it goes out at once.
                let _ = self.try_flush(socket);
                if self.pending.is_none() {
                    self.note(Step::ReadFailed { tls: true });
                }
                self.end_handshake(Outcome::Failed(Some(&e)));
                Err(broken(e))
            }
        }
    }

    /// Moves the early data rustls holds to where reads find it.
    fn take_early(&mut self) {
        let Connection::Server(server) = &mut self.conn else {
            return;
        };
        let Some(mut early) = server.early_data() else {
            return;
        };
        let mut piece = [0; 4096];
        while let Ok(read @ 1..) = early.read(&mut piece) {
            self.early.extend(&piece[..read]);
            self.taken.get_or_insert_default();
        }
    }

    /// What was written while the handshake went on follows it.
    fn send_held(&mut self) -> io::Result<()> {
        let client = self.pending.as_mut().and_then(|p| p.client.as_mut());
        match client.map(|c| std::mem::take(&mut c.held)) {
            Some(held) => self.conn.writer().write_all(&held),
            None => Ok(()),
        }
    }

    /// Whether a client's early data has been refused.
    fn early_refused(&self) -> bool {
        let sent = self
            .pending
            .as_ref()
            .and_then(|p| p.client.as_ref())
            .is_some_and(|c| c.sent);
        matches!(&self.conn, Connection::Client(c) if sent && !c.is_early_data_accepted())
    }

    /// The handshake which was still going on has ended.
    fn end_handshake(&mut self, outcome: Outcome<'_>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if let (Outcome::Failed(_), Some(taken)) = (&outcome, &self.taken) {
            taken.failed.store(true, Ordering::Release);
        }
        self.deaf = matches!(outcome, Outcome::Failed(_))
            && pending
                .client
                .as_ref()
                .is_some_and(|c| c.without == Without::Unheard && !c.sent);
        if let Some(early) = &self.taken {
            early.finish();
        }
        if let Some(done) = pending.done {
            let empty = Transcript::default();
            done(Ended {
                outcome,
                connection: &self.conn,
                transcript: pending.client.as_ref().map_or(&empty, |c| &c.transcript),
            });
        }
        for waker in [pending.read, pending.write].into_iter().flatten() {
            waker.wake();
        }
    }

    /// Exchanges what is left of a handshake of early data, as a write has to:
    /// nothing may be sent before it.
    fn poll_handshake(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
    ) -> Poll<io::Result<()>> {
        match self.exchange_rest(cx, io) {
            Poll::Ready(Err(e)) => {
                self.end_handshake(Outcome::Failed(None));
                Poll::Ready(if self.deaf { Ok(()) } else { Err(e) })
            }
            other => other,
        }
    }

    /// Waits, while the handshake goes on, for its turn to compute what has
    /// arrived: C keeps all of it among the heavy tasks, the part behind early
    /// data too.
    fn poll_step(&mut self, cx: &mut Context<'_>, socket: &Socket) -> Poll<()> {
        match &mut self.pending {
            Some(pending) if arrived(socket) => pending.turn.poll_turn(cx),
            _ => Poll::Ready(()),
        }
    }

    fn exchange_rest(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
    ) -> Poll<io::Result<()>> {
        while let Some(pending) = &mut self.pending {
            pending.write = Some(cx.waker().clone());
            ready!(self.poll_flush(cx, io, false))?;
            ready!(self.poll_step(cx, io.get_ref()));
            // What has arrived is taken without asking the runtime, which
            // may not have looked yet.
            let read = self.conn.read_tls(&mut Recorded {
                wire: Wire {
                    socket: io.get_ref(),
                    more: false,
                },
                into: Self::record(&mut self.pending).map(|t| &mut t.received),
                frame: self.kernel.as_mut().map(|k| &mut k.frame),
            });
            match read {
                Ok(read) => {
                    self.process(read, io.get_ref())?;
                    if let Some(pending) = &mut self.pending {
                        // What arrived may be for the reader.
                        if let Some(waker) = pending.read.take() {
                            waker.wake();
                        }
                        if read == 0 {
                            self.end_handshake(Outcome::Failed(None));
                            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut guard = ready!(io.poll_read_ready(cx))?;
                    // Nothing was there: wait for the next word of it.
                    guard.clear_ready();
                }
                Err(e) => {
                    self.end_handshake(Outcome::Failed(None));
                    return Poll::Ready(Err(e));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.read_records(cx, io, buf) {
            // Nobody is told: it ends when whoever reads gives up.
            Poll::Ready(Err(_)) if self.deaf => Poll::Pending,
            other => other,
        }
    }

    fn read_records(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.deaf {
                return Poll::Pending;
            }
            if self.pending.is_none() && self.conn.wants_write() {
                // What followed a handshake with early data.
                let _ = self.poll_flush(cx, io, false);
            }
            if let Some(read) = self.buffered(buf) {
                return Poll::Ready(read);
            }
            if let Some(pending) = &mut self.pending {
                pending.read = Some(cx.waker().clone());
                if let Some(client) = &pending.client {
                    // The ClientHello goes with the first data.
                    if client.unsent {
                        return Poll::Pending;
                    }
                    // What the socket would not take at once.
                    if let Poll::Ready(Err(e)) = self.poll_flush(cx, io, false) {
                        self.end_handshake(Outcome::Failed(None));
                        return Poll::Ready(Err(e));
                    }
                }
            }
            let mut guard = ready!(io.poll_read_ready(cx))?;
            ready!(self.poll_step(cx, io.get_ref()));
            let conn = &mut self.conn;
            let into = Self::record(&mut self.pending).map(|t| &mut t.received);
            let frame = self.kernel.as_mut().map(|k| &mut k.frame);
            let read = guard.try_io(|io| {
                conn.read_tls(&mut Recorded {
                    wire: Wire {
                        socket: io.get_ref(),
                        more: false,
                    },
                    into,
                    frame,
                })
            });
            match read {
                Ok(Ok(read)) => {
                    if self.pending.is_none() {
                        self.note(Step::Woken);
                    }
                    self.process(read, io.get_ref())?;
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => {
                    self.note(Step::Woken);
                    self.note(Step::ReadFailed { tls: false });
                    self.end_handshake(Outcome::Failed(None));
                    return Poll::Ready(Err(e));
                }
                Err(_would_block) => {
                    if self.pending.is_none() {
                        self.note(Step::Empty);
                    }
                }
            }
        }
    }

    /// Reads what has arrived: `WouldBlock` if there is nothing.
    pub(crate) fn try_read(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
        match self.try_records(socket, buf) {
            Err(_) if self.deaf => Err(io::ErrorKind::WouldBlock.into()),
            other => other,
        }
    }

    fn try_records(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.deaf {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut into = ReadBuf::new(buf);
            if let Some(read) = self.buffered(&mut into) {
                return read.map(|()| into.filled().len());
            }
            if self.unsent() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let read = self.conn.read_tls(&mut Recorded {
                wire: Wire {
                    socket,
                    more: false,
                },
                into: Self::record(&mut self.pending).map(|t| &mut t.received),
                frame: self.kernel.as_mut().map(|k| &mut k.frame),
            });
            if let Err(e) = &read
                && self.pending.is_none()
            {
                self.note(match e.kind() {
                    io::ErrorKind::WouldBlock => Step::Empty,
                    _ => Step::ReadFailed { tls: false },
                });
            }
            if let Err(e) = &read
                && e.kind() != io::ErrorKind::WouldBlock
            {
                self.end_handshake(Outcome::Failed(None));
            }
            let read = read?;
            self.process(read, socket)?;
        }
    }

    /// Whether a read would not need the socket.
    pub(crate) fn readable_now(&mut self) -> bool {
        self.eof
            || self.refused
            || !self.early.is_empty()
            || self
                .conn
                .process_new_packets()
                .is_ok_and(|state| state.plaintext_bytes_to_read() > 0 || state.peer_has_closed())
    }

    /// Takes some of `data`; `Ready` once its records are on their way.
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        data: &[u8],
        more: bool,
    ) -> Poll<io::Result<usize>> {
        if self.pending.as_ref().is_some_and(|p| p.client.is_some()) {
            return self.poll_write_early(cx, io, data, more);
        }
        ready!(self.poll_handshake(cx, io))?;
        if self.deaf {
            return Poll::Ready(Ok(data.len()));
        }
        if self.refused {
            return Poll::Ready(Err(refusal()));
        }
        if let Err(e) = ready!(self.poll_flush(cx, io, more)) {
            self.note(Step::WriteFailed);
            return Poll::Ready(Err(e));
        }
        if self.unreported > 0 {
            let done = std::mem::take(&mut self.unreported);
            return Poll::Ready(Ok(done.min(data.len())));
        }
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let piece = data.get(..PIECE).unwrap_or(data);
        let taken = self.conn.writer().write(piece)?;
        if taken > 0 {
            self.note(Step::Written(taken));
        }
        let more = more || taken < data.len();
        match self.poll_flush(cx, io, more) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(taken)),
            Poll::Ready(Err(e)) => {
                self.note(Step::WriteFailed);
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                self.unreported = taken;
                Poll::Pending
            }
        }
    }

    /// A write while the handshake of a client with early data goes on. The
    /// first goes as early data, as far as the session takes it; what follows
    /// is kept for after the handshake, as a mux keeps it in its buffer.
    fn poll_write_early(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        data: &[u8],
        more: bool,
    ) -> Poll<io::Result<usize>> {
        let mut taken = self.write_early(data);
        if taken > 0 {
            if let Poll::Ready(Err(e)) = self.poll_flush(cx, io, more) {
                self.end_handshake(Outcome::Failed(None));
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(taken));
        }
        if let Poll::Ready(done) = self.poll_handshake(cx, io) {
            done?;
            // It has ended just now: the write is like any other.
            return self.poll_write(cx, io, data, more);
        }
        if let Some(client) = self.pending.as_mut().and_then(|p| p.client.as_mut()) {
            taken = data.len().min(HELD - client.held.len());
            client.held.extend_from_slice(&data[..taken]);
        }
        // Without room the end of the handshake, which `poll_handshake`
        // waits for, makes it.
        match taken {
            0 if !data.is_empty() => Poll::Pending,
            _ => Poll::Ready(Ok(taken)),
        }
    }

    /// Whether a client's ClientHello still waits for the first data.
    fn unsent(&self) -> bool {
        let client = self.pending.as_ref().and_then(|p| p.client.as_ref());
        client.is_some_and(|c| c.unsent)
    }

    /// Makes early data of as much of the first write as the session takes;
    /// 0 if it takes none. C: ssl_sock_from_buf()
    fn write_early(&mut self, data: &[u8]) -> usize {
        let Some(pending) = &mut self.pending else {
            return 0;
        };
        let Some(client) = pending.client.as_mut().filter(|c| c.unsent) else {
            return 0;
        };
        client.unsent = false;
        if let Some(reader) = pending.read.take() {
            reader.wake();
        }
        let Connection::Client(conn) = &mut self.conn else {
            return 0;
        };
        let piece = data.get(..PIECE).unwrap_or(data);
        let taken = conn
            .early_data()
            .and_then(|mut early| early.write(piece).ok())
            .unwrap_or_default();
        client.sent = taken > 0;
        if taken > 0 {
            self.note(Step::EarlyWritten(taken));
        }
        taken
    }

    /// Sends `close_notify`, as far as the socket takes it at once, as C
    /// does.
    pub(crate) fn close_notify(&mut self, socket: &Socket) {
        // `ssl_sock_shutw()`: not while the handshake goes on, nor on a
        // connection which has failed with it.
        if self.pending.is_some() || self.refused || self.deaf {
            return;
        }
        if !std::mem::replace(&mut self.closing, true) {
            self.conn.send_close_notify();
            self.note(Step::Shutdown);
        }
        let _ = self.try_flush(socket);
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").field("eof", &self.eof).finish()
    }
}

/// Why a handshake did not complete.
#[derive(Debug)]
pub enum HandshakeError {
    /// The peer closed; `hello` says whether its ClientHello had been read.
    Closed { hello: bool },
    /// The connection failed.
    Io { error: io::Error, hello: bool },
    /// What the peer sent cannot be served. `first` is how it started.
    Tls {
        error: rustls::Error,
        first: Vec<u8>,
    },
    /// The caller had no configuration for the ClientHello.
    Refused,
    /// The ClientHello is of a version before TLS 1.2.
    OldVersion,
    /// The server's flight was sent and the caller gave up there.
    Abandoned,
}

/// What a ClientHello is answered with.
pub struct Choice {
    pub config: Arc<ServerConfig>,
    /// The handshake ends with [`HandshakeError::Abandoned`] once the flight
    /// which answers the ClientHello has been sent.
    pub abandon: bool,
}

impl From<Arc<ServerConfig>> for Choice {
    fn from(config: Arc<ServerConfig>) -> Choice {
        Choice {
            config,
            abandon: false,
        }
    }
}

/// Whether a ClientHello is of TLS 1.1 or earlier, by its `legacy_version`
/// after the headers of the record and the message. rustls would complain
/// about the suites first.
fn old_version(first: &[u8]) -> bool {
    // The version is only there in a record of 6 bytes and more.
    matches!(first, [22, 3, _, high, low, 1, ..] if *high > 0 || *low >= 6)
        && first
            .get(9..11)
            .is_some_and(|version| *version < [3, 3][..])
}

/// The record version of what a client began with, if that is a record of TLS and no ClientHello: another
/// content type, or another message in a handshake record. OpenSSL calls it an unexpected message.
fn not_hello(first: &[u8]) -> Option<u8> {
    let [kind, 3, minor, high, low, rest @ ..] = first else {
        return None;
    };
    let fits = u16::from_be_bytes([*high, *low]) <= 16384;
    let other = *kind != 22 || rest.first().is_some_and(|&message| message != 1);
    // To a handshake message it answers with TLS 1.2, to anything else with the version it was sent.
    (fits && other).then_some(if *kind == 22 { 3 } else { *minor })
}

#[cfg(test)]
#[test]
fn what_is_no_hello() {
    assert_eq!(not_hello(&[21, 3, 1, 0, 2, 2, 80]), Some(1));
    assert_eq!(not_hello(&[22, 3, 1, 0, 4, 2, 0]), Some(3));
    assert_eq!(not_hello(&[22, 3, 1, 0, 4, 1, 0]), None);
    assert_eq!(not_hello(b"GET / HTTP"), None);
}

/// Whether there is something to read, the peer's end included.
fn arrived(socket: &Socket) -> bool {
    let mut byte = [std::mem::MaybeUninit::uninit(); 1];
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    socket.recv_with_flags(&mut byte, flags).is_ok()
}

/// Whether the peer has sent its end.
fn ended(socket: &Socket) -> bool {
    let mut byte = [std::mem::MaybeUninit::uninit(); 1];
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    matches!(socket.recv_with_flags(&mut byte, flags), Ok(0))
}

/// A fatal alert before anything is encrypted.
fn plain_alert(socket: &Socket, description: u8) {
    let _ = socket.send_with_flags(&[21, 3, 3, 0, 2, 2, description], libc::MSG_NOSIGNAL);
}

/// Whether a client of TLS 1.2 gave no certificate where one is required: the
/// alert rustls has ready is one of TLS 1.3, and OpenSSL sends
/// handshake_failure. Nothing is encrypted yet.
fn no_certificate_before_13(error: &rustls::Error, conn: &Connection) -> bool {
    matches!(error, rustls::Error::NoCertificatesPresented)
        && matches!(conn, Connection::Server(_))
        && conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
}

/// What the server side of a handshake takes from the line it serves.
#[derive(Clone, Copy)]
pub(crate) struct Reading {
    /// The caller does not ask which protocol ALPN gave.
    pub fixed_protocol: bool,
    /// A client which has closed its side by the time the last of what it sent
    /// is read gets nothing more computed (`option abortonclose`).
    pub abort_on_close: bool,
}

/// Whether `received` goes no further than what OpenSSL reads before it first
/// acts on it: the ClientHello, or else one record. `false` too for what is
/// no record, of which only the header is read.
fn nothing_behind(received: &[u8]) -> bool {
    let (mut at, mut message, mut wanted) = (0, 0, None);
    loop {
        let Some(&[kind, major, _, high, low]) = received.get(at..at + 5) else {
            // Less than a header: more has to come.
            return at >= received.len() || received.get(at + 1).is_none_or(|&m| m == 3);
        };
        if major != 3 {
            return false;
        }
        let length = usize::from(u16::from_be_bytes([high, low]));
        let body = at + 5;
        at = body + length;
        if kind != 22 {
            return received.len() <= at;
        }
        // The header of the message says how long it is.
        if wanted.is_none() {
            wanted = received.get(body + 1..body + 4).map(|n| {
                4 + usize::from(n[0]) * 65536 + usize::from(n[1]) * 256 + usize::from(n[2])
            });
        }
        message += length;
        if received.len() <= at || wanted.is_some_and(|w| message >= w) {
            return received.len() <= at;
        }
    }
}

#[cfg(test)]
#[test]
fn what_is_behind_a_client_hello() {
    let hello = [22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3];
    assert!(nothing_behind(&hello));
    assert!(nothing_behind(&hello[..3]));
    assert!(nothing_behind(&hello[..8]));
    assert!(!nothing_behind(
        &[&hello[..], &[20, 3, 3, 0, 1, 1]].concat()
    ));
    // In two records.
    let split = [22, 3, 1, 0, 4, 1, 0, 0, 2, 22, 3, 1, 0, 2, 3, 3];
    assert!(nothing_behind(&split));
    assert!(!nothing_behind(&[&split[..], &[23]].concat()));
    assert!(nothing_behind(&[21, 3, 3, 0, 2, 2, 48]));
    assert!(!nothing_behind(b"GET / HTTP/1.1\r\n"));
}

/// The server side of a handshake on `io`. `choose` gives the configuration
/// for the ClientHello, which it also sees as it arrived, or the number of the
/// alert that refuses it. Cancelling it leaves the connection unusable.
///
/// With early data the connection is handed over as soon as some of it has
/// arrived and the protocol is known, by ALPN or because `fixed_protocol` says
/// that the caller does not ask: the handshake then ends with the reads and
/// writes that follow. C: ssl_sock_io_cb(), ha_ssl_read()
pub(crate) async fn accept<C: Into<Choice>>(
    io: &AsyncFd<Socket>,
    transcript: &mut Transcript,
    reading: Reading,
    choose: impl FnOnce(&ClientHello<'_>, &[u8]) -> Result<C, u8>,
) -> Result<Tls, HandshakeError> {
    let socket = io.get_ref();
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        let read = loop {
            let mut guard = io.readable().await.map_err(|error| HandshakeError::Io {
                error,
                hello: false,
            })?;
            turn::turn().await;
            // A connection which is reset by now gets nothing computed: what
            // had arrived could still be read.
            if let Ok(Some(error)) = socket.take_error() {
                return Err(HandshakeError::Io {
                    error,
                    hello: false,
                });
            }
            let received = &mut transcript.received;
            let read = guard.try_io(|io| {
                acceptor.read_tls(&mut Recorded {
                    wire: Wire {
                        socket: io.get_ref(),
                        more: false,
                    },
                    into: Some(received),
                    frame: None,
                })
            });
            match read {
                Ok(Ok(read)) => break read,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => {
                    return Err(HandshakeError::Io {
                        error,
                        hello: false,
                    });
                }
                Err(_would_block) => {}
            }
        };
        // C looks behind each read for the peer's end, and takes what it has
        // read with it for nothing.
        if reading.abort_on_close
            && read > 0
            && nothing_behind(&transcript.received)
            && ended(socket)
        {
            return Err(HandshakeError::Closed { hello: false });
        }
        let first = transcript
            .received
            .get(..FIRST)
            .unwrap_or(&transcript.received);
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) if read == 0 => return Err(HandshakeError::Closed { hello: false }),
            Ok(None) => {}
            Err((error, mut alert)) => {
                if old_version(first) {
                    plain_alert(socket, 70);
                    return Err(HandshakeError::OldVersion);
                }
                if let Some(minor) = not_hello(first) {
                    // Where the client is gone already, OpenSSL only sees that.
                    if ended(socket) {
                        return Err(HandshakeError::Closed { hello: false });
                    }
                    let alert = [21, 3, minor, 0, 2, 2, 10];
                    let _ = socket.send_with_flags(&alert, libc::MSG_NOSIGNAL);
                } else {
                    let _ = alert.write_all(&mut Wire {
                        socket,
                        more: false,
                    });
                }
                let first = first.to_vec();
                return Err(HandshakeError::Tls { error, first });
            }
        }
    };
    let first = transcript
        .received
        .get(..FIRST)
        .unwrap_or(&transcript.received)
        .to_vec();
    if old_version(&first) {
        plain_alert(socket, 70);
        return Err(HandshakeError::OldVersion);
    }
    let choice = match choose(&accepted.client_hello(), &transcript.received) {
        Ok(choice) => choice.into(),
        Err(alert) => {
            plain_alert(socket, alert);
            return Err(HandshakeError::Refused);
        }
    };
    let Choice {
        mut config,
        abandon,
    } = choice;
    // `ktls on`, which the configuration says by having the keys let out.
    let kernel = config.enable_secret_extraction.then(|| {
        let mut with = (*config).clone();
        let traffic = kernel::Traffic::new(with.key_log.clone());
        with.key_log = traffic.clone();
        config = Arc::new(with);
        let mut frame = kernel::Frame::default();
        frame.took(&transcript.received);
        Box::new(kernel::Wanted {
            frame,
            traffic,
            client: false,
            read: false,
        })
    });
    let conn = match accepted.into_connection(config) {
        Ok(conn) => conn,
        Err((error, mut alert)) => {
            let _ = alert.write_all(&mut Wire {
                socket,
                more: false,
            });
            return Err(HandshakeError::Tls { error, first });
        }
    };
    let mut tls = Tls::new(Connection::Server(conn));
    // The transcript holds all that was read so far, unless it is full.
    tls.kernel = kernel.filter(|_| transcript.received.len() < TRANSCRIPT);
    // What arrived with the ClientHello, early data above all.
    if let Err(error) = tls.conn.process_new_packets() {
        let _ = tls.try_flush(socket);
        return Err(HandshakeError::Tls { error, first });
    }
    if abandon {
        let _ = tls.try_flush(socket);
        return Err(HandshakeError::Abandoned);
    }
    tls.take_early();
    finish(io, &mut tls, first, transcript, Some(reading)).await?;
    Ok(tls)
}

/// The connection of `config`. One which cannot say hello tells the server
/// with an alert, as OpenSSL does (`hap_tls::client::STILLBORN`).
fn client_side(
    io: &AsyncFd<Socket>,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
) -> Result<(ClientConnection, Option<Box<kernel::Wanted>>), HandshakeError> {
    let stillborn = config.max_fragment_size == Some(1);
    let mut config = config;
    let kernel = config.enable_secret_extraction.then(|| {
        let mut with = (*config).clone();
        let traffic = kernel::Traffic::new(with.key_log.clone());
        with.key_log = traffic.clone();
        config = Arc::new(with);
        Box::new(kernel::Wanted {
            frame: kernel::Frame::default(),
            traffic,
            client: true,
            read: false,
        })
    });
    let conn = ClientConnection::new(config, name).map_err(|error| {
        if stillborn {
            // The record has the version of a first flight.
            let alert = [21, 3, 1, 0, 2, 2, 80];
            let _ = io.get_ref().send_with_flags(&alert, libc::MSG_NOSIGNAL);
        }
        HandshakeError::Tls {
            error,
            first: Vec::new(),
        }
    })?;
    Ok((conn, kernel))
}

/// The client side of a handshake on `io`, which calls the server `name`.
/// Cancelling it leaves the connection unusable, and in `transcript` what had
/// passed.
pub(crate) async fn connect(
    io: &AsyncFd<Socket>,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    transcript: &mut Transcript,
) -> Result<Tls, HandshakeError> {
    // The ClientHello is made in a turn too.
    turn::turn().await;
    let (conn, kernel) = client_side(io, config, name)?;
    let mut tls = Tls::new(Connection::Client(conn));
    tls.kernel = kernel;
    finish(io, &mut tls, Vec::new(), transcript, None).await?;
    Ok(tls)
}

/// The client side of a handshake which begins with what is written first,
/// as early data as far as the session allows. It ends with the reads and
/// writes that follow, and `done` is told how. Where the session allows none
/// and `without` says to wait, it is made here as by [`connect`] and the
/// answer is none; else whether early data can be sent.
pub(crate) async fn connect_early(
    io: &AsyncFd<Socket>,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    transcript: &mut Transcript,
    without: Without,
    done: Completion,
) -> Result<(Tls, Option<bool>), HandshakeError> {
    turn::turn().await;
    let (mut conn, kernel) = client_side(io, config, name)?;
    let early = conn.early_data().is_some();
    let mut tls = Tls::new(Connection::Client(conn));
    tls.kernel = kernel;
    if !early && without == Without::Wait {
        finish(io, &mut tls, Vec::new(), transcript, None).await?;
        return Ok((tls, None));
    }
    tls.pending = Some(Box::new(Pending {
        done: Some(done),
        client: Some(Sending {
            unsent: true,
            sent: false,
            without,
            held: Vec::new(),
            transcript: Transcript::default(),
        }),
        ..Pending::default()
    }));
    Ok((tls, Some(early)))
}

/// What reads and writes say once early data has been refused.
fn refusal() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "early data refused")
}

/// Exchanges the rest of the handshake, the tickets included.
async fn finish(
    io: &AsyncFd<Socket>,
    tls: &mut Tls,
    first: Vec<u8>,
    transcript: &mut Transcript,
    server: Option<Reading>,
) -> Result<(), HandshakeError> {
    let io_error = |error| HandshakeError::Io { error, hello: true };
    loop {
        let sent = &mut transcript.sent;
        std::future::poll_fn(|cx| tls.poll_flush_keeping(cx, io, false, Some(&mut *sent)))
            .await
            .map_err(io_error)?;
        if !tls.conn.is_handshaking() {
            if let Some(early) = &tls.taken {
                early.finish();
            }
            return Ok(());
        }
        let read = if let Some(reading) = server
            && !tls.early.is_empty()
            && (reading.fixed_protocol || tls.conn.alpn_protocol().is_some())
        {
            // What has arrived already is read first: early data above the
            // limit, or an end behind it, leaves nothing to hand over.
            match read_handshake(tls, io.get_ref(), transcript) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tls.pending = Some(Box::default());
                    return Ok(());
                }
                read => Ok(read),
            }
        } else {
            let mut guard = io.readable().await.map_err(io_error)?;
            turn::turn().await;
            // Before each step, as before the first: a connection which is
            // reset by now has only failed its handshake.
            if let Ok(Some(_)) = io.get_ref().take_error() {
                return Err(HandshakeError::Closed { hello: true });
            }
            guard.try_io(|io| read_handshake(tls, io.get_ref(), transcript))
        };
        match read {
            Ok(Ok(0)) => return Err(HandshakeError::Closed { hello: true }),
            Ok(Ok(_)) => {
                // The last of what came with the peer's end is not looked at
                // (`Reading::abort_on_close`): an alert, or the rest of the
                // handshake with no data behind it.
                let behind = server.is_some_and(|r| r.abort_on_close) && ended(io.get_ref());
                let closed = HandshakeError::Closed { hello: true };
                match tls.conn.process_new_packets() {
                    Err(rustls::Error::AlertReceived(_)) if behind => return Err(closed),
                    Err(error) => {
                        if no_certificate_before_13(&error, &tls.conn) {
                            plain_alert(io.get_ref(), 40);
                        } else {
                            let _ = tls.try_flush(io.get_ref());
                        }
                        return Err(HandshakeError::Tls { error, first });
                    }
                    Ok(state) => {
                        tls.take_early();
                        if behind
                            && state.plaintext_bytes_to_read() == 0
                            && !state.peer_has_closed()
                            && tls.early.is_empty()
                        {
                            return Err(closed);
                        }
                    }
                }
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(error)) => return Err(io_error(error)),
            Err(_would_block) => {}
        }
    }
}

/// One read of a handshake, which `transcript` keeps.
fn read_handshake(
    tls: &mut Tls,
    socket: &Socket,
    transcript: &mut Transcript,
) -> io::Result<usize> {
    tls.conn.read_tls(&mut Recorded {
        wire: Wire {
            socket,
            more: false,
        },
        into: Some(&mut transcript.received),
        frame: tls.kernel.as_mut().map(|k| &mut k.frame),
    })
}

impl Tls {
    fn new(mut conn: Connection) -> Tls {
        conn.set_buffer_limit(Some(2 * PIECE));
        Tls {
            conn,
            unreported: 0,
            eof: false,
            closing: false,
            early: VecDeque::new(),
            taken: None,
            pending: None,
            refused: false,
            deaf: false,
            kernel: None,
            _guard: None,
            watch: None,
        }
    }

    /// The handshake in which early data was taken, if it was.
    pub(crate) fn early_data(&self) -> Option<&Arc<EarlyData>> {
        self.taken.as_ref()
    }

    /// Has `done` told how the handshake ends, if it has not yet.
    pub(crate) fn on_completion(&mut self, done: Completion) -> Result<(), Completion> {
        match &mut self.pending {
            Some(pending) => {
                pending.done = Some(done);
                Ok(())
            }
            None => Err(done),
        }
    }

    pub(crate) fn set_guard(&mut self, guard: Box<dyn Any + Send>) {
        self._guard = Some(guard);
    }
}

/// The TLS of a connection: its records are done here, or by the kernel.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "it is held in a box, which a second one would only lengthen"
)]
pub(crate) enum Layer {
    User(Tls),
    Kernel(Box<Kept>),
}

/// What is left of a connection whose records the kernel does.
pub(crate) struct Kept {
    records: kernel::Records,
    client: bool,
    alpn: Option<Vec<u8>>,
    taken: Option<Arc<EarlyData>>,
    _guard: Option<Box<dyn Any + Send>>,
    /// Of the kernel's records only the end is told.
    _watch: Option<Box<Watching>>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kept").finish_non_exhaustive()
    }
}

impl Tls {
    /// Whether nothing is left here of what has passed, and the kernel may go
    /// on from where rustls is.
    fn may_hand_over(&mut self) -> bool {
        let Some(kernel) = &self.kernel else {
            return false;
        };
        (!kernel.client || kernel.read)
            && kernel.frame.at_boundary()
            && !self.conn.is_handshaking()
            && !self.conn.wants_write()
            && self.pending.is_none()
            && self.early.is_empty()
            && self.unreported == 0
            && !(self.closing || self.eof || self.deaf || self.refused)
            && self
                .conn
                .process_new_packets()
                .is_ok_and(|state| state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed())
    }

    fn offer(&self) -> Option<kernel::Offer> {
        let version = match self.conn.protocol_version()? {
            ProtocolVersion::TLSv1_2 => 0x0303,
            ProtocolVersion::TLSv1_3 => 0x0304,
            _ => return None,
        };
        Some(kernel::Offer {
            suite: self.conn.negotiated_cipher_suite()?,
            version,
        })
    }
}

impl Layer {
    /// Hands the connection to the kernel, if it is to be and can be now.
    fn hand_over(&mut self, socket: &Socket) {
        let Layer::User(tls) = self else {
            return;
        };
        if !tls.may_hand_over() {
            return;
        }
        let Some(offer) = tls.offer().filter(|offer| offer.attach(socket)) else {
            // As C, which goes on in user space and says nothing.
            tls.kernel = None;
            return;
        };
        let Some(wanted) = tls.kernel.take() else {
            return;
        };
        let records = kernel::Records::new(&offer, wanted.client, &wanted.traffic);
        let gone = Layer::Kernel(Box::new(Kept {
            records,
            client: wanted.client,
            alpn: tls.conn.alpn_protocol().map(<[u8]>::to_vec),
            taken: tls.taken.take(),
            _guard: tls._guard.take(),
            _watch: tls.watch.take(),
        }));
        let Layer::User(tls) = std::mem::replace(self, gone) else {
            return;
        };
        let Layer::Kernel(kept) = self else {
            return;
        };
        let secrets = match tls.conn {
            Connection::Client(c) => c.dangerous_extract_secrets(),
            Connection::Server(c) => c.dangerous_extract_secrets(),
        };
        match secrets {
            Ok(secrets) => kept.records.start(socket, secrets),
            // Not reached: the conditions above are those of rustls.
            Err(_) => kept.records.lost(),
        }
    }

    /// Whether the connection is to be, or has been, handed to the kernel.
    pub(crate) fn may_splice(&self) -> bool {
        match self {
            Layer::User(tls) => tls.kernel.is_some(),
            Layer::Kernel(_) => true,
        }
    }

    pub(crate) fn kernel_has_it(&self) -> bool {
        matches!(self, Layer::Kernel(_))
    }

    pub(crate) fn is_client(&self) -> bool {
        match self {
            Layer::User(tls) => matches!(tls.connection(), Connection::Client(_)),
            Layer::Kernel(kept) => kept.client,
        }
    }

    /// What rustls says of the connection, as long as it has it.
    pub(crate) fn connection(&self) -> Option<&Connection> {
        match self {
            Layer::User(tls) => Some(tls.connection()),
            Layer::Kernel(_) => None,
        }
    }

    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Layer::User(tls) => tls.connection().alpn_protocol(),
            Layer::Kernel(kept) => kept.alpn.as_deref(),
        }
    }

    pub(crate) fn early_data(&self) -> Option<&Arc<EarlyData>> {
        match self {
            Layer::User(tls) => tls.early_data(),
            Layer::Kernel(kept) => kept.taken.as_ref(),
        }
    }

    pub(crate) fn on_completion(&mut self, done: Completion) -> Result<(), Completion> {
        match self {
            Layer::User(tls) => tls.on_completion(done),
            Layer::Kernel(_) => Err(done),
        }
    }

    pub(crate) fn watch(&mut self, watch: Watch) {
        if let Layer::User(tls) = self {
            tls.watch(watch);
        }
    }

    pub(crate) fn set_guard(&mut self, guard: Box<dyn Any + Send>) {
        match self {
            Layer::User(tls) => tls.set_guard(guard),
            Layer::Kernel(kept) => kept._guard = Some(guard),
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.hand_over(io.get_ref());
        match self {
            Layer::User(tls) => tls.poll_read(cx, io, buf),
            Layer::Kernel(kept) => kept.records.poll_read(cx, io, buf),
        }
    }

    pub(crate) fn try_read(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
        self.hand_over(socket);
        match self {
            Layer::User(tls) => tls.try_read(socket, buf),
            Layer::Kernel(kept) => kept.records.try_read(socket, buf),
        }
    }

    /// Whether a read would not need the socket.
    pub(crate) fn readable_now(&mut self) -> bool {
        match self {
            Layer::User(tls) => tls.readable_now(),
            Layer::Kernel(kept) => kept.records.ended(),
        }
    }

    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        data: &[u8],
        more: bool,
    ) -> Poll<io::Result<usize>> {
        self.hand_over(io.get_ref());
        match self {
            Layer::User(tls) => tls.poll_write(cx, io, data, more),
            Layer::Kernel(kept) => kept.records.poll_write(cx, io, data, more),
        }
    }

    pub(crate) fn close_notify(&mut self, socket: &Socket) {
        match self {
            Layer::User(tls) => tls.close_notify(socket),
            Layer::Kernel(kept) => kept.records.close_notify(socket),
        }
    }
}

#[cfg(test)]
mod tests;
