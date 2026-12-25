//! TLS between a [`Transport`] and its socket: the handshake, and the records
//! of the data that the transport's users read and write.
//! C: ssl_sock.c: ssl_sock_handshake(), ssl_sock_to_buf(),
//! ssl_sock_from_buf(), ssl_sock_shutw()
//!
//! Nothing is taken from a writer before its records are out, so that a
//! connection which is left alone has nothing waiting here, and one call
//! holds at most one piece of [`PIECE`] bytes.

use std::any::Any;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rustls::pki_types::ServerName;
use rustls::server::{Acceptor, ClientHello};
use rustls::{ClientConfig, ClientConnection, Connection, ServerConfig};
use socket2::Socket;
use tokio::io::ReadBuf;
use tokio::io::unix::AsyncFd;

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
}

impl Read for Recorded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.wire.read(buf)?;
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
        self.socket.send_with_flags(buf, self.flags())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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
    /// Held as long as the connection lives, for the caller's accounting.
    _guard: Option<Box<dyn Any + Send>>,
}

/// An error of the TLS layer, as an I/O error.
fn broken(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl Tls {
    /// Writes records until nothing is left or the socket is full.
    fn try_flush(&mut self, socket: &Socket) -> io::Result<()> {
        while self.conn.wants_write() {
            let mut wire = Wire {
                socket,
                more: false,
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
            let written = guard.try_io(|io| {
                conn.write_tls(&mut Recorded {
                    wire: Wire {
                        socket: io.get_ref(),
                        more,
                    },
                    into: sent.as_deref_mut(),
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

    /// What can be read without the socket: data, or the end.
    fn buffered(&mut self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        match self.conn.reader().read(buf) {
            Ok(n) => {
                self.eof |= n == 0;
                Some(Ok(n))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.eof.then_some(Ok(0)),
            // The peer closed without `close_notify`, which C takes as the
            // end all the same.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Some(Ok(0)),
            Err(e) => Some(Err(e)),
        }
    }

    /// Handles the records `read_tls` has taken.
    fn process(&mut self, read: usize, socket: &Socket) -> io::Result<()> {
        self.eof |= read == 0;
        match self.conn.process_new_packets() {
            Ok(_) => self.try_flush(socket).or(Ok(())),
            Err(e) => {
                // The alert, if it goes out at once.
                let _ = self.try_flush(socket);
                Err(broken(e))
            }
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(read) = self.buffered(buf.initialize_unfilled()) {
                buf.advance(read?);
                return Poll::Ready(Ok(()));
            }
            let mut guard = ready!(io.poll_read_ready(cx))?;
            let conn = &mut self.conn;
            let read = guard.try_io(|io| {
                conn.read_tls(&mut Wire {
                    socket: io.get_ref(),
                    more: false,
                })
            });
            match read {
                Ok(Ok(read)) => self.process(read, io.get_ref())?,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => {}
            }
        }
    }

    /// Reads what has arrived: `WouldBlock` if there is nothing.
    pub(crate) fn try_read(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(read) = self.buffered(buf) {
                return read;
            }
            let read = self.conn.read_tls(&mut Wire {
                socket,
                more: false,
            })?;
            self.process(read, socket)?;
        }
    }

    /// Whether a read would not need the socket.
    pub(crate) fn readable_now(&mut self) -> bool {
        self.eof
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
        ready!(self.poll_flush(cx, io, more))?;
        if self.unreported > 0 {
            let done = std::mem::take(&mut self.unreported);
            return Poll::Ready(Ok(done.min(data.len())));
        }
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let piece = data.get(..PIECE).unwrap_or(data);
        let taken = self.conn.writer().write(piece)?;
        let more = more || taken < data.len();
        match self.poll_flush(cx, io, more) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(taken)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                self.unreported = taken;
                Poll::Pending
            }
        }
    }

    /// Sends `close_notify`, as far as the socket takes it at once, as C
    /// does.
    pub(crate) fn close_notify(&mut self, socket: &Socket) {
        if !std::mem::replace(&mut self.closing, true) {
            self.conn.send_close_notify();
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

/// A fatal alert before anything is encrypted.
fn plain_alert(socket: &Socket, description: u8) {
    let _ = socket.send_with_flags(&[21, 3, 3, 0, 2, 2, description], libc::MSG_NOSIGNAL);
}

/// The server side of a handshake on `io`. `choose` gives the configuration
/// for the ClientHello, or the number of the alert that refuses it.
/// Cancelling it leaves the connection unusable.
pub(crate) async fn accept(
    io: &AsyncFd<Socket>,
    transcript: &mut Transcript,
    choose: impl FnOnce(&ClientHello<'_>) -> Result<Arc<ServerConfig>, u8>,
) -> Result<Tls, HandshakeError> {
    let socket = io.get_ref();
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        let read = loop {
            let mut guard = io.readable().await.map_err(|error| HandshakeError::Io {
                error,
                hello: false,
            })?;
            let received = &mut transcript.received;
            let read = guard.try_io(|io| {
                acceptor.read_tls(&mut Recorded {
                    wire: Wire {
                        socket: io.get_ref(),
                        more: false,
                    },
                    into: Some(received),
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
                let _ = alert.write_all(&mut Wire {
                    socket,
                    more: false,
                });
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
    let config = match choose(&accepted.client_hello()) {
        Ok(config) => config,
        Err(alert) => {
            plain_alert(socket, alert);
            return Err(HandshakeError::Refused);
        }
    };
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
    let mut tls = Tls {
        conn: Connection::Server(conn),
        unreported: 0,
        eof: false,
        closing: false,
        _guard: None,
    };
    tls.conn.set_buffer_limit(Some(2 * PIECE));
    finish(io, &mut tls, first, transcript).await?;
    Ok(tls)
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
    let conn = ClientConnection::new(config, name).map_err(|error| HandshakeError::Tls {
        error,
        first: Vec::new(),
    })?;
    let mut tls = Tls {
        conn: Connection::Client(conn),
        unreported: 0,
        eof: false,
        closing: false,
        _guard: None,
    };
    tls.conn.set_buffer_limit(Some(2 * PIECE));
    finish(io, &mut tls, Vec::new(), transcript).await?;
    Ok(tls)
}

/// Exchanges the rest of the handshake, the tickets included.
async fn finish(
    io: &AsyncFd<Socket>,
    tls: &mut Tls,
    first: Vec<u8>,
    transcript: &mut Transcript,
) -> Result<(), HandshakeError> {
    let io_error = |error| HandshakeError::Io { error, hello: true };
    loop {
        let sent = &mut transcript.sent;
        std::future::poll_fn(|cx| tls.poll_flush_keeping(cx, io, false, Some(&mut *sent)))
            .await
            .map_err(io_error)?;
        if !tls.conn.is_handshaking() {
            return Ok(());
        }
        let mut guard = io.readable().await.map_err(io_error)?;
        let conn = &mut tls.conn;
        let received = &mut transcript.received;
        let read = guard.try_io(|io| {
            conn.read_tls(&mut Recorded {
                wire: Wire {
                    socket: io.get_ref(),
                    more: false,
                },
                into: Some(received),
            })
        });
        match read {
            Ok(Ok(0)) => return Err(HandshakeError::Closed { hello: true }),
            Ok(Ok(_)) => {
                if let Err(error) = tls.conn.process_new_packets() {
                    let _ = tls.try_flush(io.get_ref());
                    return Err(HandshakeError::Tls { error, first });
                }
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(error)) => return Err(io_error(error)),
            Err(_would_block) => {}
        }
    }
}

impl Tls {
    pub(crate) fn set_guard(&mut self, guard: Box<dyn Any + Send>) {
        self._guard = Some(guard);
    }
}

#[cfg(test)]
mod tests;
