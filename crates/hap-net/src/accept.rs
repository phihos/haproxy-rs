//! Accepting connections.

use std::io;
use std::os::fd::AsFd as _;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hap_core::addr::Address;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

use crate::listen::Receiver;
use crate::sockaddr::{Peer, from_sockaddr};
use crate::sockpair::recv_fd;
use crate::sys::{self, errno};
use crate::transport::{Detached, Transport};

#[derive(Debug, Clone, Default)]
pub struct AcceptOptions {
    /// Descriptors from this one on are refused (`global.maxsock`).
    pub max_fd: Option<RawFd>,
    /// `harden.reject-privileged-ports.tcp reject`.
    pub reject_privileged_ports: bool,
    /// The master marks what it accepts close-on-exec.
    pub cloexec: bool,
}

#[derive(Debug)]
pub struct Accepted {
    pub transport: Transport,
    /// The client as `accept()` names it. A `sockpair@` client is a UNIX one
    /// without a path.
    pub peer: Peer,
}

/// Why nothing was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptError {
    /// `EINTR` or `ECONNABORTED`.
    Interrupted,
    /// The listening socket was shut down.
    Closed,
    /// `ENFILE`.
    SystemFdLimit,
    /// `EMFILE`.
    ProcessFdLimit,
    /// `ENOBUFS` or `ENOMEM`.
    Memory,
    /// The descriptor is beyond the limit; the connection was closed.
    MaxSock,
    /// The client used a privileged port; the connection was closed.
    PrivilegedPort,
    Other(i32),
}

/// What the accept loop does about an error (`CO_AC_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptAction {
    Retry,
    /// Let other tasks run for a moment.
    Yield,
    /// Stop accepting for a while.
    Pause,
}

impl AcceptError {
    fn from_errno(code: i32) -> Self {
        match code {
            libc::EINTR | libc::ECONNABORTED => Self::Interrupted,
            libc::EINVAL => Self::Closed,
            libc::ENFILE => Self::SystemFdLimit,
            libc::EMFILE => Self::ProcessFdLimit,
            libc::ENOBUFS | libc::ENOMEM => Self::Memory,
            other => Self::Other(other),
        }
    }

    fn io(error: io::Error) -> Self {
        Self::from_errno(errno(&error))
    }

    pub fn action(self) -> AcceptAction {
        match self {
            Self::Interrupted => AcceptAction::Retry,
            Self::Other(_) => AcceptAction::Yield,
            _ => AcceptAction::Pause,
        }
    }

    /// A lack of resources that may pass.
    pub fn is_exhaustion(self) -> bool {
        matches!(
            self,
            Self::SystemFdLimit | Self::ProcessFdLimit | Self::Memory
        )
    }

    /// The `LOG_EMERG` line of the proxy, if there is one.
    pub fn log_message(self, proxy: &str, actconn: u32, maxsock: i32) -> Option<String> {
        Some(match self {
            Self::SystemFdLimit => format!(
                "Proxy {proxy} reached system FD limit (actconn={actconn}). Please check system tunables."
            ),
            Self::ProcessFdLimit => format!(
                "Proxy {proxy} reached process FD limit (maxsock={maxsock}). Please check 'ulimit-n' and restart."
            ),
            Self::Memory => format!(
                "Proxy {proxy} reached system memory limit (actconn={actconn}). Please check system tunables."
            ),
            Self::MaxSock => format!(
                "Proxy {proxy} reached the configured maximum connection limit. Please check the global 'maxconn' value."
            ),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Inet,
    Unix,
    Sockpair,
}

/// A connection that waits to be accepted. Dropping it leaves it waiting.
pub struct Pending<'a> {
    listener: &'a Listener,
    guard: AsyncFdReadyGuard<'a, Arc<Socket>>,
}

impl Pending<'_> {
    /// Takes the connection, without blocking. `None` if another one has.
    pub fn accept(self, options: &AcceptOptions) -> Option<Result<Accepted, AcceptError>> {
        let inet = self.listener.kind == Kind::Inet;
        Some(self.take(options)?.and_then(|(socket, peer)| {
            Ok(Accepted {
                transport: Transport::new(socket, inet).map_err(AcceptError::io)?,
                peer,
            })
        }))
    }

    /// Whether nothing waits after all, as tokio's readiness may still say
    /// once the last connection has been taken. It then waits for the next.
    pub fn is_spent(&mut self) -> bool {
        let fd = self.listener.io.get_ref().as_fd();
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
        let spent = poll(&mut fds, PollTimeout::ZERO) == Ok(0);
        if spent {
            // As after an accept which would block, see [`Listener::is_stale`].
            if self.guard.ready().is_read_closed() {
                self.listener.stale.store(true, Ordering::Relaxed);
            }
            self.guard.clear_ready();
        }
        spent
    }

    /// Like [`Pending::accept`], for a connection which another thread may
    /// get: it is not registered with any runtime yet ([`Detached::attach`]).
    pub fn accept_detached(
        self,
        options: &AcceptOptions,
    ) -> Option<Result<(Detached, Peer), AcceptError>> {
        let inet = self.listener.kind == Kind::Inet;
        Some(
            self.take(options)?
                .map(|(socket, peer)| (Detached::new(socket, inet), peer)),
        )
    }

    fn take(mut self, options: &AcceptOptions) -> Option<Result<(Socket, Peer), AcceptError>> {
        let listener = self.listener;
        let read_closed = self.guard.ready().is_read_closed();
        match self
            .guard
            .try_io(|io| listener.accept_now(io.get_ref(), options))
        {
            Ok(Ok(accepted)) => Some(listener.finish(accepted, options)),
            Ok(Err(error)) => Some(Err(AcceptError::io(error))),
            Err(_would_block) => {
                if read_closed {
                    listener.stale.store(true, Ordering::Relaxed);
                }
                None
            }
        }
    }
}

/// A listening socket registered with the thread's runtime.
#[derive(Debug)]
pub struct Listener {
    io: AsyncFd<Arc<Socket>>,
    kind: Kind,
    stale: AtomicBool,
}

impl Listener {
    /// Takes a receiver that listens. Must be called within a runtime.
    pub fn new(receiver: Receiver) -> io::Result<Self> {
        let kind = match receiver.endpoint.address {
            Address::V4(_) | Address::V6(_) => Kind::Inet,
            Address::Sockpair(_) => Kind::Sockpair,
            _ => Kind::Unix,
        };
        // SAFETY: the `Socket` owns its descriptor and is never replaced, and
        // the `AsyncFd` holds it, so it stays open and the same as long.
        let io = unsafe { AsyncFd::register_with_interest(receiver.socket, Interest::READABLE) }?;
        let stale = AtomicBool::new(false);
        Ok(Self { io, kind, stale })
    }

    /// Whether the readiness can no longer be trusted, and the socket is to be
    /// registered anew. A socket which was disconnected while it was watched
    /// has been reported closed for reading, which tokio never takes back:
    /// once it listens again it stays ready although nothing waits.
    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    pub fn local_address(&self) -> io::Result<Peer> {
        Ok(from_sockaddr(&self.io.get_ref().local_addr()?))
    }

    /// Waits for the next connection. `AcceptError::Closed` once the listener
    /// [is stale](Listener::is_stale).
    pub async fn accept(&self, options: &AcceptOptions) -> Result<Accepted, AcceptError> {
        loop {
            let pending = self.pending().await.map_err(AcceptError::io)?;
            if let Some(accepted) = pending.accept(options) {
                return accepted;
            }
            if self.is_stale() {
                return Err(AcceptError::Closed);
            }
        }
    }

    /// Waits until a connection is there to be accepted, without taking it.
    pub async fn pending(&self) -> io::Result<Pending<'_>> {
        let guard = self.io.readable().await?;
        Ok(Pending {
            listener: self,
            guard,
        })
    }

    fn finish(
        &self,
        accepted: (Option<Socket>, Peer),
        options: &AcceptOptions,
    ) -> Result<(Socket, Peer), AcceptError> {
        let (socket, peer) = accepted;
        let Some(socket) = socket else {
            return Err(AcceptError::Closed);
        };
        if self.kind != Kind::Sockpair {
            if options.max_fd.is_some_and(|max| socket.as_raw_fd() >= max) {
                return Err(AcceptError::MaxSock);
            }
            if options.reject_privileged_ports && (1..1024).contains(&peer.port) {
                return Err(AcceptError::PrivilegedPort);
            }
        }
        Ok((socket, peer))
    }

    fn accept_now(
        &self,
        listener: &Socket,
        options: &AcceptOptions,
    ) -> io::Result<(Option<Socket>, Peer)> {
        if self.kind == Kind::Sockpair {
            let socket = recv_fd(listener.as_raw_fd())?.map(Socket::from);
            if let Some(socket) = &socket {
                socket.set_nonblocking(true)?;
                if options.cloexec {
                    socket.set_cloexec(true)?;
                }
            }
            let peer = Peer {
                address: Address::Unix(Vec::new()),
                port: 0,
            };
            return Ok((socket, peer));
        }
        let cloexec = if options.cloexec {
            libc::SOCK_CLOEXEC
        } else {
            0
        };
        let (socket, peer) = listener.accept4(libc::SOCK_NONBLOCK | cloexec)?;
        Ok((Some(socket), from_sockaddr(&peer)))
    }
}

impl AsRawFd for Listener {
    fn as_raw_fd(&self) -> RawFd {
        self.io.get_ref().as_raw_fd()
    }
}

/// The text of an unexpected accept error, for diagnostics.
impl std::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = match self {
            Self::Interrupted => libc::EINTR,
            Self::Closed => libc::EINVAL,
            Self::SystemFdLimit => libc::ENFILE,
            Self::ProcessFdLimit | Self::MaxSock => libc::EMFILE,
            Self::Memory => libc::ENOMEM,
            Self::PrivilegedPort => libc::EPERM,
            Self::Other(code) => *code,
        };
        f.write_str(&sys::strerror(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let error = AcceptError::from_errno(code);
            assert!(error.is_exhaustion());
            assert_eq!(error.action(), AcceptAction::Pause);
        }
        let error = AcceptError::from_errno(libc::ECONNABORTED);
        assert_eq!(error.action(), AcceptAction::Retry);
        let error = AcceptError::from_errno(libc::EPERM);
        assert_eq!(error.action(), AcceptAction::Yield);
        assert!(!error.is_exhaustion());
    }
}
