//! The socket of a [`Transport`](crate::Transport) and its registration with the runtime, which is made when
//! something first has to be waited for.

use std::fmt;
use std::io;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

/// The socket as the registration has it: the same descriptor, which it does not close.
pub(crate) struct Alias(ManuallyDrop<Socket>);

impl Deref for Alias {
    type Target = Socket;

    fn deref(&self) -> &Socket {
        &self.0
    }
}

impl AsRawFd for Alias {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

pub(crate) type Ready<'a> = AsyncFdReadyGuard<'a, Alias>;

/// A connection which is answered at once never has to be registered: C asks its poller for a connection only
/// once a read or a write would block, and a registration costs two system calls and a turn of the poller.
pub(crate) struct Fd {
    /// Before `socket`, which has to stay open for as long as this is registered.
    polled: OnceLock<AsyncFd<Alias>>,
    socket: Socket,
}

impl fmt::Debug for Fd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.socket.fmt(f)
    }
}

impl Fd {
    pub(crate) fn new(socket: Socket) -> Fd {
        Fd {
            polled: OnceLock::new(),
            socket,
        }
    }

    pub(crate) fn get_ref(&self) -> &Socket {
        &self.socket
    }

    pub(crate) fn is_registered(&self) -> bool {
        self.polled.get().is_some()
    }

    /// Registers with the runtime of the calling thread, if that has not been done.
    pub(crate) fn polled(&self) -> io::Result<&AsyncFd<Alias>> {
        if let Some(polled) = self.polled.get() {
            return Ok(polled);
        }
        // SAFETY: the descriptor is that of `socket`, which is open for as long as this `Fd`; the `ManuallyDrop`
        // keeps the second `Socket` from closing it.
        let alias = Alias(ManuallyDrop::new(unsafe {
            Socket::from_raw_fd(self.socket.as_raw_fd())
        }));
        // SAFETY: the descriptor stays open and the same until the `AsyncFd` is dropped, which is before `socket`.
        let polled = unsafe { AsyncFd::register(alias) }?;
        Ok(self.polled.get_or_init(|| polled))
    }

    pub(crate) fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<Ready<'_>>> {
        self.polled()?.poll_read_ready(cx)
    }

    pub(crate) fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<Ready<'_>>> {
        self.polled()?.poll_write_ready(cx)
    }

    pub(crate) async fn writable(&self) -> io::Result<Ready<'_>> {
        self.polled()?.writable().await
    }

    pub(crate) async fn readable(&self) -> io::Result<Ready<'_>> {
        self.polled()?.readable().await
    }

    pub(crate) async fn async_io<R>(
        &self,
        interest: Interest,
        mut f: impl FnMut(&Socket) -> io::Result<R>,
    ) -> io::Result<R> {
        self.polled()?.async_io(interest, |alias| f(alias)).await
    }

    /// The socket, off the runtime.
    pub(crate) fn into_inner(self) -> Socket {
        let Fd { polled, socket } = self;
        drop(polled);
        socket
    }
}

/// By descriptor, what `show sess all` and `show fd` tell of the connection which has it (`fd.state`). Blocks are
/// made as descriptors come into use; a new connection begins anew.
static NOTES: [OnceLock<Box<[AtomicU8]>>; 4096] = [const { OnceLock::new() }; 4096];
const PER_BLOCK: usize = 4096;

pub(crate) struct Notes;

impl Notes {
    pub(crate) const POLLED_IN: u8 = 1;
    pub(crate) const WRITE_BLOCKED: u8 = 2;
    pub(crate) const READ_FULL: u8 = 4;

    fn slot(fd: RawFd) -> Option<&'static AtomicU8> {
        let fd = usize::try_from(fd).ok()?;
        let block = NOTES.get(fd / PER_BLOCK)?;
        let block = block.get_or_init(|| (0..PER_BLOCK).map(|_| AtomicU8::new(0)).collect());
        block.get(fd % PER_BLOCK)
    }

    pub(crate) fn begin(fd: RawFd) {
        if let Some(slot) = Notes::slot(fd) {
            slot.store(0, Ordering::Relaxed);
        }
    }

    /// Only the thread which has the connection changes what is noted of it.
    pub(crate) fn set(fd: RawFd, bit: u8, on: bool) {
        if let Some(slot) = Notes::slot(fd) {
            let old = slot.load(Ordering::Relaxed);
            let new = if on { old | bit } else { old & !bit };
            if new != old {
                slot.store(new, Ordering::Relaxed);
            }
        }
    }
}

/// What has happened on the connection of a descriptor.
#[derive(Debug, Clone, Copy, Default)]
pub struct FdNotes {
    /// Input has had to be waited for (`FD_POLL_IN`). For TLS it is the handshake which says so, and this is not
    /// asked.
    pub polled_in: bool,
    /// Output waits for room (`FD_EV_ACTIVE_W` without `FD_EV_READY_W`).
    pub write_blocked: bool,
    /// The last read filled its room, and none has found the socket empty since (`FD_EV_READY_R`).
    pub read_full: bool,
}

pub fn fd_notes(fd: RawFd) -> FdNotes {
    let bits = Notes::slot(fd).map_or(0, |slot| slot.load(Ordering::Relaxed));
    FdNotes {
        polled_in: bits & Notes::POLLED_IN != 0,
        write_blocked: bits & Notes::WRITE_BLOCKED != 0,
        read_full: bits & Notes::READ_FULL != 0,
    }
}
