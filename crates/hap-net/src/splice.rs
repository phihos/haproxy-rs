//! Bytes moved between two sockets through a pipe of the kernel, without
//! being copied to the process (`splice()`), and the pipes which are kept for
//! it.
//! C: raw_sock.c: raw_sock_to_pipe, raw_sock_from_pipe; pipe.c

use crate::fd::Fd;
use crate::meter;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, ready};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, SpliceFFlags, fcntl, splice};
use socket2::Socket;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// `SPLICE_FULL_HINT`: with this much in a pipe it is not filled further.
const FULL_HINT: usize = 16 * 1448;
/// `MAX_SPLICE_AT_ONCE`
const AT_ONCE: u64 = 1 << 30;

#[derive(Debug)]
struct Fds {
    read: OwnedFd,
    write: OwnedFd,
}

/// The pipes of the process: at most `maxpipes` of them, made as they are
/// first needed and then kept.
#[derive(Debug)]
pub struct Pipes {
    max: u32,
    /// `tune.pipesize`; 0 leaves the system's.
    size: u32,
    /// The empty ones which wait for a use.
    free: Mutex<Vec<Fds>>,
    used: AtomicU32,
    kept: AtomicU32,
}

impl Pipes {
    pub fn new(max: u32, size: u32) -> Arc<Pipes> {
        Arc::new(Pipes {
            max,
            size,
            free: Mutex::default(),
            used: AtomicU32::new(0),
            kept: AtomicU32::new(0),
        })
    }

    /// `maxpipes`
    pub fn max(&self) -> u32 {
        self.max
    }

    /// Those which hold data, or are about to.
    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    /// Those which are made and not in use.
    pub fn free(&self) -> u32 {
        self.kept.load(Ordering::Relaxed)
    }

    /// An empty pipe, unless there are `maxpipes` already or the system
    /// gives none.
    pub fn get(self: &Arc<Self>) -> Option<Pipe> {
        let fds = {
            let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
            match free.pop() {
                Some(fds) => {
                    self.kept.fetch_sub(1, Ordering::Relaxed);
                    self.used.fetch_add(1, Ordering::Relaxed);
                    Some(fds)
                }
                None => {
                    // Under the lock, so that no more than allowed are made.
                    if self.used() + self.free() >= self.max {
                        return None;
                    }
                    self.used.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        };
        let fds = match fds {
            Some(fds) => fds,
            None => match self.create() {
                Some(fds) => fds,
                None => {
                    self.used.fetch_sub(1, Ordering::Relaxed);
                    return None;
                }
            },
        };
        Some(Pipe {
            pool: self.clone(),
            fds: Some(fds),
            data: 0,
        })
    }

    fn create(&self) -> Option<Fds> {
        let (read, write) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).ok()?;
        if let Ok(size) = i32::try_from(self.size)
            && size != 0
        {
            // A size the system refuses leaves the one it had.
            let _ = fcntl(&read, FcntlArg::F_SETPIPE_SZ(size));
        }
        Some(Fds { read, write })
    }
}

/// What a look for data of a socket found.
#[derive(Debug)]
pub enum Filled {
    /// This many bytes are in the pipe now.
    Moved(usize),
    /// The peer has closed its sending side.
    Closed,
    /// The socket cannot be spliced from: copy.
    Unsupported,
    Failed(io::Error),
}

/// One pipe in use. Dropped with data in it, it is closed and the data lost;
/// else it goes back to the others.
#[derive(Debug)]
pub struct Pipe {
    pool: Arc<Pipes>,
    fds: Option<Fds>,
    data: usize,
}

impl Pipe {
    /// Bytes in the pipe.
    pub fn len(&self) -> usize {
        self.data
    }

    pub fn is_empty(&self) -> bool {
        self.data == 0
    }

    /// Takes into the empty pipe what has arrived on `from`, `count` bytes at
    /// most, until it has `enough` of them in one go. Waits for the first.
    pub fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &SpliceHandle,
        count: u64,
        enough: usize,
    ) -> Poll<Filled> {
        let Some(from) = from.0.upgrade() else {
            return Poll::Ready(Filled::Closed);
        };
        let Some(fds) = &self.fds else {
            return Poll::Ready(Filled::Unsupported);
        };
        let flags = SpliceFFlags::SPLICE_F_MOVE | SpliceFFlags::SPLICE_F_NONBLOCK;
        let mut count = count.min(AT_ONCE);
        let take = |socket: &Socket, count: u64| {
            let count = usize::try_from(count).unwrap_or(usize::MAX);
            splice(socket, None, &fds.write, None, count, flags)
        };
        // The first one says whether there is anything.
        let first = loop {
            let mut guard = match ready!(from.poll_read_ready(cx)) {
                Ok(guard) => guard,
                Err(error) => return Poll::Ready(Filled::Failed(error)),
            };
            match guard.try_io(|io| Ok(take(io.get_ref(), count)?)) {
                Ok(result) => break result,
                Err(_would_block) => {}
            }
        };
        let mut n = match first {
            Ok(0) => return Poll::Ready(Filled::Closed),
            Ok(n) => n,
            Err(error) => {
                return Poll::Ready(match error.raw_os_error().map(Errno::from_raw) {
                    Some(Errno::ENOSYS | Errno::EINVAL | Errno::EBADF) => Filled::Unsupported,
                    _ => Filled::Failed(error),
                });
            }
        };
        let mut moved = 0;
        loop {
            moved += n;
            count -= n as u64;
            self.data += n;
            if count == 0 || self.data >= FULL_HINT || n >= enough {
                break;
            }
            // Nothing more, a full pipe, the end or an error: the next look
            // tells which.
            n = match take(from.get_ref(), count) {
                Ok(n) if n > 0 => n,
                Err(Errno::EINTR) => 0,
                _ => break,
            };
        }
        Poll::Ready(Filled::Moved(moved))
    }

    /// Passes what is in the pipe on to `to`: ready with what one go has sent,
    /// which may be a part of it.
    pub fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        to: &SpliceHandle,
    ) -> Poll<io::Result<usize>> {
        let Some(to) = to.0.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let Some(fds) = &self.fds else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let flags = SpliceFFlags::SPLICE_F_MOVE | SpliceFFlags::SPLICE_F_NONBLOCK;
        let mut sent = 0;
        while self.data > 0 {
            let mut guard = match to.poll_write_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => break,
            };
            let count = self.data;
            match guard.try_io(|io| {
                Ok(splice(
                    &fds.read,
                    None,
                    io.get_ref().as_fd(),
                    None,
                    count,
                    flags,
                )?)
            }) {
                Ok(Ok(0)) => guard.clear_ready(),
                Ok(Ok(n)) => {
                    sent += n;
                    self.data -= n;
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_would_block) => {}
            }
        }
        meter::count_sent(sent);
        if sent == 0 && self.data > 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(sent))
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let Some(fds) = self.fds.take() else {
            return;
        };
        if self.data == 0 {
            let mut free = self
                .pool
                .free
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            free.push(fds);
            self.pool.kept.fetch_add(1, Ordering::Relaxed);
        }
        self.pool.used.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What tells that a connection's peer has closed, whatever the connection carries: nothing is read or
/// written through it. It does not keep the connection open.
#[derive(Debug, Clone)]
pub struct HangUp(pub(crate) SpliceHandle);

impl HangUp {
    /// [`SpliceHandle::hung_up`]
    pub async fn hung_up(&self) -> io::Result<()> {
        self.0.hung_up().await
    }
}

impl HangUp {
    /// How much has arrived and has not been read.
    pub fn unread(&self) -> usize {
        let Some(io) = self.0.0.upgrade() else {
            return 0;
        };
        let mut unread: libc::c_int = 0;
        // SAFETY: the descriptor is open while `io` is held, and FIONREAD writes one `int`.
        let asked = unsafe {
            libc::ioctl(
                io.get_ref().as_fd().as_raw_fd(),
                libc::FIONREAD,
                &mut unread,
            )
        };
        if asked == 0 {
            usize::try_from(unread).unwrap_or(0)
        } else {
            0
        }
    }

    /// Waits until the connection has failed, as by a reset. A peer which has only closed its side has not.
    pub async fn failed(&self) -> io::Result<()> {
        let Some(io) = self.0.0.upgrade() else {
            return Ok(());
        };
        let socket = io.get_ref().as_fd().try_clone_to_owned()?;
        drop(io);
        // SAFETY: as in [`SpliceHandle::hung_up`].
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::ERROR) }?;
        socket.ready(Interest::ERROR).await?.retain_ready();
        Ok(())
    }
}

/// The socket of a plain connection, to splice to or from while others read
/// or write the other way. It does not keep the connection open.
#[derive(Debug, Clone)]
pub struct SpliceHandle(pub(crate) Weak<Fd>);

impl SpliceHandle {
    /// Whether nothing has had to be waited for, so that the runtime has not been asked about the socket.
    pub fn is_unwaited(&self) -> bool {
        self.0.upgrade().is_some_and(|io| !io.is_registered())
    }

    /// [`Transport::register`](crate::Transport::register), for who has only this.
    pub fn register(&self) {
        if let Some(io) = self.0.upgrade() {
            let _ = io.polled();
        }
    }

    /// Waits until the peer has closed or reset, also behind bytes which nobody takes. It looks through a
    /// descriptor of its own, so that what the connection's reader waits for is left alone.
    pub async fn hung_up(&self) -> io::Result<()> {
        let Some(io) = self.0.upgrade() else {
            return Ok(());
        };
        let socket = io.get_ref().as_fd().try_clone_to_owned()?;
        drop(io);
        // SAFETY: the descriptor is owned by the `AsyncFd` which registers it, so it stays open and the same
        // until that deregisters it.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
        loop {
            let mut ready = socket.readable().await?;
            if ready.ready().is_read_closed() {
                return Ok(());
            }
            ready.clear_ready();
        }
    }

    /// Waits until something may have arrived.
    pub fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(io) = self.0.upgrade() else {
            return Poll::Ready(());
        };
        match ready!(io.poll_read_ready(cx)) {
            Ok(mut guard) => {
                guard.retain_ready();
                Poll::Ready(())
            }
            Err(_) => Poll::Ready(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipes_are_kept_up_to_their_number() {
        let pipes = Pipes::new(2, 0);
        let first = pipes.get().expect("first");
        let second = pipes.get().expect("second");
        assert!(pipes.get().is_none());
        assert_eq!((pipes.used(), pipes.free()), (2, 0));
        drop(first);
        assert_eq!((pipes.used(), pipes.free()), (1, 1));
        let again = pipes.get().expect("the kept one");
        assert_eq!((pipes.used(), pipes.free()), (2, 0));
        // One with data in it is closed.
        let mut full = second;
        full.data = 1;
        drop(full);
        drop(again);
        assert_eq!((pipes.used(), pipes.free()), (0, 1));
    }
}
