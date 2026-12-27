//! Bounded input and output of a connection. Nothing is read while the buffer
//! is full, so a slow peer holds the other back.

use crate::h1::Glitched;
use std::future::poll_fn;
use std::io;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

/// `sizeof(struct htx)`
pub(crate) const BUFFER_HEADER: usize = 40;
/// C: h1_recv
const SMALL_REST: usize = 128;
/// What C keeps free of each read: what a message of one block needs of the
/// buffer besides its bytes (`HTX_BUF_OVERHEAD`). A body read in full then
/// fills a message, and leaves nothing behind for one of its own.
const READ_OVERHEAD: usize = BUFFER_HEADER + 16;

/// Why nothing more came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Closed,
    Failed,
    TimedOut,
}

/// A connection's receiving side and what has not been parsed yet.
#[derive(Debug)]
pub struct Reader<R> {
    io: R,
    pub buffer: Vec<u8>,
    capacity: usize,
    /// The most one read takes.
    most: usize,
    /// Bytes taken from the front since the buffer was last empty.
    taken: usize,
    /// The last read took about all there was room for, so more is likely
    /// there: the next one waits for its turn.
    busy: bool,
    /// The error of the system which a read ended with.
    errno: Option<i32>,
    /// A read has found that the peer sends nothing more.
    pub ended: bool,
    /// What the glitches of what was read here have made of the connection.
    pub glitched: Glitched,
    /// When bytes last came, or the request now awaited was turned to.
    pub heard: Instant,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(io: R, capacity: usize) -> Reader<R> {
        Reader {
            io,
            buffer: Vec::new(),
            capacity,
            most: capacity,
            taken: 0,
            busy: false,
            errno: None,
            ended: false,
            glitched: Glitched::Tolerated,
            heard: Instant::now(),
        }
    }

    /// Limits what one read takes: while a head is awaited C leaves
    /// `tune.maxrewrite` of the buffer out of each (`h1_recv`).
    pub fn read_at_most(&mut self, most: usize) {
        self.most = most.max(1);
    }

    pub fn errno(&self) -> Option<i32> {
        self.errno
    }

    /// An error of the socket found without reading through here.
    pub fn failed(&mut self, error: &io::Error) {
        self.errno = error.raw_os_error();
    }

    /// The source of the bytes, dropping what is not parsed yet.
    pub fn into_inner(self) -> R {
        self.io
    }

    /// Drops the first `n` bytes, which have been parsed.
    pub fn consume(&mut self, n: usize) {
        self.buffer.drain(..n);
        self.taken = if self.buffer.is_empty() {
            0
        } else {
            self.taken + n
        };
    }

    /// Where the unparsed bytes start in the buffer C would hold them in,
    /// which `show errors` tells: behind the header of a message and what has
    /// been taken since it was last empty.
    pub fn head(&self) -> usize {
        BUFFER_HEADER
            + if self.buffer.is_empty() {
                0
            } else {
                self.taken
            }
    }

    /// What a message fills of a buffer of this size, without any reserve.
    pub fn message_room(&self) -> usize {
        self.capacity.saturating_sub(BUFFER_HEADER)
    }

    /// Whether the buffer C would have, holding `used` bytes of a message
    /// besides, has no room for more.
    pub fn full(&self, used: usize) -> bool {
        self.buffer.len() + used + READ_OVERHEAD >= self.capacity
    }

    /// Reads once into the free room of the buffer and returns how much came.
    /// Cancelling it loses nothing.
    ///
    /// C reads once for each wakeup of a connection (`h1_io_cb`). After a read
    /// which filled most of its room, the other tasks of the thread get their
    /// turn and the sockets are looked at before the next one.
    pub async fn fill(&mut self) -> Result<usize, ReadError> {
        if self.glitched == Glitched::Fails {
            return Err(ReadError::Failed);
        }
        let room = self
            .capacity
            .saturating_sub(READ_OVERHEAD)
            .saturating_sub(self.buffer.len())
            .min(self.most);
        if room == 0 {
            // The parser refuses a full buffer it cannot use; wait for ever
            // rather than spin.
            std::future::pending::<()>().await;
        }
        if self.busy {
            back_of_queue().await;
            self.busy = false;
        }
        let rest = self.buffer.len();
        self.buffer.reserve(room.min(self.capacity));
        let mut limited = (&mut self.io).take(room as u64);
        match limited.read_buf(&mut self.buffer).await {
            Ok(0) => {
                self.ended = true;
                Err(ReadError::Closed)
            }
            Ok(n) => {
                // C moves a small rest back to the front before it reads.
                if rest < SMALL_REST {
                    self.taken = 0;
                }
                self.heard = Instant::now();
                self.busy = n > room / 2;
                Ok(n)
            }
            Err(error) => {
                self.errno = error.raw_os_error();
                Err(ReadError::Failed)
            }
        }
    }

    /// [`Reader::fill`] with a limit of inactivity and a deadline.
    pub async fn fill_before(
        &mut self,
        inactivity: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Result<usize, ReadError> {
        let idle = inactivity.map(|t| Instant::now() + t);
        match deadline.into_iter().chain(idle).min() {
            Some(at) => timeout_at(at, self.fill())
                .await
                .unwrap_or(Err(ReadError::TimedOut)),
            None => self.fill().await,
        }
    }
}

/// Lets what else is ready run: the calling task goes to the end of its
/// thread's queue. The runtime looks at the sockets every 61 tasks, so this does
/// not wait for a turn of the poller as `yield_now` does, which would cost a
/// system call for each buffer of a lone transfer.
pub(crate) async fn back_of_queue() {
    let mut waited = false;
    poll_fn(|context| {
        if waited {
            return Poll::Ready(());
        }
        waited = true;
        context.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Writes all of `data`, failing when the peer takes nothing for `inactivity`.
pub async fn write_all<W: AsyncWrite + Unpin>(
    io: &mut W,
    mut data: &[u8],
    inactivity: Option<Duration>,
) -> io::Result<()> {
    while !data.is_empty() {
        let write = io.write(data);
        let written = match inactivity {
            Some(limit) => timeout(limit, write)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
            None => write.await?,
        };
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[written..];
    }
    Ok(())
}
