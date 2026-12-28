//! Bounded input and output of a connection. Nothing is read while the buffer
//! is full, so a slow peer holds the other back.

use crate::h1::{Glitched, spare};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::{unconstrained, yield_now};
use tokio::time::{Instant, Sleep, sleep_until, timeout, timeout_at};

/// `sizeof(struct htx)`
pub(crate) const BUFFER_HEADER: usize = 40;
/// C: h1_recv
const SMALL_REST: usize = 128;
/// What C keeps free of each read: what a message of one block needs of the
/// buffer besides its bytes (`HTX_BUF_OVERHEAD`). A body read in full then
/// fills a message, and leaves nothing behind for one of its own.
const READ_OVERHEAD: usize = BUFFER_HEADER + 16;

/// How many buffers a connection reads before the others get their turn.
const TURN_READS: usize = 4;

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
    /// What the reads have brought since the others last had a turn or there
    /// was not about a full read to be had.
    held: usize,
    /// The error of the system which a read ended with.
    errno: Option<i32>,
    /// A read has found that the peer sends nothing more.
    pub ended: bool,
    /// What the glitches of what was read here have made of the connection.
    pub glitched: Glitched,
    /// When bytes last came, or the request now awaited was turned to.
    pub heard: Instant,
    /// The timer of the waits which have a limit, where it is kept from one to
    /// the next.
    alarm: Alarm,
}

#[derive(Debug, Default)]
enum Alarm {
    /// Each wait makes a timer of its own.
    #[default]
    Each,
    /// One is kept, made at the first wait.
    Keep(Option<Pin<Box<Sleep>>>),
}

/// A limit which passes sooner than this is one look, not a wait.
const SOON: Duration = Duration::from_millis(2);

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(io: R, capacity: usize) -> Reader<R> {
        Reader {
            io,
            buffer: Vec::new(),
            capacity,
            most: capacity,
            taken: 0,
            held: 0,
            errno: None,
            ended: false,
            glitched: Glitched::Tolerated,
            heard: crate::clock::now(),
            alarm: Alarm::Each,
        }
    }

    /// Has the waits share one timer, which spares making one for each and
    /// taking it out again: for a connection which waits request after request,
    /// and whose waits are all of one task.
    pub fn keep_alarm(&mut self) {
        self.alarm = Alarm::Keep(None);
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
        spare::give(spare::Use::Read, self.buffer);
        self.io
    }

    /// Drops the first `n` bytes, which have been parsed.
    pub fn consume(&mut self, n: usize) {
        self.buffer.drain(..n);
        self.taken = if self.buffer.is_empty() {
            release(&mut self.buffer);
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
    /// C reads once for each wakeup of a connection (`h1_io_cb`). Here, after
    /// [`TURN_READS`] buffers' worth of reads which filled most of their room,
    /// the other tasks of the thread get their turn before the next one.
    pub async fn fill(&mut self) -> Result<usize, ReadError> {
        // Asked until it has been waited out: where another event cancels the
        // wait, this side still owes it.
        if self.owes_turn() {
            yield_now().await;
            self.held = 0;
        }
        self.fill_now().await
    }

    /// Whether the others are to have their turn before more is read: who can
    /// do without the bytes for now does not take them with `fill_now`.
    pub fn owes_turn(&self) -> bool {
        self.held >= self.capacity.saturating_mul(TURN_READS)
    }

    /// [`Reader::fill`] for who only takes what is there, without waiting: no
    /// turn of others comes first.
    pub async fn fill_now(&mut self) -> Result<usize, ReadError> {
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
        let rest = self.buffer.len();
        let read = read_lent(&mut self.io, &mut self.buffer, room, self.capacity).await;
        match read {
            Ok(0) => {
                self.ended = true;
                Err(ReadError::Closed)
            }
            Ok(n) => {
                // C moves a small rest back to the front before it reads.
                if rest < SMALL_REST {
                    self.taken = 0;
                }
                self.heard = crate::clock::now();
                self.held = if n > room / 2 { self.held + n } else { 0 };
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
        let idle = inactivity.map(|t| crate::clock::now() + t);
        let Some(at) = deadline.into_iter().chain(idle).min() else {
            return self.fill().await;
        };
        if matches!(self.alarm, Alarm::Each) || at <= crate::clock::now() + SOON {
            // Boxed: the future of who keeps a timer has no room for another.
            return Box::pin(timeout_at(at, self.fill()))
                .await
                .unwrap_or(Err(ReadError::TimedOut));
        }
        let mut lent = Lent {
            alarm: std::mem::take(&mut self.alarm),
            reader: self,
        };
        let Alarm::Keep(kept) = &mut lent.alarm else {
            unreachable!("seen above");
        };
        let alarm = kept.get_or_insert_with(|| Box::pin(sleep_until(at)));
        // It is moved only to ring earlier, as C's `task_queue()` does: one
        // which was left too early is set again when it rings.
        if at < alarm.deadline() || alarm.is_elapsed() {
            alarm.as_mut().reset(at);
        }
        let mut read = pin!(lent.reader.fill());
        loop {
            tokio::select! {
                biased;
                read = &mut read => return read,
                // Looked at even where the reads have used up the task's turn.
                () = unconstrained(alarm.as_mut()) => {
                    if Instant::now() >= at {
                        return Err(ReadError::TimedOut);
                    }
                    alarm.as_mut().reset(at);
                }
            }
        }
    }
}

/// A reader which has lent its timer out for a wait, and gets it back however
/// that ends.
struct Lent<'a, R> {
    reader: &'a mut Reader<R>,
    alarm: Alarm,
}

impl<R> Drop for Lent<'_, R> {
    fn drop(&mut self) {
        self.reader.alarm = std::mem::take(&mut self.alarm);
    }
}

/// Reads at most `room` bytes behind what `buffer` holds, `size` being what it
/// may come to hold. A buffer is taken for each look at the source and given
/// back if that brings nothing to an empty one, so that waiting holds none.
/// C: h1_recv, h1_release_buf
pub(crate) async fn read_lent<R: AsyncRead + Unpin>(
    io: &mut R,
    buffer: &mut Vec<u8>,
    room: usize,
    size: usize,
) -> io::Result<usize> {
    poll_fn(|context| {
        if buffer.capacity() == 0 {
            // A read of nothing says whether there may be something to read
            // (`Transport`): a look which finds nothing gets no buffer out.
            let mut none = ReadBuf::new(&mut []);
            if let Err(error) = ready!(Pin::new(&mut *io).poll_read(context, &mut none)) {
                return Poll::Ready(Err(error));
            }
            *buffer = spare::take(spare::Use::Read);
        }
        if buffer.is_empty() && buffer.capacity() < room {
            // One size for the buffers of HTTP/1 and of HTTP/2, whose frames
            // add a few bytes.
            let size = size.max(room).saturating_add(16).next_multiple_of(64);
            *buffer = Vec::with_capacity(size);
        }
        buffer.reserve(room.min(size));
        let mut limited = (&mut *io).take(room as u64);
        let read = pin!(limited.read_buf(&mut *buffer)).poll(context);
        if read.is_pending() {
            release(buffer);
        }
        read
    })
    .await
}

/// Gives an empty buffer to the next who reads.
#[inline]
fn release(buffer: &mut Vec<u8>) {
    if buffer.is_empty() && buffer.capacity() != 0 {
        spare::give(spare::Use::Read, std::mem::take(buffer));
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

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[test]
    fn waiting_and_an_emptied_buffer_hold_nothing() {
        let (near, mut far) = tokio::io::duplex(100);
        let mut reader = Reader::new(near, 1000);
        let mut context = Context::from_waker(Waker::noop());
        assert!(pin!(reader.fill()).poll(&mut context).is_pending());
        assert_eq!(reader.buffer.capacity(), 0);
        assert!(pin!(far.write_all(b"ab")).poll(&mut context).is_ready());
        assert!(pin!(reader.fill()).poll(&mut context).is_ready());
        reader.consume(1);
        assert!(pin!(reader.fill()).poll(&mut context).is_pending());
        assert_eq!(reader.buffer, b"b");
        reader.consume(1);
        assert_eq!(reader.buffer.capacity(), 0);
    }

    #[test]
    fn a_long_run_of_full_reads_gives_up_the_turn() {
        let data = vec![b'a'; 100_000];
        let mut reader = Reader::new(data.as_slice(), 1000);
        let mut context = Context::from_waker(Waker::noop());
        let mut reads = 0;
        loop {
            reader.consume(reader.buffer.len());
            match pin!(reader.fill()).poll(&mut context) {
                Poll::Ready(read) => assert!(read.is_ok()),
                Poll::Pending => break,
            }
            reads += 1;
            assert!(reads < 100, "never let go");
        }
        assert!(reads >= TURN_READS);
        // A wait which was cancelled is still owed.
        assert!(pin!(reader.fill()).poll(&mut context).is_pending());
    }

    #[test]
    fn taking_what_is_there_does_not_wait() {
        let data = vec![b'a'; 100_000];
        let mut reader = Reader::new(data.as_slice(), 1000);
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..20 {
            reader.consume(reader.buffer.len());
            assert!(pin!(reader.fill_now()).poll(&mut context).is_ready());
        }
    }
}
