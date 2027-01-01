//! Bounded input and output of a connection. Nothing is read while the buffer
//! is full, so a slow peer holds the other back.

use crate::h1::{Glitched, spare};
use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use crate::runtime::timer::{timeout, timeout_at};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::yield_now;
use tokio::time::Instant;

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
/// For how long after an exchange of at most [`LIGHT_BYTES`] the turns of the
/// thread stay short.
const LIGHT_MEMORY: Duration = Duration::from_secs(1);
const LIGHT_BYTES: u64 = 64 << 10;

thread_local! {
    /// When the thread last finished a small exchange.
    static LIGHT: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Notes an exchange which has passed `bytes` of bodies through the thread.
/// Where small ones are among the work, long turns of the large ones are what
/// they wait for; large ones alone are cheaper with long turns.
pub(crate) fn exchange_passed(bytes: u64) {
    if bytes <= LIGHT_BYTES {
        LIGHT.set(Some(crate::clock::now()));
    }
}

/// What has passed between a client and a server which only pass bytes on: they
/// have no requests, so where the client speaks again behind an answer, what has
/// passed since it last began counts as an exchange ([`exchange_passed`]).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Talk {
    bytes: u64,
    answered: bool,
}

impl Talk {
    /// `n` bytes of the client or, with `server`, of the server have passed.
    pub(crate) fn passed(&mut self, n: u64, server: bool) {
        if n == 0 {
            return;
        }
        if self.answered && !server {
            exchange_passed(self.bytes);
            *self = Talk::default();
        }
        self.bytes += n;
        self.answered |= server;
    }
}

/// Whether a connection which has much to read is to keep its turn short, for small
/// exchanges of the thread ([`exchange_passed`]) which wait behind it.
pub(crate) fn small_ones_wait() -> bool {
    crate::watchdog::among_others()
        && LIGHT
            .get()
            .is_some_and(|at| crate::clock::now().saturating_duration_since(at) < LIGHT_MEMORY)
}

/// Waits for the next turn of a connection which has read its share: behind what is
/// queued, and, where small exchanges wait ([`exchange_passed`]), behind a look for
/// events too. Without that a connection which has more to read comes back at once,
/// and several which do so keep the thread from its sockets for the runtime's whole
/// turn of tasks.
pub(crate) async fn next_turn() {
    if small_ones_wait() {
        yield_now().await;
    } else {
        back_of_queue().await;
    }
}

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
    /// Who takes the bytes has asked for `most`, whatever the size of the buffer.
    asked: bool,
    /// A read of the current request's body has had to be waited for.
    pub body_awaited: bool,
    /// Something has been read since the head of the request was parsed.
    pub read_behind_head: bool,
    /// The next wait with nothing buffered brings no bytes ([`Reader::await_only`]).
    peeks: bool,
    /// Bytes taken from the front since the buffer was last empty.
    taken: usize,
    /// What the reads have brought since the others last had a turn or there
    /// was not about a full read to be had.
    held: usize,
    /// What is read now is worked on byte by byte ([`Reader::owes_turn`]).
    pub long_work: bool,
    /// The error of the system which a read ended with.
    errno: Option<i32>,
    /// A read has found that the peer sends nothing more.
    pub ended: bool,
    /// What the glitches of what was read here have made of the connection.
    pub glitched: Glitched,
    /// When bytes last came, or the request now awaited was turned to.
    pub heard: Instant,
    /// Of a connection whose lines the source `h1` writes.
    pub(crate) trace: crate::trace::h1::Traced,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(io: R, capacity: usize) -> Reader<R> {
        Reader {
            io,
            buffer: Vec::new(),
            capacity,
            most: capacity,
            asked: false,
            body_awaited: false,
            read_behind_head: false,
            peeks: false,
            taken: 0,
            held: 0,
            long_work: false,
            errno: None,
            ended: false,
            glitched: Glitched::Tolerated,
            heard: crate::clock::now(),
            trace: None,
        }
    }

    /// Limits what one read takes: while a head is awaited C leaves
    /// `tune.maxrewrite` of the buffer out of each (`h1_recv`).
    pub fn read_at_most(&mut self, most: usize) {
        self.most = most.max(1);
        self.asked = false;
        self.peeks = false;
    }

    /// The next reads are into the buffer of who passes the bytes on, `room` bytes of which are
    /// free: that many are read, neither more nor, for want of room of our own, fewer.
    /// C: h1_fastfwd
    pub fn read_for(&mut self, room: usize) {
        self.most = room.max(1);
        self.asked = true;
        self.peeks = false;
    }

    /// The next fill with nothing buffered only waits until there may be something to read,
    /// which is then read with [`Reader::poll_read_into`]. It says that nothing came. Only for a
    /// source which answers a read of nothing truthfully, a `Transport` without TLS.
    pub fn await_only(&mut self) {
        self.peeks = true;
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

    /// [`Reader::consume`] of the first `n` bytes which hands them out in the buffer they are in,
    /// what is behind them moving to another.
    pub fn hand_out(&mut self, n: usize) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buffer);
        if n < out.len() {
            // No larger than it is: who takes `out` may keep it for long.
            self.buffer = out[n..].to_vec();
            out.truncate(n);
            self.taken += n;
        } else {
            self.taken = 0;
        }
        out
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
    /// some reads which filled most of their room ([`Reader::owes_turn`]), the
    /// other tasks of the thread get their turn before the next one.
    pub async fn fill(&mut self) -> Result<usize, ReadError> {
        // Asked until it has been waited out: where another event cancels the
        // wait, this side still owes it.
        if self.owes_turn() {
            yield_now().await;
            self.held = 0;
        }
        self.fill_now().await
    }

    /// Reads what is there into the free room, without waiting. True if that
    /// leaves room: C's multiplexer has then taken all the socket had.
    pub async fn drained(&mut self) -> bool {
        let full = self.capacity.saturating_sub(READ_OVERHEAD);
        self.read_at_most(usize::MAX);
        while self.buffer.len() < full {
            let more = tokio::select! {
                biased;
                read = self.fill_now() => read.is_ok_and(|n| n > 0),
                () = std::future::ready(()) => false,
            };
            if !more {
                break;
            }
        }
        self.buffer.len() < full
    }

    /// Whether the others are to have their turn before more is read: who can
    /// do without the bytes for now does not take them with `fill_now`.
    ///
    /// C reads one buffer for each busy connection between two looks for
    /// events. A small exchange waits that often behind all of them, so beside
    /// such ones a turn is two reads here, and one where each byte is worked on
    /// ([`Reader::long_work`]: compression takes far longer than the turn's
    /// price); each turn has its price, and without them it is [`TURN_READS`].
    pub fn owes_turn(&self) -> bool {
        self.spent() || self.over_share() && small_ones_wait()
    }

    /// Whether the turn has had what it gets beside small exchanges.
    fn over_share(&self) -> bool {
        self.held > if self.long_work { 0 } else { self.capacity }
    }

    /// Whether this turn has had its [`TURN_READS`] buffers: also what only
    /// fills up a buffer behind a read stops there.
    pub fn spent(&self) -> bool {
        self.held >= self.capacity.saturating_mul(TURN_READS)
    }

    pub fn turn_had(&mut self) {
        self.held = 0;
    }

    /// [`Reader::fill`] for who only takes what is there, without waiting: no
    /// turn of others comes first.
    pub async fn fill_now(&mut self) -> Result<usize, ReadError> {
        poll_fn(|context| self.poll_fill_now(context)).await
    }

    /// [`Reader::fill_now`] for a future written by hand.
    pub(crate) fn poll_fill_now(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<usize, ReadError>> {
        if self.glitched == Glitched::Fails {
            return Poll::Ready(Err(ReadError::Failed));
        }
        if std::mem::take(&mut self.peeks) && self.buffer.is_empty() {
            let mut none = ReadBuf::new(&mut []);
            let ready = Pin::new(&mut self.io).poll_read(context, &mut none);
            if ready.is_pending() {
                self.peeks = true;
                self.held = 0;
            }
            return ready.map(|ready| match ready {
                Ok(()) => Ok(0),
                Err(error) => self.note_read(Err(error), 0, 0),
            });
        }
        let room = if self.asked {
            self.most
        } else {
            self.capacity
                .saturating_sub(READ_OVERHEAD)
                .saturating_sub(self.buffer.len())
                .min(self.most)
        };
        if room == 0 {
            // The parser refuses a full buffer it cannot use; wait for ever
            // rather than spin.
            return Poll::Pending;
        }
        let rest = self.buffer.len();
        let read = poll_read_lent(context, &mut self.io, &mut self.buffer, room, self.capacity);
        match read {
            Poll::Ready(read) => Poll::Ready(self.note_read(read, rest, room)),
            Poll::Pending => self.waits(),
        }
    }

    /// Reads once, at most `room` bytes of what is there, behind what `out` holds instead of into
    /// the own buffer, which holds nothing. `out` has the room. C: h1_fastfwd
    pub(crate) fn poll_read_into(
        &mut self,
        context: &mut Context<'_>,
        out: &mut Vec<u8>,
        room: usize,
    ) -> Poll<Result<usize, ReadError>> {
        if self.glitched == Glitched::Fails {
            return Poll::Ready(Err(ReadError::Failed));
        }
        let mut limited = (&mut self.io).take(room as u64);
        let read = pin!(limited.read_buf(out)).poll(context);
        match read {
            Poll::Ready(read) => Poll::Ready(self.note_read(read, 0, room)),
            Poll::Pending => self.waits(),
        }
    }

    /// Nothing is there: the turn ends with the wait.
    fn waits<T>(&mut self) -> Poll<T> {
        self.held = 0;
        Poll::Pending
    }

    /// Notes what a read of at most `room` bytes has brought, `rest` having waited.
    #[inline]
    fn note_read(
        &mut self,
        read: io::Result<usize>,
        rest: usize,
        room: usize,
    ) -> Result<usize, ReadError> {
        match read {
            Ok(0) => {
                self.ended = true;
                if let Some(side) = &self.trace {
                    side.input_ended(false);
                }
                Err(ReadError::Closed)
            }
            Ok(n) => {
                // C moves a small rest back to the front before it reads.
                if rest < SMALL_REST {
                    self.taken = 0;
                }
                self.heard = crate::clock::now();
                self.read_behind_head = true;
                self.held = if n > room / 2 { self.held + n } else { 0 };
                Ok(n)
            }
            Err(error) => {
                self.errno = error.raw_os_error();
                if let Some(side) = &self.trace {
                    side.input_ended(true);
                }
                Err(ReadError::Failed)
            }
        }
    }

    /// [`Reader::fill`] with a limit of inactivity and a deadline.
    // Not `async fn`, which would hold the arguments twice in the future of every response.
    #[expect(clippy::manual_async_fn)]
    pub fn fill_before(
        &mut self,
        inactivity: Option<Duration>,
        deadline: Option<Instant>,
    ) -> impl Future<Output = Result<usize, ReadError>> {
        async move {
            let idle = inactivity.map(|t| crate::clock::now() + t);
            match deadline.into_iter().chain(idle).min() {
                Some(at) => timeout_at(at, self.fill())
                    .await
                    .unwrap_or(Err(ReadError::TimedOut)),
                None => self.fill().await,
            }
        }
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
    poll_fn(|context| poll_read_lent(context, io, buffer, room, size)).await
}

fn poll_read_lent<R: AsyncRead + Unpin>(
    context: &mut Context<'_>,
    io: &mut R,
    buffer: &mut Vec<u8>,
    room: usize,
    size: usize,
) -> Poll<io::Result<usize>> {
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
// Not `async fn`, which would hold the arguments twice.
#[expect(clippy::manual_async_fn)]
pub fn write_all<W: AsyncWrite + Unpin>(
    io: &mut W,
    mut data: &[u8],
    inactivity: Option<Duration>,
) -> impl Future<Output = io::Result<()>> {
    async move {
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
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    #[test]
    fn a_body_which_is_worked_on_has_one_read_a_turn_beside_small_exchanges() {
        let (near, mut far) = tokio::io::duplex(4000);
        let mut reader = Reader::new(near, 1000);
        let mut context = Context::from_waker(Waker::noop());
        assert!(
            pin!(far.write_all(&[0; 4000]))
                .poll(&mut context)
                .is_ready()
        );
        assert!(pin!(reader.fill()).poll(&mut context).is_ready());
        assert!(!reader.over_share());
        reader.long_work = true;
        assert!(reader.over_share());
        reader.turn_had();
        assert!(!reader.over_share());
    }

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
    fn a_read_into_another_buffer_leaves_the_own_one_alone() {
        let (near, mut far) = tokio::io::duplex(100);
        let mut reader = Reader::new(near, 1000);
        let mut context = Context::from_waker(Waker::noop());
        assert!(pin!(far.write_all(b"abcd")).poll(&mut context).is_ready());
        // A wait which is only for that takes nothing.
        reader.await_only();
        assert_eq!(pin!(reader.fill()).poll(&mut context), Poll::Ready(Ok(0)));
        assert_eq!(reader.buffer.capacity(), 0);
        let mut out = b"> ".to_vec();
        out.reserve(10);
        let read = reader.poll_read_into(&mut context, &mut out, 3);
        assert_eq!(read, Poll::Ready(Ok(3)));
        assert_eq!(out, b"> abc");
        assert_eq!(reader.buffer.capacity(), 0);
        // Asked for anew, a wait brings bytes again.
        reader.await_only();
        reader.read_for(10);
        assert!(pin!(reader.fill()).poll(&mut context).is_ready());
        assert_eq!(reader.buffer, b"d");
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
    fn a_wait_ends_the_turn() {
        let (near, mut far) = tokio::io::duplex(100_000);
        let mut reader = Reader::new(near, 1000);
        let mut context = Context::from_waker(Waker::noop());
        assert!(
            pin!(far.write_all(&[b'a'; 2000]))
                .poll(&mut context)
                .is_ready()
        );
        while pin!(reader.fill_now()).poll(&mut context).is_ready() {
            assert!(reader.held != 0 || reader.buffer.len() < 500);
            reader.consume(reader.buffer.len());
        }
        assert_eq!(reader.held, 0);
    }

    #[test]
    fn a_read_for_another_buffer_takes_what_that_has_room_for() {
        let data = vec![b'a'; 100_000];
        let mut reader = Reader::new(data.as_slice(), 1000);
        let mut context = Context::from_waker(Waker::noop());
        reader.read_for(1500);
        assert!(matches!(
            pin!(reader.fill()).poll(&mut context),
            Poll::Ready(Ok(1500))
        ));
        // With room of its own again.
        reader.consume(1500);
        reader.read_at_most(usize::MAX);
        assert!(matches!(
            pin!(reader.fill()).poll(&mut context),
            Poll::Ready(Ok(n)) if n == 1000 - READ_OVERHEAD
        ));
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

    #[tokio::test]
    async fn an_exchange_of_bytes_passed_on_ends_where_the_client_speaks_again() {
        use super::{LIGHT, Talk};
        let mut talk = Talk::default();
        LIGHT.set(None);
        talk.passed(100, false);
        talk.passed(100, true);
        talk.passed(100, true);
        assert!(LIGHT.get().is_none());
        talk.passed(1, false);
        assert!(LIGHT.take().is_some());
        talk.passed(1 << 20, true);
        talk.passed(1, false);
        assert!(LIGHT.get().is_none());
    }
}
