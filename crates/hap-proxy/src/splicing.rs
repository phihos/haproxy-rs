//! What the streams need to have bytes pass through a pipe of the kernel
//! (`splice()`) instead of a buffer: whether the configuration wants it, the
//! process's pipes and what has gone through them.
//! C: stconn.c: sc_conn_recv (`CO_RFL_MAY_SPLICE`); channel.h:
//! channel_check_xfer

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use crate::runtime::timer::{timeout, timeout_at};
use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::options::Flags;
use hap_net::{Filled, Pipe, Pipes, SpliceHandle};
use hap_sample::Direction;
use tokio::time::Instant;

/// `MIN_RECV_AT_ONCE_ENOUGH`, without `tune.recv_enough`.
const RECV_ENOUGH: usize = 7 * 1448;

#[derive(Debug)]
pub(crate) struct Splicing {
    pub pipes: Arc<Pipes>,
    /// `TotalSplicedBytesOut`, which C counts as the bytes enter a pipe.
    bytes: AtomicU64,
    /// Raw connections (`mux_pt`) and HTTP/1 ones may splice at all.
    tcp: bool,
    http: bool,
    enough: usize,
    idle_timer: Duration,
}

impl Splicing {
    pub fn new(global: &Global, max_pipes: u32) -> Splicing {
        // `nosplice`, `tune.disable-fast-forward` and
        // `tune.disable-zero-copy-forwarding`.
        let allowed = global.splice && global.tune.fast_forward && global.tune.zero_copy_forwarding;
        let tune = &global.tune;
        Splicing {
            pipes: Pipes::new(max_pipes, global.tune.pipe_size),
            bytes: AtomicU64::new(0),
            tcp: allowed && tune.pt_zero_copy,
            // Both ends are HTTP/1: one receives and the other sends.
            http: allowed && tune.h1_zero_copy_recv && tune.h1_zero_copy_send,
            enough: match global.no_effect.recv_enough {
                0 => RECV_ENOUGH,
                n => n as usize,
            },
            idle_timer: Duration::from_millis(global.tune.idle_timer_ms.into()),
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// What the options of the two proxies say of what comes from the client
    /// (`Request`) or the server.
    pub fn when(&self, frontend: &Proxy, backend: &Proxy, from: Direction, http: bool) -> When {
        if !(if http { self.http } else { self.tcp }) {
            return When::Never;
        }
        let options = frontend.options.on | backend.options.on;
        let asked = match from {
            Direction::Request => Flags::SPLICE_REQUEST,
            Direction::Response => Flags::SPLICE_RESPONSE,
        };
        if options.contains(asked) {
            When::Always
        } else if options.contains(Flags::SPLICE_AUTO) {
            When::Streamer
        } else {
            When::Never
        }
    }

    /// Takes into a pipe what has arrived on `from`, `count` bytes at most,
    /// waiting for the first of it. Dropping the future loses nothing.
    pub async fn take(&self, from: &SpliceHandle, count: u64) -> Taken {
        std::future::poll_fn(|cx| self.poll_take(cx, from, count)).await
    }

    /// [`Splicing::take`], polled. While it waits no pipe is held.
    pub fn poll_take(&self, cx: &mut Context<'_>, from: &SpliceHandle, count: u64) -> Poll<Taken> {
        ready!(from.poll_readable(cx));
        // The pipe is taken only once there is something for it.
        let Some(mut pipe) = self.pipes.get() else {
            return Poll::Ready(Taken::NoPipe);
        };
        let filled = ready!(pipe.poll_fill(cx, from, count, self.enough));
        Poll::Ready(match filled {
            Filled::Moved(n) => {
                self.bytes.fetch_add(n as u64, Ordering::Relaxed);
                Taken::Data(pipe)
            }
            Filled::Closed => Taken::Closed,
            Filled::Unsupported => Taken::Unsupported,
            Filled::Failed(error) => Taken::Failed(error),
        })
    }

    /// [`Splicing::take`] with a limit of inactivity and a deadline; `None`
    /// once either is past.
    pub async fn take_before(
        &self,
        from: &SpliceHandle,
        count: u64,
        inactivity: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Option<Taken> {
        let idle = inactivity.map(|limit| Instant::now() + limit);
        match deadline.into_iter().chain(idle).min() {
            Some(at) => timeout_at(at, self.take(from, count)).await.ok(),
            None => Some(self.take(from, count).await),
        }
    }

    pub fn idle_timer(&self) -> Duration {
        self.idle_timer
    }
}

/// Passes all of a pipe on to `to`, which has `limit` to take something each
/// time. `sent` is told of what it takes.
pub(crate) async fn give(
    mut pipe: Pipe,
    to: &SpliceHandle,
    limit: impl Fn() -> Option<Duration>,
    mut sent: impl FnMut(usize),
) -> Result<(), Stuck> {
    while !pipe.is_empty() {
        let some = std::future::poll_fn(|cx| pipe.poll_drain(cx, to));
        let taken = match limit() {
            Some(limit) => timeout(limit, some).await.map_err(|_| Stuck::TimedOut)?,
            None => some.await,
        };
        sent(taken.map_err(|_| Stuck::Failed)?);
    }
    Ok(())
}

/// What one look at a socket with a pipe gave.
#[derive(Debug)]
pub(crate) enum Taken {
    Data(Pipe),
    /// There are `maxpipes` pipes in use, or the system gives no other.
    NoPipe,
    /// The peer has closed, which reading it shows too.
    Closed,
    /// The socket cannot be spliced from.
    Unsupported,
    Failed(std::io::Error),
}

/// Why the rest of a pipe did not go out.
#[derive(Debug)]
pub(crate) enum Stuck {
    TimedOut,
    Failed,
}

/// One direction of an HTTP exchange.
#[derive(Debug)]
pub(crate) struct Lane {
    when: When,
    pub streamer: Streamer,
}

impl Lane {
    pub fn new(when: When) -> Lane {
        Lane {
            when,
            streamer: Streamer::default(),
        }
    }

    /// Whether what comes next is to go through a pipe.
    pub fn wants(&self) -> bool {
        match self.when {
            When::Never => false,
            When::Always => true,
            When::Streamer => self.streamer.fast(),
        }
    }

    /// Splicing is not tried again for it.
    pub fn give_up(&mut self) {
        self.when = When::Never;
    }
}

/// Under which condition one direction splices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum When {
    #[default]
    Never,
    Always,
    /// `option splice-auto`: once it is seen to stream fast.
    Streamer,
}

/// Whether one direction fills its buffer again and again (`CF_STREAMER_FAST`).
#[derive(Debug, Default)]
pub(crate) struct Streamer {
    small: u8,
    large: u8,
    streamer: bool,
    fast: bool,
    last: Option<Instant>,
}

impl Streamer {
    pub fn fast(&self) -> bool {
        self.fast
    }

    /// `channel_check_idletimer()`: a pause, with nothing left to send, ends
    /// the stream of data.
    pub fn pause(&mut self, timer: Duration) {
        if self.streamer && !timer.is_zero() && self.last.is_some_and(|at| at.elapsed() >= timer) {
            *self = Streamer::default();
        }
    }

    /// `channel_check_xfer()`: `n` bytes came in one go into a buffer of
    /// `size`, of which `limit` may be filled.
    pub fn received(&mut self, n: usize, size: usize, limit: usize) {
        if n == 0 {
            return;
        }
        if self.streamer && n <= size / 2 {
            self.large = 0;
            self.small = self.small.saturating_add(1);
            if self.small >= 3 {
                (self.streamer, self.fast) = (false, false);
            } else if self.small >= 2 {
                self.fast = false;
            }
        } else if !self.fast && n >= limit {
            self.small = 0;
            self.large = self.large.saturating_add(1);
            if self.large >= 3 {
                (self.streamer, self.fast) = (true, true);
            }
        } else {
            (self.small, self.large) = (0, 0);
        }
        self.last = Some(crate::clock::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_full_buffers_make_a_fast_streamer() {
        let mut streamer = Streamer::default();
        for _ in 0..2 {
            streamer.received(100, 100, 100);
            assert!(!streamer.fast());
        }
        streamer.received(100, 100, 100);
        assert!(streamer.fast());
        // Two small reads end its speed, a third the streaming.
        streamer.received(10, 100, 100);
        assert!(streamer.fast());
        streamer.received(10, 100, 100);
        assert!(!streamer.fast() && streamer.streamer);
        streamer.received(10, 100, 100);
        assert!(!streamer.streamer);
    }
}
