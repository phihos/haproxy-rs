//! Which thread a new connection goes to, and the queues which take it there.
//! C: listener.c: listener_accept(), accept_queue_push_mp(),
//! accept_queue_process()

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use hap_config::global::ListenerQueue;
use hap_net::{Detached, Peer};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::{Arriving, Slot, Socket};

/// What a thread's queue holds at most (`ACCEPT_QUEUE_SIZE` less the slot a
/// ring keeps free). A connection for a full one stays where it was accepted.
const QUEUE_LIMIT: usize = 1022;

/// An accepted and counted connection for which nothing has been made yet.
pub(crate) struct Handed {
    pub socket: Socket,
    pub connection: Detached,
    pub peer: Peer,
    /// The listening socket's own address, for when the connection has none.
    pub listening: Option<SocketAddr>,
    pub slot: Slot,
    pub arriving: Option<Arriving>,
}

struct Queue {
    sender: UnboundedSender<Handed>,
    /// What is on its way (`accept_queue_ring_len`).
    length: AtomicUsize,
}

/// The queue of every thread.
pub struct Queues(Vec<Queue>);

/// The receiving end of one thread's queue.
pub struct Inbox(pub(super) UnboundedReceiver<Handed>);

/// The queues of `threads` threads and, in the same order, their ends.
pub fn queues(threads: usize) -> (Arc<Queues>, Vec<Inbox>) {
    let (queues, inboxes) = (0..threads)
        .map(|_| {
            let (sender, receiver) = unbounded_channel();
            let length = AtomicUsize::new(0);
            (Queue { sender, length }, Inbox(receiver))
        })
        .unzip();
    (Arc::new(Queues(queues)), inboxes)
}

impl Queues {
    /// How many connections are on their way to `thread`.
    pub(super) fn length(&self, thread: usize) -> usize {
        self.0[thread].length.load(Ordering::Acquire)
    }

    /// One has arrived at `thread`.
    pub(super) fn arrived(&self, thread: usize) {
        self.0[thread].length.fetch_sub(1, Ordering::AcqRel);
    }

    /// Sends a connection to `thread`. It comes back if the queue is full or
    /// that thread has closed it, as it ends.
    pub(super) fn send(&self, thread: usize, handed: Handed) -> Result<(), Box<Handed>> {
        let queue = &self.0[thread];
        if queue.length.fetch_add(1, Ordering::AcqRel) >= QUEUE_LIMIT {
            queue.length.fetch_sub(1, Ordering::AcqRel);
            return Err(Box::new(handed));
        }
        queue.sender.send(handed).map_err(|refused| {
            queue.length.fetch_sub(1, Ordering::AcqRel);
            Box::new(refused.0)
        })
    }
}

/// The threads one listening socket can give connections to, and what each
/// has of it.
pub(crate) struct Balance {
    /// The threads of the `bind` line, by number.
    candidates: Box<[usize]>,
    /// Connections of the socket each thread has (`thr_conn`).
    held: Box<[AtomicU32]>,
    /// Where the two indexes are (`thr_idx`).
    indexes: AtomicU64,
}

impl Balance {
    /// `threads[n]` says whether thread `n` accepts on the socket.
    pub(super) fn new(threads: &[bool]) -> Balance {
        Balance {
            candidates: (0..threads.len()).filter(|&n| threads[n]).collect(),
            held: threads.iter().map(|_| AtomicU32::new(0)).collect(),
            indexes: AtomicU64::new(0),
        }
    }

    pub(super) fn take(&self, thread: usize) {
        self.held[thread].fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn release(&self, thread: usize) {
        self.held[thread].fetch_sub(1, Ordering::AcqRel);
    }

    /// The thread for a connection which `me` has accepted.
    ///
    /// One index walks up the candidates and one walks down. The connection
    /// goes to the less loaded of the two they point at, and the other index
    /// moves, so that short connections go round and long ones level out. The
    /// accepting thread keeps it if it is as good a choice. In the `fair`
    /// mode the first index alone says, in turn.
    pub(super) fn choose(&self, mode: ListenerQueue, me: usize, queues: &Queues) -> usize {
        let count = self.candidates.len();
        if mode == ListenerQueue::Off || count < 2 {
            return me;
        }
        let load = |thread: usize| {
            queues.length(thread) as u64 + u64::from(self.held[thread].load(Ordering::Acquire))
        };
        let mut before = self.indexes.load(Ordering::Acquire);
        loop {
            let mut up = before as u32 as usize % count;
            let mut down = (before >> 32) as usize % count;
            // The two never look at the same thread.
            if up == down {
                down = (up + count - 1) % count;
            }
            let first = self.candidates[up];
            let thread = if mode == ListenerQueue::Fair {
                up += 1;
                first
            } else {
                let second = self.candidates[down];
                let (own, one, two) = (load(me), load(first), load(second));
                if one < two {
                    down += count - 1;
                    if own <= one { me } else { first }
                } else if one > two {
                    up += 1;
                    if own <= two { me } else { second }
                } else {
                    up += 1;
                    if own < one { me } else { first }
                }
            };
            let after = (up % count) as u64 | (((down % count) as u64) << 32);
            match self.indexes.compare_exchange_weak(
                before,
                after,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return thread,
                Err(now) => before = now,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives `count` connections out, each held if `kept`, and says who got
    /// them.
    fn spread(balance: &Balance, mode: ListenerQueue, count: usize, kept: bool) -> Vec<u32> {
        let (queues, _inboxes) = queues(balance.held.len());
        let mut got = vec![0; balance.held.len()];
        for n in 0..count {
            // Whichever thread wakes first accepts.
            let me = balance.candidates[n * 7 / 3 % balance.candidates.len()];
            let thread = balance.choose(mode, me, &queues);
            got[thread] += 1;
            if kept {
                balance.take(thread);
            }
        }
        got
    }

    #[test]
    fn held_connections_level_out() {
        let balance = Balance::new(&[true; 4]);
        assert_eq!(spread(&balance, ListenerQueue::On, 80, true), [20; 4]);
    }

    #[test]
    fn a_loaded_thread_gets_none_until_the_others_match_it() {
        let balance = Balance::new(&[true; 4]);
        for _ in 0..10 {
            balance.take(2);
        }
        let got = spread(&balance, ListenerQueue::On, 30, true);
        assert_eq!(got, [10, 10, 0, 10]);
    }

    #[test]
    fn only_threads_of_the_line_are_candidates() {
        let balance = Balance::new(&[false, true, false, true, true]);
        let got = spread(&balance, ListenerQueue::On, 30, true);
        assert_eq!(got, [0, 10, 0, 10, 10]);
    }

    #[test]
    fn fair_goes_round_whatever_the_load() {
        let balance = Balance::new(&[true; 3]);
        balance.take(0);
        assert_eq!(spread(&balance, ListenerQueue::Fair, 9, true), [3; 3]);
    }

    #[test]
    fn off_and_single_threads_keep_what_they_accept() {
        let (queues, _inboxes) = queues(4);
        let balance = Balance::new(&[true; 4]);
        assert_eq!(balance.choose(ListenerQueue::Off, 3, &queues), 3);
        let one = Balance::new(&[false, false, true, false]);
        assert_eq!(one.choose(ListenerQueue::On, 2, &queues), 2);
    }

    #[test]
    fn short_connections_keep_to_the_accepting_thread_at_equal_load() {
        let (queues, _inboxes) = queues(4);
        let balance = Balance::new(&[true; 4]);
        // All idle: only a thread strictly better than the two indexed ones
        // is preferred, so the first index walks on.
        let got: Vec<usize> = (0..5)
            .map(|_| balance.choose(ListenerQueue::On, 0, &queues))
            .collect();
        assert_eq!(got, [0, 1, 2, 3, 0]);
    }
}
