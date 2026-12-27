//! How loaded the servers of a backend are, their limits, and the streams which
//! wait for a slot: one queue for each server and one for the backend, in the
//! order of their priority class and then of their arrival, moved by the
//! priority offset.
//! C: queue.c, stream.c: sess_change_server

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hap_config::proxy::Server;
use hap_core::slots::Slots;
use tokio::sync::oneshot;

use super::state::Warming;

/// The limits of one server, of which commands change `maxconn`.
#[derive(Debug, Default)]
struct Limits {
    max_conn: AtomicU32,
    min_conn: AtomicU32,
    /// 0 is none.
    max_queue: u32,
    /// C's `served`, an `int` which is compared signed in some places and
    /// unsigned in others, and so wraps here.
    served: AtomicU32,
    /// Streams holding a slot, whatever `served` says.
    held: AtomicU32,
    /// Streams waiting in the server's queue (`queueslength`).
    queued: AtomicU32,
    /// When its `slowstart` began, in seconds since the epoch, 0 for none,
    /// and how long it takes.
    warm_since: AtomicU64,
    warm_length: AtomicU32,
}

/// The load of the servers of a backend. It is read without a lock; what
/// decides by it and changes it holds the lock of [`Queues`].
#[derive(Debug)]
pub struct Load {
    servers: Slots<Limits>,
    served: AtomicU32,
    /// Streams waiting in the backend's own queue, and in all of them.
    backend_queued: AtomicU32,
    total_queued: AtomicU32,
    /// `fullconn`
    full_conn: AtomicU32,
    /// Streams the backend has now (`beconn`).
    pub streams: Arc<AtomicU32>,
}

fn limits(server: &Server) -> Limits {
    let settings = &server.settings;
    Limits {
        max_conn: AtomicU32::new(settings.max_conn),
        min_conn: AtomicU32::new(settings.min_conn),
        max_queue: u32::try_from(settings.max_queue).unwrap_or(0),
        ..Limits::default()
    }
}

impl Load {
    pub fn new(servers: &Slots<Server>, full_conn: u32) -> Load {
        Load {
            servers: servers.iter().map(limits).collect(),
            served: AtomicU32::new(0),
            backend_queued: AtomicU32::new(0),
            total_queued: AtomicU32::new(0),
            full_conn: AtomicU32::new(full_conn),
            streams: Arc::default(),
        }
    }

    /// The limits of a server added at run time.
    pub fn add(&self, server: &Server) {
        self.servers.add(limits(server));
    }

    pub fn served(&self, server: usize) -> u32 {
        self.servers[server].served.load(Ordering::Relaxed)
    }

    pub fn total_served(&self) -> u32 {
        self.served.load(Ordering::Relaxed)
    }

    /// Whether any stream holds a slot of the server.
    pub fn is_held(&self, server: usize) -> bool {
        self.servers[server].held.load(Ordering::Relaxed) != 0
    }

    pub(crate) fn take(&self, server: usize) {
        self.servers[server].served.fetch_add(1, Ordering::Relaxed);
        self.take_uncounted(server);
    }

    /// The slot of a stream which only redirects, which only the backend
    /// counts. C: assign_server_and_queue, sess_change_server
    pub(crate) fn take_uncounted(&self, server: usize) {
        self.served.fetch_add(1, Ordering::Relaxed);
        self.servers[server].held.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn give_back(&self, server: usize) {
        self.servers[server].held.fetch_sub(1, Ordering::Relaxed);
        self.servers[server].served.fetch_sub(1, Ordering::Relaxed);
        self.served.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn queued(&self, server: usize) -> u32 {
        self.servers[server].queued.load(Ordering::Relaxed)
    }

    /// The streams waiting for any server (`px->queueslength`).
    pub fn backend_queued(&self) -> u32 {
        self.backend_queued.load(Ordering::Relaxed)
    }

    /// All that wait (`totpend`).
    pub fn total_queued(&self) -> u32 {
        self.total_queued.load(Ordering::Relaxed)
    }

    pub fn max_queue(&self, server: usize) -> u32 {
        self.servers[server].max_queue
    }

    pub fn max_conn(&self, server: usize) -> u32 {
        self.servers[server].max_conn.load(Ordering::Relaxed)
    }

    /// `set maxconn server`: a server without `minconn` of its own keeps the
    /// two alike (`server_parse_maxconn_change_request`).
    pub fn set_max_conn(&self, server: usize, value: u32) {
        let limits = &self.servers[server];
        let old = limits.max_conn.swap(value, Ordering::Relaxed);
        if limits.min_conn.load(Ordering::Relaxed) == old {
            limits.min_conn.store(value, Ordering::Relaxed);
        }
    }

    pub fn is_warming(&self, server: usize) -> bool {
        self.servers[server].warm_since.load(Ordering::Relaxed) != 0
    }

    pub fn set_warming(&self, server: usize, warming: Option<Warming>) {
        let limits = &self.servers[server];
        let (since, length) = warming.map_or((0, 0), |w| (w.since, w.length));
        limits.warm_length.store(length, Ordering::Relaxed);
        limits.warm_since.store(since, Ordering::Relaxed);
    }

    pub fn set_full_conn(&self, value: u32) {
        self.full_conn.store(value, Ordering::Relaxed);
    }

    /// `maxconn` as it is now: between `minconn` and `maxconn` in the measure
    /// the backend is full (`srv_dynamic_maxconn`).
    pub fn dynamic_max(&self, server: usize) -> u32 {
        let limits = &self.servers[server];
        let max = limits.max_conn.load(Ordering::Relaxed);
        let min = limits.min_conn.load(Ordering::Relaxed);
        let streams = self.streams.load(Ordering::Relaxed);
        let full = self.full_conn.load(Ordering::Relaxed);
        let max = if min == max || streams >= full {
            max
        } else {
            // C multiplies in 32 bits.
            min.max(streams.wrapping_mul(max) / full)
        };
        let since = limits.warm_since.load(Ordering::Relaxed);
        if since == 0 {
            return max;
        }
        let warming = Warming {
            since,
            length: limits.warm_length.load(Ordering::Relaxed),
        };
        let percent = warming.percent();
        if percent >= 100 {
            return max;
        }
        1.max((u64::from(max) * percent / 100) as u32)
    }

    /// Whether a queued stream may be given a slot of the server.
    /// C: process_srv_queue, pendconn_process_next_strm, which compare signed
    pub fn has_slot(&self, server: usize) -> bool {
        self.max_conn(server) == 0
            || (self.served(server) as i32) < (self.dynamic_max(server) as i32)
    }

    /// Whether a new stream may take one: nobody is to be served before it.
    pub fn has_room(&self, server: usize) -> bool {
        self.max_conn(server) == 0
            || self.queued(server) == 0 && self.served(server) < self.dynamic_max(server)
    }
}

/// A place in a queue: the class, the time of arrival in milliseconds moved by
/// the offset, and the order among equals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub class: i32,
    pub at: i64,
    seq: u64,
}

/// `queue_limit_class` and `queue_limit_offset`
pub fn limit_priority(class: i64, offset: i64) -> (i32, i32) {
    (
        class.clamp(-0x7ff, 0x7ff) as i32,
        offset.clamp(-0x7ffff, 0x7ffff) as i32,
    )
}

/// What a waiting stream is told. `passed` is how many left the queue while it
/// waited, itself included, which logs show as its position.
#[derive(Debug)]
pub enum Grant {
    /// A slot of the server is its own now.
    Slot { server: usize, passed: u64 },
    /// It is to choose again, or with `keep` to go to that server without a
    /// slot (`pendconn_redistribute`).
    Again { keep: Option<usize>, passed: u64 },
}

#[derive(Debug)]
struct Entry {
    grant: oneshot::Sender<Grant>,
    /// `queue->idx` when it came.
    since: u64,
    /// `force-persist`: it stays in the queue of its server.
    force: bool,
}

#[derive(Debug, Default)]
struct Queue {
    waiting: BTreeMap<Key, Entry>,
    /// How many have left it for a server.
    passed: u64,
}

impl Queue {
    fn first(&self) -> Option<Key> {
        self.waiting.keys().next().copied()
    }
}

/// The queues of one backend. `None` names the backend's own.
#[derive(Debug)]
pub struct Queues {
    backend: Queue,
    servers: Vec<Queue>,
    next: u64,
    /// A server which had nothing to do when last looked at and the backend
    /// neither (`ready_srv`). A stream for which no server is chosen takes it,
    /// whether or not it may be given streams.
    ready: Option<usize>,
}

impl Queues {
    /// The server has come back and neither it nor the backend has a stream
    /// (the end of `process_srv_queue`).
    pub fn is_idle(&mut self, load: &Load, server: usize) {
        if load.served(server) == 0 && load.total_served() == 0 {
            self.ready.get_or_insert(server);
        }
    }

    /// The server which said so, forgotten from here on, if it is still idle.
    pub fn take_ready(&mut self, load: &Load) -> Option<usize> {
        self.ready.take().filter(|&server| load.served(server) == 0)
    }

    /// The server is not running any more.
    pub fn not_ready(&mut self, server: usize) {
        self.ready.take_if(|ready| *ready == server);
    }

    /// The queue of a server added at run time.
    pub fn add_server(&mut self) {
        self.servers.push(Queue::default());
    }

    pub fn new(servers: usize) -> Queues {
        Queues {
            backend: Queue::default(),
            servers: (0..servers).map(|_| Queue::default()).collect(),
            next: 0,
            ready: None,
        }
    }

    fn queue(&mut self, server: Option<usize>) -> &mut Queue {
        match server {
            Some(server) => &mut self.servers[server],
            None => &mut self.backend,
        }
    }

    fn count(load: &Load, server: Option<usize>, joined: bool) {
        let one = |count: &AtomicU32| {
            if joined {
                count.fetch_add(1, Ordering::Relaxed);
            } else {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        };
        one(match server {
            Some(server) => &load.servers[server].queued,
            None => &load.backend_queued,
        });
        one(&load.total_queued);
    }

    /// Queues a stream which arrives at `now` milliseconds.
    pub fn join(
        &mut self,
        load: &Load,
        server: Option<usize>,
        (class, offset): (i32, i32),
        now: i64,
        force: bool,
    ) -> (Key, oneshot::Receiver<Grant>) {
        self.next += 1;
        let key = Key {
            class,
            at: now + i64::from(offset),
            seq: self.next,
        };
        let (grant, granted) = oneshot::channel();
        let queue = self.queue(server);
        let since = queue.passed;
        let entry = Entry {
            grant,
            since,
            force,
        };
        queue.waiting.insert(key, entry);
        Queues::count(load, server, true);
        (key, granted)
    }

    /// Takes a stream which gives up out of its queue: its position, or `None`
    /// if it is there no more.
    pub fn leave(&mut self, load: &Load, server: Option<usize>, key: Key) -> Option<u64> {
        let queue = self.queue(server);
        let entry = queue.waiting.remove(&key)?;
        let passed = queue.passed - entry.since + 1;
        Queues::count(load, server, false);
        Some(passed)
    }

    /// Gives a free slot of `server` to the first of those waiting for it, or
    /// for any server if `any`. False if there is none. C:
    /// pendconn_process_next_strm, of which the caller has checked the slot.
    pub fn serve_next(&mut self, load: &Load, server: usize, any: bool) -> bool {
        let own = self.servers[server].first();
        let shared = if any { self.backend.first() } else { None };
        let from = match (own, shared) {
            // Among equals the server's own queue goes first.
            (Some(own), Some(shared)) if (shared.class, shared.at) < (own.class, own.at) => None,
            (Some(_), _) => Some(server),
            (None, Some(_)) => None,
            (None, None) => return false,
        };
        let queue = self.queue(from);
        let Some((_, entry)) = queue.waiting.pop_first() else {
            return false;
        };
        let passed = queue.passed - entry.since + 1;
        queue.passed += 1;
        Queues::count(load, from, false);
        load.take(server);
        if entry.grant.send(Grant::Slot { server, passed }).is_err() {
            // Nobody can drop its end without leaving the queue first.
            load.give_back(server);
        }
        true
    }

    /// Wakes all who wait in a queue, in order, and returns how many
    /// (`pendconn_redistribute`).
    pub fn flush(&mut self, load: &Load, server: Option<usize>, keep: Option<usize>) -> u32 {
        let queue = self.queue(server);
        let mut waiting = std::mem::take(&mut queue.waiting);
        // Those of `force-persist` stay with their server.
        if server.is_some() {
            let (stay, go): (BTreeMap<_, _>, BTreeMap<_, _>) =
                waiting.into_iter().partition(|(_, entry)| entry.force);
            (queue.waiting, waiting) = (stay, go);
        }
        let passed = queue.passed;
        let count = waiting.len() as u32;
        for entry in waiting.into_values() {
            Queues::count(load, server, false);
            let passed = passed - entry.since + 1;
            let _ = entry.grant.send(Grant::Again { keep, passed });
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(servers: usize) -> Load {
        Load {
            servers: (0..servers).map(|_| Limits::default()).collect(),
            served: AtomicU32::new(0),
            backend_queued: AtomicU32::new(0),
            total_queued: AtomicU32::new(0),
            full_conn: AtomicU32::new(10),
            streams: Arc::default(),
        }
    }

    fn server_of(granted: &mut oneshot::Receiver<Grant>) -> Option<usize> {
        match granted.try_recv() {
            Ok(Grant::Slot { server, .. }) => Some(server),
            _ => None,
        }
    }

    #[test]
    fn the_class_goes_first_and_then_the_time_and_offset() {
        let load = load(1);
        let mut queues = Queues::new(1);
        let mut waiting: Vec<_> = [(0, 0, 100), (0, 0, 110), (0, -50, 120), (-1, 0, 130)]
            .into_iter()
            .map(|(class, offset, now)| queues.join(&load, None, (class, offset), now, false).1)
            .collect();
        for expected in [3, 2, 0, 1] {
            assert!(queues.serve_next(&load, 0, true));
            assert_eq!(server_of(&mut waiting[expected]), Some(0), "{expected}");
        }
        assert!(!queues.serve_next(&load, 0, true));
        assert_eq!((load.served(0), load.total_queued()), (4, 0));
    }

    #[test]
    fn the_server_queue_goes_first_among_equals_only() {
        let load = load(1);
        let mut queues = Queues::new(1);
        let mut any = queues.join(&load, None, (0, 0), 5, false).1;
        let mut own = queues.join(&load, Some(0), (0, 0), 5, false).1;
        let mut urgent = queues.join(&load, None, (-1, 0), 9, false).1;
        assert!(queues.serve_next(&load, 0, false));
        assert_eq!(server_of(&mut own), Some(0));
        assert!(!queues.serve_next(&load, 0, false));
        let mut own = queues.join(&load, Some(0), (0, 0), 9, false).1;
        for waiting in [&mut urgent, &mut any, &mut own] {
            assert!(queues.serve_next(&load, 0, true));
            assert_eq!(server_of(waiting), Some(0));
        }
    }

    #[test]
    fn who_leaves_learns_how_many_went_before() {
        let load = load(1);
        let mut queues = Queues::new(1);
        let (_, _first) = queues.join(&load, None, (0, 0), 1, false);
        let (key, _second) = queues.join(&load, None, (0, 0), 2, false);
        assert!(queues.serve_next(&load, 0, true));
        assert_eq!(queues.leave(&load, None, key), Some(2));
        assert_eq!(queues.leave(&load, None, key), None);
        assert_eq!(load.total_queued(), 0);
    }

    #[test]
    fn a_flush_wakes_all() {
        let load = load(2);
        let mut queues = Queues::new(2);
        let (_, mut one) = queues.join(&load, Some(1), (0, 0), 1, false);
        let (_, mut two) = queues.join(&load, Some(1), (0, 0), 1, false);
        assert_eq!(queues.flush(&load, Some(1), None), 2);
        for waiting in [&mut one, &mut two] {
            assert!(matches!(
                waiting.try_recv(),
                Ok(Grant::Again { passed: 1, .. })
            ));
        }
        assert_eq!((load.queued(1), load.total_queued()), (0, 0));
    }

    #[test]
    fn the_backend_counts_what_the_server_does_not() {
        let load = load(1);
        load.take_uncounted(0);
        assert!(load.is_held(0));
        assert_eq!((load.served(0), load.total_served()), (0, 1));
    }

    #[test]
    fn minconn_grows_to_maxconn_as_the_backend_fills() {
        let load = load(1);
        load.servers[0].max_conn.store(20, Ordering::Relaxed);
        load.servers[0].min_conn.store(2, Ordering::Relaxed);
        let at = |streams| {
            load.streams.store(streams, Ordering::Relaxed);
            load.dynamic_max(0)
        };
        assert_eq!([at(0), at(1), at(5), at(10), at(100)], [2, 2, 10, 20, 20]);
        load.set_max_conn(0, 30);
        assert_eq!((at(10), at(0)), (30, 2));
    }

    #[test]
    fn priorities_are_cut_to_their_range() {
        assert_eq!(limit_priority(5000, -9_000_000), (2047, -524_287));
    }
}
