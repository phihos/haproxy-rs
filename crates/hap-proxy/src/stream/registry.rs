//! The streams there are, which `show sess` lists and `shutdown session`
//! ends. A stream says what it is doing at a few points of its life, so that
//! listing it asks nothing of its task.
//! C: stream.c: the `streams` list of each thread, `back_refs`

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use tokio::time::Instant;

use parking_lot::Mutex;

use crate::server::shutdown::Kill;

/// `SC_ST_*` of the side which faces the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ServerSide {
    #[default]
    Initial = 0,
    Queued = 2,
    /// Waiting to try again (a socket of a script).
    TurnAround = 3,
    Connecting = 5,
    Established = 8,
}

/// The multiplexer of a connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Mux {
    /// A socket which only passes bytes on.
    #[default]
    Pass,
    H1,
    H2,
    Quic,
    Fcgi,
}

/// What a stream waits for in front of the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Wait {
    #[default]
    Nothing,
    /// `tcp-request inspect-delay`
    Inspect,
    /// `timeout tarpit`
    Tarpit,
    /// `use-service` answers: the server side is an applet.
    Service,
    /// The request's body is waited for, ahead of the rules.
    Body,
}

/// What the client's connection and request are.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Front {
    /// An HTTP/1 request which is not the first of its connection.
    pub later: bool,
    pub mux: Mux,
    pub tls: bool,
    /// `HTTP_MSGF_*` of the request.
    pub flags: u8,
    /// The request was not all there when the stream began.
    pub unfinished: bool,
}

/// What C has a stream for, and ours a task of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A connection of a `log-forward` section.
    Syslog,
    /// A connection a peer has made.
    PeerIn,
    /// One made to a peer.
    PeerOut,
    /// The connection of a ring or of a `mode log` server.
    Sink,
}

/// The ends of such a stream, which are no proxies and servers of the
/// configuration's.
#[derive(Debug)]
pub(crate) struct Internal {
    pub role: Role,
    pub frontend: Vec<u8>,
    pub frontend_id: u32,
    pub mode: &'static str,
    /// The `bind` line's name and number.
    pub listener: Option<(Vec<u8>, u32)>,
    /// The name and number of the server, if there is one.
    pub server: Option<(Vec<u8>, u32)>,
    /// The `timeout` of the side which has a connection, in milliseconds.
    pub timeout: u32,
    /// The index of the backend, for `show sess backend`.
    pub proxy: Option<usize>,
}

/// What says who a stream is, which does not change.
#[derive(Debug)]
pub(crate) struct Identity {
    /// `%rt`
    pub number: u32,
    pub thread: usize,
    /// Seconds and microseconds.
    pub accepted: (i64, u32),
    /// When the request it is about began.
    pub begun: Instant,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    /// Its place in the listeners.
    pub socket: usize,
    pub frontend: usize,
    pub client_fd: Option<i32>,
    pub front: Front,
    pub internal: Option<Box<Internal>>,
    /// A connection of the command line, which has no proxy.
    pub cli: bool,
}

/// A time in milliseconds after `Identity::begun`, in four bytes for the sake
/// of the many streams; 0 is taken for 1.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stamp(std::num::NonZeroU32);

impl Stamp {
    pub fn new(begun: Instant, at: Instant) -> Stamp {
        let after = at.saturating_duration_since(begun).as_millis();
        let after = u32::try_from(after).unwrap_or(u32::MAX);
        Stamp(std::num::NonZeroU32::new(after).unwrap_or(std::num::NonZeroU32::MIN))
    }

    pub fn at(self, begun: Instant) -> Instant {
        begun + std::time::Duration::from_millis(self.0.get().into())
    }
}

/// What a stream is doing.
#[derive(Debug, Default)]
pub(crate) struct Doing {
    pub backend: Option<usize>,
    pub server: Option<usize>,
    pub server_side: ServerSide,
    pub server_fd: Option<i32>,
    /// The socket of a script speaks TLS.
    pub script_tls: bool,
    pub retries: u32,
    /// There is a transaction.
    pub http: bool,
    /// `enum http_meth_t`
    pub method: u8,
    /// The status of the response, once there is one.
    pub status: Option<u16>,
    pub uri: Option<Arc<[u8]>>,
    /// When the connection to the server has to be there, or the place in a queue.
    pub connect_by: Option<Instant>,
    /// The deadline of the connection, which C's task still has as its own
    /// once the server is there.
    pub connect_deadline: Option<Stamp>,
    pub wait: Wait,
    /// The name of the service which answers.
    pub service: Option<Box<Box<[u8]>>>,
    /// When what it waits for is over.
    pub wait_until: Option<Stamp>,
    /// Milliseconds after `begun` at which the server was there.
    pub connected_at: u32,
    /// `ioto` of the client's and the server's side, 0 while they are the
    /// proxy's.
    pub limits: [u32; 2],
    /// Bytes of the request and of the response, as far as they are known.
    pub bytes: [u64; 2],
    pub server_mux: Mux,
    pub server_tls: bool,
    pub reused: bool,
    /// `HTTP_MSGF_*` of the response.
    pub response_flags: u8,
    /// `SF_WEBSOCKET`, of a stream which has become a tunnel.
    pub websocket: bool,
}

/// Which stream of a multiplexed connection a request is: of the client's
/// from the start, of the server's once its head has gone out.
#[derive(Debug, Default)]
pub(crate) struct Carried {
    connection: AtomicUsize,
    stream: AtomicU64,
}

impl Carried {
    pub fn store(&self, (connection, stream): (usize, u64)) {
        self.connection.store(connection, Ordering::Relaxed);
        self.stream.store(stream, Ordering::Relaxed);
    }

    /// The connection ([`crate::cli::muxes::carrier`]) and its stream, or
    /// zeroes.
    pub fn load(&self) -> (usize, u64) {
        let connection = self.connection.load(Ordering::Relaxed);
        (connection, self.stream.load(Ordering::Relaxed))
    }
}

#[derive(Debug)]
pub(crate) struct Entry {
    pub identity: Identity,
    pub client: Carried,
    pub server: Carried,
    pub kill: Arc<Kill>,
    /// Which `show sess` was the last before it.
    epoch: AtomicU32,
    pub doing: Mutex<Doing>,
}

impl Entry {
    /// What `show sess` calls it, and `shutdown session` takes.
    pub fn id(self: &Arc<Self>) -> usize {
        Arc::as_ptr(self) as usize
    }

    pub fn epoch(&self) -> u32 {
        self.epoch.load(Ordering::Relaxed)
    }
}

/// The streams of one thread, each in a place which the next one may take, so
/// that a short stream costs no more than its entry.
#[derive(Debug, Default)]
struct Places {
    taken: Vec<Option<(u64, Arc<Entry>)>>,
    free: Vec<usize>,
}

impl Places {
    fn entries(&self) -> impl Iterator<Item = &(u64, Arc<Entry>)> {
        self.taken.iter().flatten()
    }
}

type Listed = Mutex<Places>;

#[derive(Debug)]
pub(crate) struct Registry {
    /// One list per thread, in the order the streams came.
    threads: Box<[Listed]>,
    next: AtomicU64,
    epoch: AtomicU32,
}

/// The place of a stream in the lists, given up when dropped.
#[derive(Debug)]
pub(crate) struct Listing {
    registry: Arc<Registry>,
    place: usize,
    pub entry: Arc<Entry>,
}

impl Drop for Listing {
    fn drop(&mut self) {
        let mut listed = self.registry.threads[self.entry.identity.thread].lock();
        listed.taken[self.place] = None;
        listed.free.push(self.place);
    }
}

impl Registry {
    pub fn new(threads: usize) -> Arc<Registry> {
        Arc::new(Registry {
            threads: (0..threads.max(1)).map(|_| Mutex::default()).collect(),
            next: AtomicU64::new(0),
            epoch: AtomicU32::new(0),
        })
    }

    pub fn add(self: &Arc<Self>, mut identity: Identity, kill: Arc<Kill>, doing: Doing) -> Listing {
        identity.thread %= self.threads.len();
        let entry = Arc::new(Entry {
            identity,
            client: Carried::default(),
            server: Carried::default(),
            kill,
            epoch: AtomicU32::new(self.epoch.load(Ordering::Relaxed)),
            doing: Mutex::new(doing),
        });
        let key = self.next.fetch_add(1, Ordering::Relaxed);
        let mut listed = self.threads[entry.identity.thread].lock();
        let taken = Some((key, entry.clone()));
        let place = match listed.free.pop() {
            Some(place) => {
                listed.taken[place] = taken;
                place
            }
            None => {
                listed.taken.push(taken);
                listed.taken.len() - 1
            }
        };
        drop(listed);
        Listing {
            registry: self.clone(),
            place,
            entry,
        }
    }

    /// Lists a stream of C's which is none of a proxy's. `number` is its
    /// `uniq_id`. What it returns ends with `shutdown session`.
    pub fn add_internal(
        self: &Arc<Self>,
        internal: Internal,
        number: u32,
        source: Option<SocketAddr>,
        destination: Option<SocketAddr>,
        socket: Option<usize>,
        client_fd: Option<i32>,
    ) -> Listing {
        let identity = Identity {
            number,
            thread: crate::runtime::current_thread().index,
            accepted: crate::session::now(),
            begun: Instant::now(),
            source,
            destination,
            socket: socket.unwrap_or(usize::MAX),
            frontend: usize::MAX,
            client_fd,
            front: Front::default(),
            internal: Some(Box::new(internal)),
            cli: false,
        };
        let kill = Arc::<Kill>::default();
        kill.ran();
        let doing = Doing {
            server_fd: None,
            ..Doing::default()
        };
        self.add(identity, kill, doing)
    }

    /// The streams which were there when `asking` asked, itself included.
    /// Those which end before they are reached are gone by then.
    pub fn snapshot(&self, asking: Option<&Entry>) -> Vec<Weak<Entry>> {
        let epoch = self.epoch.fetch_add(1, Ordering::Relaxed);
        if let Some(asking) = asking {
            asking.epoch.store(epoch, Ordering::Relaxed);
        }
        let mut all = Vec::new();
        for thread in &self.threads {
            let listed = thread.lock();
            let mut older: Vec<&(u64, Arc<Entry>)> = listed
                .entries()
                .filter(|(_, e)| e.epoch().wrapping_sub(epoch).cast_signed() <= 0)
                .collect();
            older.sort_unstable_by_key(|(key, _)| *key);
            all.extend(older.into_iter().map(|(_, e)| Arc::downgrade(e)));
        }
        all
    }

    /// Every stream there is, in no order which matters.
    pub fn all(&self) -> Vec<Arc<Entry>> {
        let mut all = Vec::new();
        for thread in &self.threads {
            all.extend(thread.lock().entries().map(|(_, e)| e.clone()));
        }
        all
    }

    /// The stream which `kill` ends, unless its thread's list is held.
    pub fn try_find(&self, kill: usize) -> Option<Arc<Entry>> {
        self.threads.iter().find_map(|thread| {
            let listed = thread.try_lock()?;
            let found = listed
                .entries()
                .find(|(_, e)| Arc::as_ptr(&e.kill).addr() == kill);
            found.map(|(_, e)| e.clone())
        })
    }

    /// The stream `show sess` called `id`.
    pub fn find(&self, id: usize) -> Option<Arc<Entry>> {
        self.threads.iter().find_map(|thread| {
            let listed = thread.lock();
            let found = listed.entries().find(|(_, e)| e.id() == id);
            found.map(|(_, e)| e.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(registry: &Arc<Registry>, thread: usize) -> Listing {
        let identity = Identity {
            number: 0,
            thread,
            accepted: (0, 0),
            begun: Instant::now(),
            source: None,
            destination: None,
            socket: 0,
            frontend: 0,
            client_fd: None,
            front: Front::default(),
            internal: None,
            cli: false,
        };
        registry.add(identity, Arc::default(), Doing::default())
    }

    #[test]
    fn a_time_of_a_stream_is_kept_to_the_millisecond() {
        let begun = Instant::now();
        let later = begun + std::time::Duration::from_millis(1500);
        assert_eq!(Stamp::new(begun, later).at(begun), later);
        // Nothing is before the stream began.
        let at = Stamp::new(later, begun).at(later);
        assert_eq!(at, later + std::time::Duration::from_millis(1));
    }

    #[test]
    fn lists_by_thread_what_was_there() {
        let registry = Registry::new(2);
        let second = add(&registry, 1);
        let first = add(&registry, 0);
        let asking = add(&registry, 1);
        let listed = registry.snapshot(Some(&asking.entry));
        let later = add(&registry, 0);
        let ids: Vec<usize> = listed
            .iter()
            .filter_map(Weak::upgrade)
            .map(|e| e.id())
            .collect();
        assert_eq!(
            ids,
            [first.entry.id(), second.entry.id(), asking.entry.id()]
        );
        assert!(registry.find(later.entry.id()).is_some());
        let gone = later.entry.id();
        drop(later);
        assert!(registry.find(gone).is_none());
    }
}
