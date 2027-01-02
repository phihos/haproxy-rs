//! The connections of a server which wait for another request: those any
//! session may take, safe and not, and those a session keeps to itself.
//!
//! A connection stays with the thread which made it: one of HTTP/1 in the
//! thread's table ([`keeper`]), a multiplexed one in its own task. The server's
//! [`Pool`] only names it; another thread taking it asks for it to be handed
//! over (`tune.idle-pool.shared`).
//! C: server.c: srv_add_to_idle_list, srv_cleanup_idle_conns,
//! srv_cleanup_connections; backend.c: conn_backend_get,
//! kill_random_idle_conn

mod keeper;
mod list;

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::{Rc, Weak};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::time::Duration;

use hap_core::addr::Address;
use hap_net::{Detached, Transport};
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;

use crate::runtime::timer::sleep_until;
use crate::server::tls;
use crate::spop::conn as spop;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio::task::spawn_local;
use tokio::time::Instant;

use crate::runtime::{Shared, ThreadInfo};
use crate::server::idle::keeper::Ticket;
use crate::server::idle::list::List;
use crate::server::mux::{self, Parked, Server};

/// What makes a connection fit a request (`be_calculate_conn_hash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub address: Address,
    pub port: u16,
    /// What few connections have, in a box: every connection holds its key.
    extra: Option<Box<Extra>>,
    /// [`Key::hashed`] once it has been asked for, else 0.
    hash: Memo,
}

/// What is worked out of a [`Key`] and no part of it.
#[derive(Debug, Default)]
struct Memo(AtomicU64);

impl Clone for Memo {
    fn clone(&self) -> Memo {
        Memo(AtomicU64::new(self.0.load(Ordering::Relaxed)))
    }
}

impl PartialEq for Memo {
    fn eq(&self, _: &Memo) -> bool {
        true
    }
}

impl Eq for Memo {}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.address {
            Address::V4(ip) => ip.hash(state),
            Address::V6(ip) => ip.hash(state),
            Address::Unix(path) | Address::Abns(path) | Address::Abnsz(path) => path.hash(state),
            Address::Fd(fd) | Address::Sockpair(fd) => fd.hash(state),
            Address::Unresolved(_) | Address::Rhttp => {}
        }
        std::mem::discriminant(&self.address).hash(state);
        self.port.hash(state);
        self.extra.hash(state);
    }
}

/// The rest of a [`Key`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Extra {
    /// The value of `pool-conn-name`.
    pub name: Option<Vec<u8>>,
    /// The PROXY protocol header the server is told first, empty without one
    /// (`proxy_prehash`): the connection carries that client's addresses and
    /// TLVs.
    pub proxy: Vec<u8>,
    /// The address `usesrc` has the connection made from (`src_addr`),
    /// which is that client's.
    pub source: Option<std::net::SocketAddr>,
    /// What `set-bc-mark` and `set-bc-tos` asked for when it was made.
    pub mark: Option<u32>,
    pub tos: Option<u8>,
}

impl Key {
    pub fn new(address: Address, port: u16) -> Key {
        Key {
            address,
            port,
            extra: None,
            hash: Memo::default(),
        }
    }

    pub fn with(mut self, extra: Extra) -> Key {
        // Keys compare equal whichever way they were made.
        self.extra = (extra != Extra::default()).then(|| Box::new(extra));
        self.hash = Memo::default();
        self
    }

    /// The hash of the key, keyed as that of every standard map is. It is
    /// worked out once: a look-up asks for it several times, and a connection
    /// keeps its key for all the times it is put away.
    fn hashed(&self) -> u64 {
        static STATE: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        let known = self.hash.0.load(Ordering::Relaxed);
        if known != 0 {
            return known;
        }
        let hash = STATE.hash_one(self).max(1);
        self.hash.0.store(hash, Ordering::Relaxed);
        hash
    }

    /// [`Extra::proxy`]
    pub fn proxy(&self) -> &[u8] {
        self.extra.as_ref().map_or(&[], |extra| &extra.proxy)
    }
}

/// The server a connection belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place {
    pub backend: usize,
    pub server: usize,
}

/// Counts a connection among the descriptors of the process, as long as it is
/// open.
struct Open {
    shared: Arc<Shared>,
    /// The descriptor has been given up already.
    released: AtomicBool,
}

impl Open {
    fn new(shared: &Arc<Shared>) -> Arc<Open> {
        shared.server_connections.fetch_add(1, Ordering::Relaxed);
        Arc::new(Open {
            shared: shared.clone(),
            released: AtomicBool::new(false),
        })
    }

    /// Counts the connection no longer, which one that is to be closed is at
    /// once: in C `conn_free` has closed it when the next one is looked for,
    /// here only its task does, when it gets its turn.
    fn release(&self) {
        if !self.released.swap(true, Ordering::Relaxed) {
            self.shared
                .server_connections
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.release();
    }
}

/// Counts a connection a stream or a check holds among the used ones of its
/// server.
pub(crate) struct Used(Arc<Shared>, Place);

/// Counts one among the used connections of the server at `place`
/// (`srv_use_conn`), until what is returned is dropped.
pub(crate) fn count_use(shared: &Arc<Shared>, place: Place) -> Used {
    pool(shared, place).lists.lock().count_used();
    Used(shared.clone(), place)
}

impl Drop for Used {
    fn drop(&mut self) {
        pool(&self.0, self.1).lists.lock().used -= 1;
    }
}

/// Counts a session's own connection while it has streams, which no other
/// count of its server has (`Tasks` of `show info`).
struct Busy(Arc<Shared>, Place);

impl Busy {
    fn new(shared: &Arc<Shared>, place: Place) -> Busy {
        pool(shared, place).busy.fetch_add(1, Ordering::Relaxed);
        Busy(shared.clone(), place)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        pool(&self.0, self.1).busy.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What goes with the transport of a server connection.
pub struct Lease {
    pub place: Place,
    pub key: Key,
    /// What the logs say of its two ends.
    pub log_addresses: (Option<LogAddress>, Option<LogAddress>),
    /// What `ssl_bc_*` and `ssl_s_*` say of it, with `ssl`.
    pub tls: Option<Arc<ConnectionData>>,
    /// Of one made with early data: `ServerConn::late`.
    pub(crate) late: Option<tls::Late>,
    /// Requests an HTTP/1 connection has carried (`req_count`).
    pub requests: u32,
    /// The descriptor of one which waits, for `show fd`; -1 if not known.
    fd: RawFd,
    /// The glitches of an HTTP/1 connection (`bc_glitches`).
    pub(crate) glitches: Arc<AtomicU32>,
    /// To ask the system about it, if its streams are multiplexed.
    pub probe: Option<hap_net::Probe>,
    /// Only the session which has it may use it again.
    pub private: bool,
    /// It has carried a response before, which makes it safe for the first
    /// request of another client.
    pub served: bool,
    /// Its task cannot leave its thread, as that of a QUIC connection cannot
    /// (`.takeover` of its mux).
    pub bound: bool,
    /// The server's side has made it ([`crate::rhttp`]): it is kept beyond
    /// those which may be needed (`conn_is_reverse`).
    pub reversed: bool,
    open: Arc<Open>,
    used: Option<Used>,
    busy: Option<Busy>,
    /// Where it stands among the connections of a session (`sess_el`): by the
    /// age of its place there, which a connection of the session's own keeps
    /// while it is used.
    pub order: u64,
}

/// The next place at the end of a session's connections.
pub(crate) fn next_order() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Lease {
    /// For a connection about to be made. A private one is not counted as used,
    /// though it has raised the estimate of those needed (`conn_new`).
    pub fn new(shared: &Arc<Shared>, place: Place, key: Key, private: bool) -> Lease {
        let mut lease = Lease {
            place,
            key,
            log_addresses: (None, None),
            requests: 0,
            fd: -1,
            glitches: Arc::default(),
            probe: None,
            tls: None,
            late: None,
            private,
            served: false,
            bound: false,
            reversed: false,
            open: Open::new(shared),
            used: None,
            busy: None,
            order: next_order(),
        };
        lease.used = Some(count_use(shared, place));
        if private {
            lease.set_private();
        }
        lease
    }

    /// The connection is to be closed: it no longer counts among those in
    /// use, whenever it is gone (`srv_release_conn`), nor its descriptor.
    pub fn discard(&mut self) {
        self.used = None;
        self.busy = None;
        self.open.release();
    }

    /// The connection becomes the session's own (`conn_set_private`).
    pub fn set_private(&mut self) {
        self.private = true;
        self.used = None;
        self.busy = Some(Busy::new(&self.open.shared, self.place));
    }
}

/// How long an idle connection may be taken by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Idle,
    Safe,
    Private,
}

/// Asks the task of an idle connection for it.
pub(crate) struct Claim {
    pub thread: usize,
    pub reply: oneshot::Sender<Handed>,
}

/// What the task of an idle connection answers with.
pub(crate) enum Handed {
    Moved(Box<(Detached, Box<Lease>)>),
    /// A multiplexed one, with all it knows.
    Multiplexed(Box<Parked>),
    /// One to an SPOE agent.
    Offloaded(Box<spop::Moving>),
}

/// A connection taken off the lists.
pub enum Taken {
    Single(Transport, Box<Lease>),
    Multiplexed(Box<Parked>),
    /// One to an SPOE agent, from another thread.
    Offloaded(Box<spop::Moving>),
    /// One of HTTP/2 which this thread serves already, taken back at once.
    Live(Rc<Server>),
}

impl Taken {
    /// Counts a session's own connection which has been taken back.
    fn busy_again(&mut self, shared: &Arc<Shared>, place: Place) {
        let busy = |lease: &mut Lease| lease.busy = Some(Busy::new(shared, place));
        match self {
            Taken::Single(_, lease) => busy(lease),
            Taken::Multiplexed(parked) => {
                if let Some(lease) = parked.lease() {
                    busy(lease);
                }
            }
            Taken::Offloaded(moving) => {
                if let Some(lease) = moving.lease() {
                    busy(lease);
                }
            }
            Taken::Live(server) => server.with_lease(busy),
        }
    }

    /// Counts the connection as used again.
    fn used(&mut self, used: Used) {
        match self {
            Taken::Single(_, lease) => lease.used = Some(used),
            Taken::Multiplexed(parked) => {
                if let Some(lease) = parked.lease() {
                    lease.used = Some(used);
                }
            }
            Taken::Offloaded(moving) => {
                if let Some(lease) = moving.lease() {
                    lease.used = Some(used);
                }
            }
            Taken::Live(server) => server.with_lease(|lease| lease.used = Some(used)),
        }
    }
}

/// Where the parked connection of a multiplexer listens to be claimed, and the
/// name it is listed under.
pub(crate) type Waiting = (oneshot::Receiver<Claim>, u64);

/// [`Waiting`] of a connection which may listen already.
pub(crate) type Listed = (Option<oneshot::Receiver<Claim>>, u64);

/// The end to claim with, and the receiver if the task does not have it yet.
fn claimer(
    spare: Option<oneshot::Sender<Claim>>,
) -> (oneshot::Sender<Claim>, Option<oneshot::Receiver<Claim>>) {
    match spare {
        Some(claim) => (claim, None),
        None => {
            let (claim, waiting) = oneshot::channel();
            (claim, Some(waiting))
        }
    }
}

struct Entry {
    id: u64,
    kind: Kind,
    key: Key,
    /// Only its own thread may take it.
    bound: bool,
    fd: RawFd,
    /// The count of its descriptor; `None` in the tests of the lists.
    open: Option<Arc<Open>>,
    /// Dropping it closes the connection.
    claim: Claimer,
}

/// How the connection of an [`Entry`] is asked for.
enum Claimer {
    /// Of the task of a multiplexed one.
    Task(oneshot::Sender<Claim>),
    /// From the thread's table.
    Kept(Ticket),
}

impl list::Listed for Entry {
    fn kind(&self) -> Kind {
        self.kind
    }

    fn key(&self) -> &Key {
        &self.key
    }

    fn bound(&self) -> bool {
        self.bound
    }

    fn named(&mut self, name: u64) {
        self.id = name;
    }

    fn name(&self) -> u64 {
        self.id
    }
}

#[derive(Default)]
struct Thread {
    group: usize,
    entries: List<Entry>,
    purging: bool,
}

/// The counts `show stat` has of a server's connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// `curr_idle_nb`
    pub idle: u32,
    /// `curr_safe_nb`
    pub safe: u32,
    /// `curr_used_conns`
    pub used: u32,
    /// `est_need_conns`
    pub need: u32,
    /// `curr_sess_idle_conns`
    pub private: u32,
    /// `max_used_conns`
    pub max_used: u32,
}

impl Counts {
    /// `curr_idle_conns`
    pub fn shared(&self) -> u32 {
        self.idle + self.safe
    }
}

#[derive(Default)]
struct Lists {
    threads: Vec<Thread>,
    idle: u32,
    safe: u32,
    used: u32,
    max_used: u32,
    need: u32,
    private: u32,
    /// The thread each group looks at first for a connection to take over.
    next_takeover: Vec<usize>,
    next_id: u64,
}

impl Lists {
    /// `srv_use_conn`
    fn count_used(&mut self) {
        self.used += 1;
        self.max_used = self.max_used.max(self.used);
        self.need = self.need.max(self.used);
    }

    fn thread(&mut self, thread: ThreadInfo) -> &mut Thread {
        if self.threads.len() <= thread.index {
            self.threads.resize_with(thread.index + 1, Thread::default);
        }
        let entry = &mut self.threads[thread.index];
        entry.group = thread.group;
        entry
    }

    /// Takes the connection named `id` off the lists of `thread`, if it is
    /// there.
    fn remove_id(&mut self, thread: usize, id: u64) -> Option<Entry> {
        let entry = self.threads.get_mut(thread)?.entries.remove(id)?;
        match entry.kind {
            Kind::Idle => self.idle -= 1,
            Kind::Safe => self.safe -= 1,
            Kind::Private => self.private -= 1,
        }
        Some(entry)
    }

    /// The oldest shared connection of `thread`.
    fn oldest(&mut self, thread: usize) -> Option<Entry> {
        let id = self.threads.get(thread)?.entries.oldest_shared()?;
        self.remove_id(thread, id)
    }

    /// One period of `pool-purge-delay` is over on `thread`: closes half of the
    /// connections nobody has needed. Returns whether there are any left.
    fn purge(&mut self, thread: usize) -> bool {
        let idle = self.idle + self.safe;
        if idle != 0 {
            let high = self.max_used.max(self.need);
            let spare = (self.used + idle) as i32 - high as i32;
            // C's rounding, which closes one where `spare` is -1.
            let spare = spare / 2 + (spare & 1);
            self.need = ((self.need + self.max_used) / 2).max(self.max_used);
            self.max_used = self.used;
            if spare > 0 {
                let here = self.threads[thread].entries.shared();
                let most = spare as u32 * here / idle + 1;
                for _ in 0..most {
                    if self.oldest(thread).is_none() {
                        break;
                    }
                }
            }
        }
        self.threads[thread].entries.shared() != 0
    }
}

impl Entry {
    /// Its connection is to be closed.
    fn gone(self) {
        if let Some(open) = &self.open {
            open.release();
        }
    }
}

/// A connection which waits, as `show fd` says it.
pub(crate) struct Waits {
    pub fd: RawFd,
    pub thread: usize,
    /// Its list in C's flags: `CO_FL_SAFE_LIST`, `CO_FL_IDLE_LIST` or, of a
    /// session's own, `CO_FL_PRIVATE` and `CO_FL_SESS_IDLE`.
    pub flags: u32,
    /// Its streams come one after the other.
    pub single: bool,
}

/// The idle connections of one server.
#[derive(Default)]
pub struct Pool {
    lists: Mutex<Lists>,
    /// The leases with a [`Busy`].
    busy: AtomicU32,
}

pub fn pool(shared: &Shared, place: Place) -> &Pool {
    &shared.states[place.backend].servers[place.server].idle
}

/// Descriptors in use, as near as they are known (`ha_used_fds`): the
/// listeners, two for each thread and the connections.
fn used_descriptors(shared: &Shared) -> u64 {
    shared.listeners.len() as u64
        + 2 * u64::from(shared.threads)
        + u64::from(shared.connections.load(Ordering::Relaxed))
        + u64::from(shared.cli_connections.load(Ordering::Relaxed))
        + u64::from(shared.server_connections.load(Ordering::Relaxed))
}

/// `pool_low_count` and `pool_high_count`
fn descriptor_limit(shared: &Shared, ratio: u8) -> u64 {
    (shared.process.max_sockets * u64::from(ratio)).div_ceil(100)
}

fn below_low(shared: &Shared) -> bool {
    used_descriptors(shared) < descriptor_limit(shared, shared.global.tune.pool_low_fd_ratio)
}

/// What a request looks for.
#[derive(Debug, Clone, Copy)]
pub enum Wanted {
    /// Any shared connection, one that is not yet safe before a safe one.
    Any,
    /// Only one which is safe for a first request.
    Safe,
}

impl Pool {
    pub fn counts(&self) -> Counts {
        let lists = self.lists.lock();
        Counts {
            idle: lists.idle,
            safe: lists.safe,
            used: lists.used,
            need: lists.need,
            private: lists.private,
            max_used: lists.max_used,
        }
    }

    /// How many shared connections wait on each of `threads` (`curr_idle_thr`).
    pub fn idle_by_thread(&self, threads: usize) -> Vec<usize> {
        let lists = self.lists.lock();
        let shared = |t: &Thread| t.entries.shared() as usize;
        (0..threads)
            .map(|at| lists.threads.get(at).map_or(0, shared))
            .collect()
    }

    /// The sessions' own which have streams.
    pub fn busy(&self) -> u32 {
        self.busy.load(Ordering::Relaxed)
    }

    /// Those which wait, of every thread.
    pub(crate) fn waiting(&self, mut each: impl FnMut(Waits)) {
        let lists = self.lists.lock();
        for (thread, held) in lists.threads.iter().enumerate() {
            for entry in held.entries.iter() {
                each(Waits {
                    fd: entry.fd,
                    thread,
                    flags: match entry.kind {
                        Kind::Safe => 0x0000_0001,
                        Kind::Idle => 0x0000_0002,
                        Kind::Private => 0x5000_0000,
                    },
                    single: matches!(entry.claim, Claimer::Kept(_)),
                });
            }
        }
    }

    /// The connections there are, in use or waiting (`curr_total_conns`).
    pub fn connections(&self) -> u32 {
        let lists = self.lists.lock();
        lists.used + lists.idle + lists.safe + lists.private
    }

    /// Closes one which waits to be shared, if there is one
    /// (`kill_random_idle_conn`).
    pub fn evict(&self) -> bool {
        let mut lists = self.lists.lock();
        let threads = lists.threads.len();
        (0..threads).any(|thread| lists.oldest(thread).is_some())
    }

    /// Closes all that wait (`srv_cleanup_connections`).
    pub fn clear(&self) {
        let mut lists = self.lists.lock();
        for thread in &mut lists.threads {
            thread.entries.clear();
        }
        (lists.idle, lists.safe, lists.private) = (0, 0, 0);
    }

    /// Takes a shared connection off the lists, from the thread of the caller
    /// first, and counts it as used. Returns its thread and entry.
    fn pick(
        &self,
        shared: &Shared,
        low: u32,
        key: &Key,
        wanted: Wanted,
        thread: ThreadInfo,
    ) -> Option<(usize, Entry)> {
        let kinds: &[Kind] = match wanted {
            Wanted::Any => &[Kind::Idle, Kind::Safe],
            Wanted::Safe => &[Kind::Safe],
        };
        let mut lists = self.lists.lock();
        let of = |lists: &Lists, at: usize| {
            let entries = &lists.threads.get(at)?.entries;
            let first = |&kind: &Kind| entries.first(kind, key, at != thread.index);
            kinds.iter().find_map(first)
        };
        let mut found = of(&lists, thread.index).map(|id| (thread.index, id));
        // `pool-low-conn` keeps the few there are for their own threads while
        // new ones can be had, which those of reverse HTTP cannot.
        let connects = key.address != Address::Rhttp;
        let kept = connects && lists.idle + lists.safe < low && below_low(shared);
        if found.is_none() && shared.global.tune.idle_pool_shared && !kept {
            let everyone = !connects
                || matches!(
                    shared.global.tune.idle_takeover,
                    Some(hap_config::global::Takeover::Full)
                );
            let count = lists.threads.len();
            let next = lists.next_takeover.get(thread.group).copied().unwrap_or(0);
            let others = (0..count)
                .map(|at| (next + at) % count.max(1))
                .filter(|&at| at != thread.index);
            let own = |at: &usize| lists.threads[*at].group == thread.group;
            let near = others.clone().filter(own);
            let far = others.filter(|at| everyone && !own(at));
            found = near
                .chain(far)
                .find_map(|other| of(&lists, other).map(|id| (other, id)));
        }
        let (from, id) = found?;
        if lists.next_takeover.len() <= thread.group {
            lists.next_takeover.resize(thread.group + 1, 0);
        }
        lists.next_takeover[thread.group] = from + 1;
        let entry = lists.remove_id(from, id)?;
        lists.count_used();
        Some((from, entry))
    }
}

/// Asks for the connection of `entry`. `None` if it has ended meanwhile.
async fn claim(place: Place, entry: Entry, thread: usize) -> Option<Taken> {
    // A connection of HTTP/2 of this thread needs no word with its task, so
    // that the next stream finds it at once too.
    let asked = match entry.claim {
        Claimer::Task(claim) => match mux::reclaim(place, entry.id, claim) {
            Ok(server) => return server.map(Taken::Live),
            Err(claim) => Claimer::Task(claim),
        },
        kept => kept,
    };
    let handed = match asked {
        Claimer::Task(claim) => {
            let (reply, handed) = oneshot::channel();
            claim.send(Claim { thread, reply }).ok()?;
            handed
        }
        Claimer::Kept(ticket) => match ticket.take_here() {
            Ok(held) => {
                let (transport, lease) = held?;
                return quiet(transport, lease);
            }
            Err(elsewhere) => elsewhere.claim(),
        },
    };
    match handed.await.ok()? {
        Handed::Moved(moved) => {
            let (detached, lease) = *moved;
            // Nothing has been heard of it on this thread yet.
            let mut transport = detached.attach().ok()?;
            transport
                .is_quiet_now()
                .then_some(Taken::Single(transport, lease))
        }
        Handed::Multiplexed(parked) => Some(Taken::Multiplexed(parked)),
        Handed::Offloaded(moving) => Some(Taken::Offloaded(moving)),
    }
}

/// The server may have closed it before that has been seen.
fn quiet(mut transport: Transport, lease: Box<Lease>) -> Option<Taken> {
    transport
        .is_quiet()
        .then_some(Taken::Single(transport, lease))
}
/// A shared connection for `key`, if there is one to be had. `low` is the
/// server's `pool-low-conn`.
pub async fn take(
    shared: &Arc<Shared>,
    place: Place,
    low: u32,
    key: &Key,
    wanted: Wanted,
    thread: ThreadInfo,
) -> Option<Taken> {
    let pool = pool(shared, place);
    loop {
        let (from, entry) = pool.pick(shared, low, key, wanted, thread)?;
        let used = Used(shared.clone(), place);
        if let Some(mut taken) = claim(place, entry, thread.index).await {
            if from != thread.index
                && let Some(activity) = shared.activity.get(thread.index)
            {
                activity.taken_over.fetch_add(1, Ordering::Relaxed);
            }
            taken.used(used);
            return Some(taken);
        }
    }
}

/// A connection one session keeps (an entry of `sess->priv_conns`).
#[derive(Debug, Clone, Copy)]
struct Own {
    place: Place,
    thread: usize,
    id: u64,
    order: u64,
}

/// The idle connections of a session, which end with it. The streams of a
/// multiplexed connection share them: [`Private::make`] comes before a clone.
/// Most sessions have none, and the list is made with the first.
#[derive(Default, Clone)]
pub struct Private(OnceCell<Rc<RefCell<Owned>>>);

#[derive(Default)]
pub struct Owned {
    shared: Option<Arc<Shared>>,
    connections: Vec<Own>,
    /// Those which have streams, and take more while they have room.
    busy: Vec<Rc<Server>>,
    /// The address the client came to has been asked for (`conn->dst`).
    local_asked: bool,
}

impl Owned {
    pub fn forget_busy(&mut self, id: u64) {
        self.busy.retain(|s| s.id != id);
    }

    fn list(&mut self, own: Own) {
        let at = self.connections.partition_point(|o| o.order <= own.order);
        self.connections.insert(at, own);
    }

    /// Drops the names of those the server has closed.
    fn prune(&mut self) {
        let Some(shared) = &self.shared else {
            return;
        };
        self.connections.retain(|own| {
            let lists = pool(shared, own.place).lists.lock();
            lists
                .threads
                .get(own.thread)
                .is_some_and(|t| t.entries.get(own.id).is_some())
        });
    }
}

impl From<Rc<RefCell<Owned>>> for Private {
    fn from(owned: Rc<RefCell<Owned>>) -> Private {
        Private(OnceCell::from(owned))
    }
}

impl Private {
    /// The list, made now if there is none yet.
    pub fn make(&self) -> &Rc<RefCell<Owned>> {
        self.0.get_or_init(Rc::default)
    }

    pub fn weak(&self) -> Weak<RefCell<Owned>> {
        Rc::downgrade(self.make())
    }

    /// Notes that something has looked at where the client came to.
    pub fn ask_local(&self) {
        self.make().borrow_mut().local_asked = true;
    }

    pub fn local_asked(&self) -> bool {
        self.0.get().is_some_and(|owned| owned.borrow().local_asked)
    }

    /// Keeps a connection with streams on the session's list.
    pub fn own_busy(&self, server: Rc<Server>) {
        self.make().borrow_mut().busy.push(server);
    }

    /// Whether a connection without streams for `place` and `key` stands
    /// before the place `order` on the session's list.
    fn idle_before(&self, place: Place, key: &Key, order: u64) -> bool {
        let Some(owned) = self.0.get() else {
            return false;
        };
        let owned = owned.borrow();
        let Some(shared) = &owned.shared else {
            return false;
        };
        owned
            .connections
            .iter()
            .take_while(|own| own.order < order)
            .filter(|own| own.place == place)
            .any(|own| {
                let lists = pool(shared, place).lists.lock();
                let entry = lists
                    .threads
                    .get(own.thread)
                    .and_then(|t| t.entries.get(own.id));
                entry.is_some_and(|e| e.key == *key)
            })
    }

    /// The session's own connection with room for `place` and `key`
    /// (`session_get_conn`).
    pub fn multiplexed(&self, place: Place, key: &Key) -> Option<Rc<Server>> {
        let (order, server) = self
            .0
            .get()?
            .borrow()
            .busy
            .iter()
            .filter(|s| s.fits(place, key) && s.room() > 0 && !s.is_connecting())
            .map(|s| (s.order(), s.clone()))
            .min_by_key(|&(order, _)| order)?;
        // [`Private::take`] has the one which stands before it.
        (!self.idle_before(place, key, order)).then_some(server)
    }

    /// Lists an idle connection of a multiplexer as the session's, unless it
    /// has `most` already or the server is in maintenance. `spare` is what
    /// its task listens to already.
    pub(crate) fn keep_again(
        &mut self,
        shared: &Arc<Shared>,
        thread: ThreadInfo,
        most: i32,
        lease: &mut Lease,
        spare: Option<oneshot::Sender<Claim>>,
    ) -> Option<Listed> {
        let mut owned = self.make().borrow_mut();
        owned.shared = Some(shared.clone());
        owned.prune();
        let server = &shared.states[lease.place.backend].servers[lease.place.server];
        if owned.connections.len() as i64 >= i64::from(most) || server.peek(|s| s.maint) {
            return None;
        }
        let place = lease.place;
        let (claim, waiting) = claimer(spare);
        let id = add(shared, thread, Kind::Private, lease, Claimer::Task(claim));
        owned.list(Own {
            place,
            thread: thread.index,
            id,
            order: lease.order,
        });
        Some((waiting, id))
    }

    /// The server of the first connection in `backend` which `usable` accepts
    /// (`prefer-last-server`).
    pub fn server_in(&mut self, backend: usize, usable: impl Fn(usize) -> bool) -> Option<usize> {
        let mut owned = self.0.get()?.borrow_mut();
        owned.prune();
        let busy = owned.busy.iter().filter_map(|s| s.place());
        busy.chain(owned.connections.iter().map(|own| own.place))
            .filter(|place| place.backend == backend)
            .map(|place| place.server)
            .find(|&server| usable(server))
    }

    /// Takes the next name of a connection to `place` for `key` off the list:
    /// what to claim it with, and on which thread.
    fn detach(&self, shared: &Shared, place: Place, key: &Key) -> Option<(Option<Entry>, usize)> {
        let mut owned = self.0.get()?.borrow_mut();
        let mut at = 0;
        while at < owned.connections.len() {
            let own = owned.connections[at];
            if own.place != place {
                at += 1;
                continue;
            }
            let entry = {
                let mut lists = pool(shared, place).lists.lock();
                let fits = lists
                    .threads
                    .get(own.thread)
                    .and_then(|t| t.entries.get(own.id))
                    .map(|e| e.key == *key);
                match fits {
                    Some(true) => lists.remove_id(own.thread, own.id),
                    Some(false) => {
                        at += 1;
                        continue;
                    }
                    None => None,
                }
            };
            owned.connections.remove(at);
            return Some((entry, own.thread));
        }
        None
    }

    /// The session's own connection to `place` for `key` (`session_get_conn`).
    pub async fn take(&mut self, place: Place, key: &Key) -> Option<Taken> {
        let shared = self.0.get()?.borrow().shared.clone()?;
        while let Some((entry, thread)) = self.detach(&shared, place, key) {
            if let Some(entry) = entry
                && let Some(mut taken) = claim(place, entry, thread).await
            {
                taken.busy_again(&shared, place);
                return Some(taken);
            }
        }
        None
    }

    /// Keeps a private connection, unless the session has `most` already or
    /// the server is in maintenance (`session_check_idle_conn`).
    pub fn keep(
        &mut self,
        shared: &Arc<Shared>,
        thread: ThreadInfo,
        most: i32,
        transport: Transport,
        mut lease: Box<Lease>,
    ) -> Refused {
        let mut owned = self.make().borrow_mut();
        owned.shared = Some(shared.clone());
        owned.prune();
        let server = &shared.states[lease.place.backend].servers[lease.place.server];
        if owned.connections.len() as i64 >= i64::from(most) || server.peek(|s| s.maint) {
            return Some((transport, lease));
        }
        let place = lease.place;
        let order = lease.order;
        let ticket = Ticket::reserve(thread.index);
        let holding = ticket.place();
        let claim = Claimer::Kept(ticket);
        lease.fd = transport.as_raw_fd();
        let id = add(shared, thread, Kind::Private, &mut lease, claim);
        Ticket::hold(holding, transport, lease, id);
        owned.list(Own {
            place,
            thread: thread.index,
            id,
            order,
        });
        None
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // Those with streams are released too.
        for server in self.busy.drain(..) {
            mux::release(&server);
        }
        if let Some(shared) = &self.shared {
            for own in &self.connections {
                mux::destroy(own.place, own.id);
                pool(shared, own.place)
                    .lists
                    .lock()
                    .remove_id(own.thread, own.id);
            }
        }
    }
}

/// A connection which was not kept and is the caller's to close, when C would.
pub type Refused = Option<(Transport, Box<Lease>)>;

/// Keeps a connection whose exchange is over for any session, if its server
/// wants it; else it is the caller's to close (`srv_add_to_idle_list`).
pub fn keep(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    transport: Transport,
    lease: impl Into<Box<Lease>>,
) -> Refused {
    let mut lease = lease.into();
    // A connection which has carried an exchange before goes among the safe.
    let safe = lease.served;
    lease.served = true;
    if let Some(kind) = wanted(shared, thread, safe, &lease) {
        let ticket = Ticket::reserve(thread.index);
        let holding = ticket.place();
        lease.fd = transport.as_raw_fd();
        let id = add(shared, thread, kind, &mut lease, Claimer::Kept(ticket));
        Ticket::hold(holding, transport, lease, id);
        return None;
    }
    Some((transport, lease))
}

/// Lists a connection of a multiplexer which has no stream left, if its server
/// wants it: among the safe ones.
pub(crate) fn park(shared: &Arc<Shared>, thread: ThreadInfo, lease: &mut Lease) -> Option<Waiting> {
    let (waiting, id) = park_again(shared, thread, lease, None)?;
    Some((waiting?, id))
}

/// [`park`] for a connection which may listen to `spare` already.
pub(crate) fn park_again(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    lease: &mut Lease,
    spare: Option<oneshot::Sender<Claim>>,
) -> Option<Listed> {
    lease.served = true;
    let kind = wanted(shared, thread, true, lease)?;
    let (claim, waiting) = claimer(spare);
    Some((
        waiting,
        add(shared, thread, kind, lease, Claimer::Task(claim)),
    ))
}

/// Takes the name of a parked connection which has ended off the lists.
pub(crate) fn unpark(shared: &Shared, place: Place, id: u64) {
    let mut lists = pool(shared, place).lists.lock();
    let entry = (0..lists.threads.len()).find_map(|at| lists.remove_id(at, id));
    drop(lists);
    drop(entry);
}

/// Takes a parked connection of a multiplexer back off the lists for a stream
/// of its own thread, and counts it as used. False if it has been purged.
pub(crate) fn resume(shared: &Arc<Shared>, lease: &mut Lease, id: u64) -> bool {
    let place = lease.place;
    let mut lists = pool(shared, place).lists.lock();
    let Some(entry) = (0..lists.threads.len()).find_map(|at| lists.remove_id(at, id)) else {
        return false;
    };
    lists.count_used();
    drop(lists);
    drop(entry);
    lease.used = Some(Used(shared.clone(), place));
    true
}

/// How a connection is to be listed, if its server wants it.
fn wanted(shared: &Arc<Shared>, thread: ThreadInfo, safe: bool, lease: &Lease) -> Option<Kind> {
    use hap_config::proxy::persistence::Reuse;

    let place = lease.place;
    let proxy = &shared.proxies[place.backend];
    let settings = &proxy.servers[place.server].settings;
    let state = &shared.states[place.backend].servers[place.server];
    if settings.pool_purge_delay == 0
        || state.peek(|s| s.maint)
        || proxy.persistence.reuse == Reuse::Never
        || used_descriptors(shared)
            >= descriptor_limit(shared, shared.global.tune.pool_high_fd_ratio)
    {
        return None;
    }
    let room = below_low(shared);
    {
        let mut lists = state.idle.lists.lock();
        let idle = lists.idle + lists.safe;
        if settings.pool_max_conn >= 0 && i64::from(idle) >= i64::from(settings.pool_max_conn) {
            return None;
        }
        let used = lists.used;
        let need = lists.need;
        let entries = &lists.thread(thread).entries;
        // Each thread may have one of each kind; more only while they may be
        // needed.
        let first = entries.count(Kind::Safe) == 0 && (safe || entries.count(Kind::Idle) == 0);
        let needed =
            room && (lease.reversed || used + idle <= used.max(need) + settings.pool_low_conn);
        if !first && !needed {
            return None;
        }
    }
    Some(if safe { Kind::Safe } else { Kind::Idle })
}

/// Puts a connection on the lists of `thread`, to be claimed through `claim`,
/// and returns the name it is listed under.
fn add(
    shared: &Arc<Shared>,
    thread: ThreadInfo,
    kind: Kind,
    lease: &mut Lease,
    claim: Claimer,
) -> u64 {
    let place = lease.place;
    let used = lease.used.take();
    // Listed, it is among those of its list.
    lease.busy = None;
    let delay = shared.proxies[place.backend].servers[place.server]
        .settings
        .pool_purge_delay;
    let (id, purge) = {
        let mut lists = pool(shared, place).lists.lock();
        lists.next_id += 1;
        let serial = lists.next_id;
        match kind {
            Kind::Idle => lists.idle += 1,
            Kind::Safe => lists.safe += 1,
            Kind::Private => lists.private += 1,
        }
        let entry = Entry {
            id: 0,
            kind,
            key: lease.key.clone(),
            bound: lease.bound,
            fd: lease
                .probe
                .as_ref()
                .map_or(lease.fd, |probe| probe.descriptor()),
            open: Some(lease.open.clone()),
            claim,
        };
        let slot = lists.thread(thread);
        let id = slot.entries.push(serial, entry);
        let purge = kind != Kind::Private && delay != 0 && !slot.purging;
        slot.purging |= purge;
        (id, purge)
    };
    // Outside of the lock, which dropping it takes.
    drop(used);
    if purge {
        let delay = Duration::from_millis(delay.into());
        purge_later(shared, place, thread.index, delay);
    }
    id
}

/// The servers whose connections on this thread are to be purged, the next one first (C:
/// `idle_conn_srv`, a tree for each thread).
#[derive(Default)]
struct Purges {
    due: BTreeMap<(Instant, u64), (Place, Duration)>,
    added: u64,
    /// The task which goes through them is there.
    running: bool,
}

impl Purges {
    fn add(&mut self, at: Instant, place: Place, delay: Duration) {
        self.added += 1;
        self.due.insert((at, self.added), (place, delay));
    }
}

thread_local! {
    static PURGES: RefCell<Purges> = RefCell::default();
}

/// Has `place` purged in `delay`. C has one task for each thread, which a server with a shorter delay
/// does not bring forward: it waits for the time it was set to.
fn purge_later(shared: &Arc<Shared>, place: Place, thread: usize, delay: Duration) {
    let start = PURGES.with_borrow_mut(|purges| {
        purges.add(Instant::now() + delay, place, delay);
        !std::mem::replace(&mut purges.running, true)
    });
    if start {
        spawn_local(purge_due(shared.clone(), thread));
    }
}

/// The purge task of one thread (`idle_conn_task`).
async fn purge_due(shared: Arc<Shared>, thread: usize) {
    loop {
        let next = PURGES.with_borrow_mut(|purges| {
            let next = purges.due.keys().next().map(|&(at, _)| at);
            purges.running = next.is_some();
            next
        });
        let Some(next) = next else { return };
        sleep_until(next).await;
        let now = Instant::now();
        while let Some((place, delay)) = PURGES.with_borrow_mut(|purges| {
            let first = purges
                .due
                .first_entry()
                .filter(|e| crate::runtime::timer::is_over(e.key().0))?;
            Some(first.remove())
        }) {
            let mut lists = pool(&shared, place).lists.lock();
            if lists.purge(thread) {
                PURGES.with_borrow_mut(|purges| purges.add(now + delay, place, delay));
            } else {
                lists.threads[thread].purging = false;
            }
        }
    }
}

/// With more descriptors in use than `tune.pool-high-fd-ratio` allows, closes
/// an idle connection of the server, the oldest of this thread if it has one.
pub fn relieve(shared: &Shared, place: Place, thread: ThreadInfo) {
    if used_descriptors(shared) <= descriptor_limit(shared, shared.global.tune.pool_high_fd_ratio) {
        return;
    }
    let mut lists = pool(shared, place).lists.lock();
    if let Some(killed) = lists.oldest(thread.index) {
        killed.gone();
        return;
    }
    let count = lists.threads.len();
    let others = (1..count).map(|at| (thread.index + at) % count);
    let take = if shared.global.tune.idle_pool_shared {
        count
    } else {
        1
    };
    for other in others.take(take) {
        if let Some(killed) = lists.oldest(other) {
            killed.gone();
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::new(Address::V4(std::net::Ipv4Addr::LOCALHOST), 80)
    }

    fn lists(kinds: &[Kind], used: u32, max_used: u32, need: u32) -> Lists {
        let mut lists = Lists {
            used,
            max_used,
            need,
            ..Lists::default()
        };
        for (id, &kind) in kinds.iter().enumerate() {
            match kind {
                Kind::Idle => lists.idle += 1,
                Kind::Safe => lists.safe += 1,
                Kind::Private => lists.private += 1,
            }
            let (claim, _) = oneshot::channel();
            lists
                .thread(ThreadInfo { index: 0, group: 0 })
                .entries
                .push(
                    id as u64 + 1,
                    Entry {
                        id: id as u64,
                        kind,
                        key: key(),
                        bound: false,
                        fd: -1,
                        open: None,
                        claim: Claimer::Task(claim),
                    },
                );
        }
        lists
    }

    #[test]
    fn an_unused_connection_lives_three_periods() {
        // One request: one connection was in use, and is idle now.
        let mut lists = lists(&[Kind::Idle], 0, 1, 1);
        assert!(lists.purge(0));
        assert_eq!((lists.need, lists.max_used), (1, 0));
        assert!(lists.purge(0));
        assert_eq!(lists.need, 0);
        assert!(!lists.purge(0));
        assert_eq!(lists.idle, 0);
    }

    #[test]
    fn half_of_the_spare_ones_go_each_period() {
        let kinds = [Kind::Idle; 8];
        let mut lists = lists(&kinds, 0, 0, 0);
        assert!(lists.purge(0));
        // Four spare, and one more than the thread's share.
        assert_eq!(lists.idle, 3);
    }

    #[test]
    fn private_ones_are_not_purged() {
        let mut lists = lists(&[Kind::Private, Kind::Safe], 0, 0, 0);
        assert!(!lists.purge(0));
        assert_eq!((lists.private, lists.safe), (1, 0));
    }
}
