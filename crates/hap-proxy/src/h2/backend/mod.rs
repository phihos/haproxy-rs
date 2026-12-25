//! HTTP/2 to servers: one connection carries the streams of many clients at
//! once. A task reads and writes its frames ([`task`]); the streams of the
//! proxy use it through a [`Handle`]. A connection with room is found by the
//! streams of its own thread; one without streams waits among the idle ones of
//! its server, where another thread may take it over.
//! C: mux_h2.c, the backend side; backend.c: connect_server

mod handle;
pub(super) mod receive;
mod task;
#[cfg(test)]
mod tests;

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Arc;

use hap_net::Transport;
use tokio::sync::{Notify, oneshot};

use super::conn::{Config, Conn, Link, Phase, State as StreamState};
use crate::runtime::counters::h2;
use crate::runtime::{Shared, ThreadInfo};
use crate::server::idle::{self, Claim, Key, Lease, Owned, Place};

pub use handle::{Handle, Taken};
pub use task::{Parked, Pending, resume, start_check, start_connecting};

/// Who finds a connection which has streams and room for more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Listed {
    #[default]
    Nowhere,
    /// Any stream of the thread.
    Available,
    /// The streams of one session.
    Session,
}

/// What only a connection to a server has.
pub struct State {
    /// Streams which may be open at once (`streams_limit`), and the most we
    /// let the server say.
    pub limit: u32,
    hard: u32,
    /// Streams attached whose request has not gone out (`nb_reserved`).
    pub reserved: u32,
    /// Streams the connection has had (`stream_cnt`).
    stream_count: u32,
    /// `max-reuse`
    max_reuse: i32,
    /// The server it goes to.
    pub place: Place,
    /// The connection, its two ends and what names it. That of a health
    /// check has none: it serves the check and no one else.
    pub lease: Option<Lease>,
    pub listed: Listed,
    /// The other side has closed, or the connection broke.
    pub closed: bool,
    /// The task is to end.
    pub closing: bool,
    /// While it waits without streams: what asks for it, and the name it
    /// waits under.
    pub parked: Option<(oneshot::Receiver<Claim>, u64)>,
    /// The thread it waits on.
    pub thread: usize,
    /// Taken back by a stream of its thread: what the task listens with is
    /// stale.
    pub reclaimed: bool,
    /// Told when a connection which is still being made is there, or will not
    /// be.
    pub connecting: Option<Arc<Notify>>,
    /// The TCP connection is not there yet, which keeps it from the other
    /// streams of its session (`CO_FL_WAIT_XPRT`).
    pub unconnected: bool,
    /// Told when the server's first SETTINGS are in, or cannot come.
    pub settled: Arc<Notify>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("limit", &self.limit)
            .field("reserved", &self.reserved)
            .field("listed", &self.listed)
            .finish_non_exhaustive()
    }
}

impl State {
    pub(super) fn new(
        config: &Config,
        max_reuse: i32,
        place: Place,
        lease: Option<Lease>,
    ) -> State {
        State {
            limit: config.streams,
            hard: config.streams,
            reserved: 0,
            stream_count: 0,
            max_reuse,
            place,
            lease,
            listed: Listed::Nowhere,
            closed: false,
            closing: false,
            parked: None,
            thread: 0,
            reclaimed: false,
            connecting: None,
            unconnected: false,
            settled: Arc::new(Notify::new()),
        }
    }

    /// `SETTINGS_MAX_CONCURRENT_STREAMS` of the server.
    pub(super) fn set_limit(&mut self, value: u32) {
        self.limit = value.min(self.hard);
    }
}

impl Conn {
    fn server_state(&self) -> Option<&State> {
        self.server.as_deref()
    }

    /// Whether no further stream can be opened on a connection to a server
    /// (`h2c_reached_last_stream`).
    fn no_new_stream(&self) -> bool {
        self.last_sid.is_some() || self.max_id >= hap_http::h2::MAX_STREAM_ID
    }

    /// How many more streams the connection may take (`h2_avail_streams`).
    pub fn available(&self) -> u32 {
        let Some(state) = self.server_state() else {
            return 0;
        };
        if self.no_new_stream()
            || self.phase >= Phase::Error
            || self.err_pending
            || state.closed
            || state.closing
        {
            return 0;
        }
        let used = self.open.saturating_add(state.reserved);
        let ids = (hap_http::h2::MAX_STREAM_ID - self.max_id) / 2;
        let mut free = state
            .limit
            .saturating_sub(used)
            .min(ids.saturating_sub(state.reserved + 1));
        if free > 0 && state.max_reuse >= 0 {
            let max = state.max_reuse as u32;
            let left = if state.stream_count <= max {
                max - state.stream_count + 1
            } else {
                0
            };
            free = free.min(left);
        }
        free
    }

    /// Whether the connection is of no more use once its streams are gone
    /// (`h2c_is_dead`).
    pub fn done_for(&self) -> bool {
        let closed = self.server_state().is_some_and(|s| s.closed);
        closed
            || self.err_pending
            || self.phase >= Phase::Failed
            || self.no_new_stream()
            || self.goaway_failed
    }
}

/// A connection to a server, on the thread which serves it.
pub struct Server {
    link: Link,
    shared: Arc<Shared>,
    /// The session whose connection it is, while it is one's.
    owner: RefCell<Weak<RefCell<Owned>>>,
    /// The name it is known by among those of the thread.
    pub(crate) id: u64,
}

thread_local! {
    /// The connections with streams and room which any stream of this thread
    /// may use (`per_thr[].avail_conns`), in the order they were put here.
    static AVAILABLE: RefCell<Vec<Rc<Server>>> = const { RefCell::new(Vec::new()) };
    static NEXT: Cell<u64> = const { Cell::new(1) };
    /// Those of the thread which wait without streams, by the name the idle
    /// lists know them by.
    static PARKED: RefCell<Vec<(Place, u64, Rc<Server>)>> = const { RefCell::new(Vec::new()) };
}

/// The waiting connection `id` of `place`, if it is one of this thread:
/// `Some(None)` if it is one which is no use any more.
pub fn reclaim(place: Place, id: u64) -> Option<Option<Rc<Server>>> {
    let server = PARKED.with_borrow_mut(|list| {
        let at = list.iter().position(|&(p, i, _)| p == place && i == id)?;
        Some(list.swap_remove(at).2)
    })?;
    let mut conn = server.link.borrow_mut();
    let fit = !conn.done_for();
    if let Some(state) = conn.server.as_mut() {
        state.reclaimed = true;
        state.parked = None;
        state.closing |= !fit;
    }
    conn.wake.notify_one();
    drop(conn);
    Some(fit.then_some(server))
}

/// Takes a connection off those which wait on this thread.
fn unparked(id: u64) {
    PARKED.with_borrow_mut(|list| list.retain(|(_, _, s)| s.id != id));
}

impl Server {
    fn new(shared: &Arc<Shared>, link: Link) -> Rc<Server> {
        let id = NEXT.with(|next| {
            let id = next.get();
            next.set(id + 1);
            id
        });
        Rc::new(Server {
            link,
            shared: shared.clone(),
            owner: RefCell::new(Weak::new()),
            id,
        })
    }

    /// How many more streams it takes.
    pub fn room(&self) -> u32 {
        self.link.borrow().available()
    }

    pub fn place(&self) -> Option<Place> {
        self.link.borrow().server_state().map(|s| s.place)
    }

    pub fn fits(&self, place: Place, key: &Key) -> bool {
        self.link
            .borrow()
            .server_state()
            .is_some_and(|s| s.place == place && s.lease.as_ref().is_some_and(|l| l.key == *key))
    }

    /// Takes a stream of the connection (`h2_attach`).
    pub fn attach(self: &Rc<Server>, thread: ThreadInfo) -> Option<Handle> {
        {
            let mut conn = self.link.borrow_mut();
            let conn = &mut *conn;
            if conn.available() < 1 {
                return None;
            }
            conn.attached += 1;
            let state = conn.server.as_mut()?;
            state.reserved += 1;
            state.stream_count += 1;
            conn.count(h2::OPEN_STREAMS);
            conn.count(h2::STREAMS);
        }
        task::flush_counts(&self.shared, &self.link);
        Some(Handle::new(self.clone(), thread))
    }

    /// Puts the connection among those any stream of the thread may use.
    pub fn make_available(self: &Rc<Server>) {
        let mut conn = self.link.borrow_mut();
        let Some(state) = conn.server.as_mut() else {
            return;
        };
        if state.listed == Listed::Nowhere {
            state.listed = Listed::Available;
            drop(conn);
            AVAILABLE.with_borrow_mut(|list| list.push(self.clone()));
        }
    }

    /// Makes it the connection of the session of `owner`.
    pub fn give_to(self: &Rc<Server>, owner: &idle::Private) {
        {
            let mut conn = self.link.borrow_mut();
            let Some(state) = conn.server.as_mut() else {
                return;
            };
            if state.listed == Listed::Session {
                return;
            }
            state.listed = Listed::Session;
        }
        self.unavailable();
        *self.owner.borrow_mut() = owner.weak();
        owner.own_busy(self.clone());
    }

    /// The response ties the connection to the session (`conn_set_private`).
    pub fn set_private(self: &Rc<Server>, owner: &idle::Private) {
        if let Some(state) = self.link.borrow_mut().server.as_mut()
            && let Some(lease) = &mut state.lease
        {
            lease.set_private();
        }
        self.give_to(owner);
    }

    pub fn is_connecting(&self) -> bool {
        self.link
            .borrow()
            .server_state()
            .is_some_and(|s| s.connecting.is_some() || s.unconnected)
    }

    /// Changes what the lists know of the connection.
    pub fn with_lease(&self, change: impl FnOnce(&mut Lease)) {
        if let Some(lease) = self
            .link
            .borrow_mut()
            .server
            .as_mut()
            .and_then(|s| s.lease.as_mut())
        {
            change(lease);
        }
    }

    /// Whether only the session which has it may use it again.
    pub fn private(&self) -> bool {
        self.link
            .borrow()
            .server_state()
            .and_then(|s| s.lease.as_ref())
            .is_some_and(|l| l.private)
    }

    /// Takes it off the list of those with room.
    fn unavailable(&self) {
        AVAILABLE.with_borrow_mut(|list| list.retain(|s| s.id != self.id));
    }

    /// Takes it off all lists.
    pub fn unlist(&self) {
        let listed = self
            .link
            .borrow_mut()
            .server
            .as_mut()
            .map_or(Listed::Nowhere, |s| std::mem::take(&mut s.listed));
        match listed {
            Listed::Available => self.unavailable(),
            Listed::Session => {
                if let Some(owner) = self.owner.borrow().upgrade() {
                    owner.borrow_mut().forget_busy(self.id);
                }
                *self.owner.borrow_mut() = Weak::new();
            }
            Listed::Nowhere => {}
        }
    }

    /// What to wait for while the connection is being made.
    fn connecting(&self) -> Option<Arc<Notify>> {
        self.link
            .borrow()
            .server_state()
            .and_then(|s| s.connecting.clone())
    }

    /// Waits for a connection which another stream makes. False if it could
    /// not be had.
    pub async fn established(&self) -> bool {
        while let Some(connecting) = self.connecting() {
            connecting.notified().await;
        }
        self.link.borrow().server_state().is_some_and(|s| !s.closed)
    }

    /// Ends the connection with nothing more said of it.
    pub fn abort(&self) {
        if let Ok(mut conn) = self.link.try_borrow_mut() {
            conn.goaway_failed = true;
        }
        self.close();
    }

    /// Ends the connection.
    pub fn close(&self) {
        self.unlist();
        let mut conn = self.link.borrow_mut();
        if let Some(state) = conn.server.as_mut() {
            state.closing = true;
        }
        conn.wake.notify_one();
    }

    /// What `h2_detach` does with the connection when a stream has left it.
    pub(super) fn detached(self: &Rc<Server>, thread: ThreadInfo) {
        let (attached, dead, private, listed, room) = {
            let conn = self.link.borrow();
            let Some(state) = conn.server_state() else {
                return;
            };
            let Some(lease) = &state.lease else {
                return;
            };
            (
                conn.attached,
                conn.done_for(),
                lease.private,
                state.listed,
                conn.available() > 0,
            )
        };
        // One still being made is its maker's to end.
        if state_is_closing(&self.link) || self.connecting().is_some() {
            return;
        }
        if attached == 0 && dead {
            self.close();
        } else if private {
            if attached == 0 {
                let owner = self.owner.borrow().upgrade();
                self.unlist();
                match owner {
                    Some(owner) if room => self.park(thread, Some(idle::Private::from(owner))),
                    _ => self.close(),
                }
            }
        } else if attached == 0 {
            self.unlist();
            if room {
                self.park(thread, None);
            } else {
                self.close();
            }
        } else if listed == Listed::Nowhere && room {
            self.make_available();
        }
    }

    /// Has a connection without streams wait for the next one, among those of
    /// its server or of its session, if it is wanted there.
    fn park(self: &Rc<Server>, thread: ThreadInfo, owner: Option<idle::Private>) {
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Some(state) = conn.server.as_mut() else {
            return;
        };
        let most = self.shared.proxies[state.place.backend]
            .connections
            .session_server_connections;
        state.thread = thread.index;
        let Some(lease) = &mut state.lease else {
            return;
        };
        let parked = match owner {
            Some(mut owner) => owner.keep_multiplexed(&self.shared, thread, most, lease),
            None => idle::park(&self.shared, thread, lease),
        };
        match parked {
            Some(parked) => {
                let waiting = (state.place, parked.1, self.clone());
                PARKED.with_borrow_mut(|list| list.push(waiting));
                state.parked = Some(parked);
            }
            None => state.closing = true,
        }
        conn.wake.notify_one();
    }
}

fn state_is_closing(link: &Link) -> bool {
    link.borrow().server.as_ref().is_none_or(|s| s.closing)
}

/// The first connection of the thread with room for `place` and `key`, off the
/// list once it has no room left (`be_reuse_connection`).
pub fn available(place: Place, key: &Key) -> Option<Rc<Server>> {
    let found = AVAILABLE.with_borrow(|list| list.iter().find(|s| s.fits(place, key)).cloned())?;
    let room = found.link.borrow().available();
    if room <= 1 {
        found.unavailable();
        if let Some(state) = found.link.borrow_mut().server.as_mut() {
            state.listed = Listed::Nowhere;
        }
    }
    (room >= 1).then_some(found)
}

/// Whether the transport speaks HTTP/2 by what its handshake agreed on.
pub fn negotiated(transport: &Transport) -> bool {
    transport
        .tls()
        .is_some_and(|tls| tls.alpn_protocol() == Some(b"h2"))
}

/// Whether the stream `sid` is still one the peer may be told of.
pub(super) fn open_stream(conn: &Conn, sid: u32) -> bool {
    conn.streams
        .get(&sid)
        .is_some_and(|s| s.state != StreamState::Closed)
}
