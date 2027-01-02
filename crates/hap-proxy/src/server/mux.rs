//! Connections to servers which carry the streams of many clients at once,
//! whatever protocol they speak: which of them a stream may use, and where one
//! waits while it has none. The protocols are [`crate::h2::backend`],
//! [`crate::quic::backend`] and [`crate::fcgi`].
//! C: backend.c: connect_server, be_reuse_connection; mux_h2.c: h2_detach and
//! mux_quic.c: qcm_strm_detach, which treat a connection alike

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::collections::hash_map::{Entry, RandomState};
use std::hash::BuildHasher;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use hap_net::{Connecting, Transport};
use tokio::sync::{Notify, oneshot};

use crate::fcgi;
use crate::h2;
use crate::quic::backend as quic;
use crate::runtime::{Shared, ThreadInfo};
use crate::server::handle::Handle;
use crate::server::idle::{self, Claim, Key, Lease, Owned, Place};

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

/// What the lists know of a connection.
pub struct Listing {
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
    /// How it is claimed, while a stream has it back: its task goes on
    /// listening, and it is listed with this again.
    pub spare: Option<oneshot::Sender<Claim>>,
    /// The name it was last listed under to wait, while it does.
    pub name: Option<u64>,
    /// Taken back by a stream of its thread: what the task listens with is
    /// stale.
    pub reclaimed: bool,
    /// Told when a connection which is still being made is there, or will not
    /// be.
    pub connecting: Option<Arc<Notify>>,
}

impl Listing {
    pub fn new(place: Place, lease: Option<Lease>) -> Listing {
        Listing {
            place,
            lease,
            listed: Listed::Nowhere,
            closed: false,
            closing: false,
            parked: None,
            thread: 0,
            spare: None,
            name: None,
            reclaimed: false,
            connecting: None,
        }
    }
}

/// What the lists ask of a connection, whatever it speaks.
pub trait Multiplexed {
    /// `None` once the connection has been given away.
    fn listing(&self) -> Option<&Listing>;
    fn listing_mut(&mut self) -> Option<&mut Listing>;
    /// How many more streams it takes (`avail_streams`).
    fn room(&self) -> u32;
    /// Whether it is of no more use once its streams are gone.
    fn done_for(&self) -> bool;
    /// Whether a stream which gets it cannot use it at all.
    fn refuses(&self) -> bool {
        self.listing().is_none_or(|s| s.closed)
    }
    /// Whether it had broken when a stream got it (`CO_FL_ERROR`).
    fn errored(&self) -> bool {
        false
    }
    /// The session which kept it for itself has ended (`conn_release`).
    fn destroy(&mut self) {}
    /// The streams of the proxy which use it.
    fn attached(&self) -> usize;
    /// Whether it cannot be shared yet for want of the transport
    /// (`CO_FL_WAIT_XPRT`).
    fn is_unconnected(&self) -> bool {
        false
    }
    /// Has it end without a word to the server.
    fn fail_silently(&mut self);
    /// Has its task look at it.
    fn wake(&self);
    /// Whether a stream of the thread can take it back without a word to its
    /// task, which then goes on listening to be claimed.
    fn keeps_claim(&self) -> bool {
        false
    }
}

/// The protocol a connection speaks, and its state.
enum Protocol {
    H2(h2::backend::Link),
    Quic(quic::Link),
    Fcgi(fcgi::Link),
}

/// A multiplexed connection which is being made, and can be shared already.
pub enum Pending {
    H2(h2::backend::Pending),
    Fcgi(fcgi::Pending),
}

impl Pending {
    pub fn new(fcgi: bool, shared: &Arc<Shared>, lease: Lease, max_reuse: i32) -> Option<Pending> {
        if fcgi {
            fcgi::Pending::new(shared, lease, max_reuse).map(Pending::Fcgi)
        } else {
            let made = h2::backend::Pending::new(shared, lease, max_reuse);
            Some(Pending::H2(made))
        }
    }

    pub fn server(&self) -> Option<&Rc<Server>> {
        match self {
            Pending::H2(made) => made.server(),
            Pending::Fcgi(made) => made.server(),
        }
    }

    /// Starts the protocol on the connection, `learn` adding what is known of
    /// it now.
    pub fn established(
        self,
        transport: Transport,
        learn: impl FnOnce(&mut Lease),
    ) -> Option<Rc<Server>> {
        match self {
            Pending::H2(made) => made.established(transport, learn),
            Pending::Fcgi(made) => made.established(transport, learn),
        }
    }
}

/// A multiplexed connection which takes requests before it is connected.
pub fn start_connecting(
    shared: &Arc<Shared>,
    lease: Lease,
    max_reuse: i32,
    connecting: Connecting,
    first: Vec<u8>,
    setup: Option<h2::backend::Setup>,
) -> Option<Rc<Server>> {
    let start = h2::backend::start_connecting;
    Some(start(shared, lease, max_reuse, connecting, first, setup))
}

/// A connection without streams on its way to the stream which takes it.
pub enum Parked {
    H2(h2::backend::Parked),
    Fcgi(fcgi::Parked),
}

impl Parked {
    /// The lease of the connection, which the lists give its count back.
    pub fn lease(&mut self) -> Option<&mut Lease> {
        match self {
            Parked::H2(parked) => parked.lease(),
            Parked::Fcgi(parked) => parked.lease(),
        }
    }

    /// Takes up the connection; `None` if it cannot be.
    pub fn resume(self, shared: &Arc<Shared>) -> Option<Rc<Server>> {
        match self {
            Parked::H2(parked) => h2::backend::resume(shared, parked),
            Parked::Fcgi(parked) => fcgi::resume(shared, parked),
        }
    }
}

/// A connection to a server, on the thread which serves it.
pub struct Server {
    protocol: Protocol,
    shared: Arc<Shared>,
    /// The session whose connection it is, while it is one's.
    owner: RefCell<Weak<RefCell<Owned>>>,
    /// The name it is known by among those of the thread.
    pub(crate) id: u64,
    /// The sending side of an HTTP/2 connection over plain TCP, which its
    /// task alone keeps open.
    pub(crate) direct: RefCell<Weak<h2::backend::Sending>>,
    /// Which list of [`Available`] it was last put on.
    filed: Cell<u64>,
}

/// The connections with streams and room which any stream of a thread may use
/// (`per_thr[].avail_conns`), found by their server and key without a walk
/// over those of other keys.
#[derive(Default)]
struct Available {
    state: RandomState,
    /// By the hash of server and key, each list in the order its connections
    /// were put there and none of them empty. Two whose hashes are equal share
    /// one, which [`Server::fits`] tells apart.
    lists: HashMap<u64, Vec<Rc<Server>>>,
}

impl Available {
    fn filing(&self, place: Place, key: &Key) -> u64 {
        self.state.hash_one((place, key))
    }
}

thread_local! {
    static AVAILABLE: RefCell<Available> = RefCell::default();
    static NEXT: Cell<u64> = const { Cell::new(1) };
    static PARKED: RefCell<Parking> = RefCell::default();
}

/// Those of a thread which wait without streams.
#[derive(Default)]
struct Parking {
    /// By the name the idle lists of their server know them by.
    waiting: HashMap<(Place, u64), Rc<Server>>,
    /// Under which one of them waits, by [`Server::id`].
    names: HashMap<u64, (Place, u64)>,
}

impl Parking {
    fn add(&mut self, place: Place, name: u64, server: Rc<Server>) {
        if let Some(before) = self.names.insert(server.id, (place, name)) {
            self.waiting.remove(&before);
        }
        self.waiting.insert((place, name), server);
    }

    fn take(&mut self, place: Place, name: u64) -> Option<Rc<Server>> {
        let server = self.waiting.remove(&(place, name))?;
        self.names.remove(&server.id);
        Some(server)
    }

    fn forget(&mut self, server: u64) {
        if let Some(name) = self.names.remove(&server) {
            self.waiting.remove(&name);
        }
    }
}

/// The waiting connection `id` of `place`, if it is one of this thread:
/// `Ok(None)` if it is one which is no use any more. `claim` is how it was to
/// be asked for, which is given back if it is none of this thread's.
pub fn reclaim(
    place: Place,
    id: u64,
    claim: oneshot::Sender<Claim>,
) -> Result<Option<Rc<Server>>, oneshot::Sender<Claim>> {
    let found = PARKED.with_borrow_mut(|parked| parked.take(place, id));
    let Some(server) = found else {
        return Err(claim);
    };
    let mut conn = server.conn().borrow_mut();
    let fit = !conn.done_for();
    let kept = fit && conn.keeps_claim();
    if let Some(state) = conn.listing_mut() {
        state.name = None;
        if kept {
            state.spare = Some(claim);
        } else {
            state.reclaimed = true;
            state.parked = None;
            state.closing |= !fit;
        }
    }
    if !kept {
        conn.wake();
    }
    drop(conn);
    Ok(fit.then_some(server))
}

/// Ends the waiting connection `id` of `place`, if it is one of this thread:
/// its session has ended.
pub(crate) fn destroy(place: Place, id: u64) {
    let server = PARKED.with_borrow_mut(|parked| parked.take(place, id));
    if let Some(server) = server {
        release(&server);
    }
}

/// Ends the connection of `server` as `conn_release()` does.
pub(crate) fn release(server: &Server) {
    if let Ok(mut conn) = server.conn().try_borrow_mut() {
        conn.destroy();
        conn.wake();
    }
}

/// Takes a connection off those which wait on this thread.
pub(crate) fn unparked(id: u64) {
    PARKED.with_borrow_mut(|parked| parked.forget(id));
}

/// The first connection of the thread with room for `place` and `key`, off the
/// list once it has no room left (`be_reuse_connection`).
pub fn available(place: Place, key: &Key) -> Option<Rc<Server>> {
    let found = AVAILABLE.with_borrow(|available| {
        if available.lists.is_empty() {
            return None;
        }
        let list = available.lists.get(&available.filing(place, key))?;
        list.iter().find(|s| s.fits(place, key)).cloned()
    })?;
    let room = found.room();
    if room <= 1 {
        found.unavailable();
        if let Some(state) = found.conn().borrow_mut().listing_mut() {
            state.listed = Listed::Nowhere;
        }
    }
    (room >= 1).then_some(found)
}

impl Server {
    pub(crate) fn h2(shared: &Arc<Shared>, link: h2::backend::Link) -> Rc<Server> {
        Server::new(shared, Protocol::H2(link))
    }

    pub(crate) fn quic(shared: &Arc<Shared>, link: quic::Link) -> Rc<Server> {
        Server::new(shared, Protocol::Quic(link))
    }

    pub(crate) fn fcgi(shared: &Arc<Shared>, link: fcgi::Link) -> Rc<Server> {
        Server::new(shared, Protocol::Fcgi(link))
    }

    fn new(shared: &Arc<Shared>, protocol: Protocol) -> Rc<Server> {
        let id = NEXT.with(|next| {
            let id = next.get();
            next.set(id + 1);
            id
        });
        Rc::new(Server {
            protocol,
            shared: shared.clone(),
            owner: RefCell::new(Weak::new()),
            id,
            filed: Cell::new(0),
            direct: RefCell::new(Weak::new()),
        })
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    fn conn(&self) -> &RefCell<dyn Multiplexed> {
        match &self.protocol {
            Protocol::H2(link) => &**link,
            Protocol::Quic(link) => &**link,
            Protocol::Fcgi(link) => &**link,
        }
    }

    /// How many more streams it takes.
    pub fn room(&self) -> u32 {
        self.conn().borrow().room()
    }

    pub fn place(&self) -> Option<Place> {
        self.conn().borrow().listing().map(|s| s.place)
    }

    pub fn fits(&self, place: Place, key: &Key) -> bool {
        self.conn()
            .borrow()
            .listing()
            .is_some_and(|s| s.place == place && s.lease.as_ref().is_some_and(|l| l.key == *key))
    }

    /// Takes a stream of the connection.
    pub fn attach(self: &Rc<Server>, thread: ThreadInfo) -> Option<Handle> {
        match &self.protocol {
            Protocol::H2(link) => h2::backend::attach(self, link, thread).map(Handle::H2),
            Protocol::Quic(link) => quic::attach(self, link, thread).map(Handle::Quic),
            Protocol::Fcgi(link) => fcgi::attach(self, link, thread).map(Handle::Fcgi),
        }
    }

    /// Puts the connection among those any stream of the thread may use.
    pub fn make_available(self: &Rc<Server>) {
        let mut conn = self.conn().borrow_mut();
        let Some(state) = conn.listing_mut() else {
            return;
        };
        // One without a lease, a health check's, fits no request.
        if state.listed == Listed::Nowhere
            && let Some(lease) = &state.lease
        {
            let place = state.place;
            AVAILABLE.with_borrow_mut(|available| {
                let filed = available.filing(place, &lease.key);
                self.filed.set(filed);
                available.lists.entry(filed).or_default().push(self.clone());
            });
            state.listed = Listed::Available;
        }
    }

    /// Makes it the connection of the session of `owner`.
    pub fn give_to(self: &Rc<Server>, owner: &idle::Private) {
        {
            let mut conn = self.conn().borrow_mut();
            let Some(state) = conn.listing_mut() else {
                return;
            };
            if state.listed == Listed::Session {
                return;
            }
            state.listed = Listed::Session;
            // One which others may have had goes to the end of the list.
            if let Some(lease) = state.lease.as_mut().filter(|l| !l.private) {
                lease.order = idle::next_order();
            }
        }
        self.unavailable();
        *self.owner.borrow_mut() = owner.weak();
        owner.own_busy(self.clone());
    }

    /// The response ties the connection to the session (`conn_set_private`).
    pub fn set_private(self: &Rc<Server>, owner: &idle::Private) {
        self.with_lease(Lease::set_private);
        self.give_to(owner);
    }

    pub fn is_connecting(&self) -> bool {
        let conn = self.conn().borrow();
        conn.listing().is_some_and(|s| s.connecting.is_some()) || conn.is_unconnected()
    }

    /// Changes what the lists know of the connection.
    pub fn with_lease(&self, change: impl FnOnce(&mut Lease)) {
        if let Some(lease) = self
            .conn()
            .borrow_mut()
            .listing_mut()
            .and_then(|s| s.lease.as_mut())
        {
            change(lease);
        }
    }

    /// Whether only the session which has it may use it again.
    pub fn private(&self) -> bool {
        self.conn()
            .borrow()
            .listing()
            .and_then(|s| s.lease.as_ref())
            .is_some_and(|l| l.private)
    }

    /// Its place on the list of a session.
    pub(crate) fn order(&self) -> u64 {
        let conn = self.conn().borrow();
        let lease = conn.listing().and_then(|s| s.lease.as_ref());
        lease.map_or(0, |l| l.order)
    }

    /// Takes it off the list of those with room.
    fn unavailable(&self) {
        // Dropped outside of the borrow, which that may come back to.
        let gone = AVAILABLE.with_borrow_mut(|available| {
            let Entry::Occupied(mut list) = available.lists.entry(self.filed.get()) else {
                return None;
            };
            let at = list.get().iter().position(|s| s.id == self.id)?;
            let gone = list.get_mut().remove(at);
            if list.get().is_empty() {
                list.remove();
            }
            Some(gone)
        });
        drop(gone);
    }

    /// Takes it off all lists.
    pub fn unlist(&self) {
        let listed = self
            .conn()
            .borrow_mut()
            .listing_mut()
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
        self.conn()
            .borrow()
            .listing()
            .and_then(|s| s.connecting.clone())
    }

    /// Waits for a connection which another stream makes. False if it could
    /// not be had.
    pub async fn established(&self) -> bool {
        while let Some(connecting) = self.connecting() {
            connecting.notified().await;
        }
        !self.conn().borrow().refuses()
    }

    pub fn errored(&self) -> bool {
        self.conn().borrow().errored()
    }

    /// Ends the connection with nothing more said of it.
    pub fn abort(&self) {
        if let Ok(mut conn) = self.conn().try_borrow_mut() {
            conn.fail_silently();
        }
        self.close();
    }

    /// Ends the connection.
    pub fn close(&self) {
        self.unlist();
        let mut conn = self.conn().borrow_mut();
        if let Some(state) = conn.listing_mut() {
            state.closing = true;
        }
        conn.wake();
    }

    /// Closes a connection without streams which nobody wants.
    fn discard(&self) {
        if let Some(state) = self.conn().borrow_mut().listing_mut()
            && let Some(lease) = &mut state.lease
        {
            lease.discard();
        }
        self.close();
    }

    /// What is done with the connection when a stream has left it.
    pub(crate) fn detached(self: &Rc<Server>, thread: ThreadInfo) {
        let (attached, dead, private, listed, room, closing) = {
            let conn = self.conn().borrow();
            let Some(state) = conn.listing() else {
                return;
            };
            let Some(lease) = &state.lease else {
                return;
            };
            (
                conn.attached(),
                conn.done_for(),
                lease.private,
                state.listed,
                conn.room() > 0,
                state.closing,
            )
        };
        // One still being made is its maker's to end.
        if closing || self.connecting().is_some() {
            return;
        }
        if attached == 0 && dead {
            self.discard();
        } else if private {
            if attached == 0 {
                let owner = self.owner.borrow().upgrade();
                self.unlist();
                match owner {
                    Some(owner) if room => self.park(thread, Some(idle::Private::from(owner))),
                    _ => self.discard(),
                }
            }
        } else if attached == 0 {
            self.unlist();
            if room {
                self.park(thread, None);
            } else {
                self.discard();
            }
        } else if listed == Listed::Nowhere && room && !dead {
            self.make_available();
        }
    }

    /// Has a connection without streams wait for the next one, among those of
    /// its server or of its session, if it is wanted there.
    fn park(self: &Rc<Server>, thread: ThreadInfo, owner: Option<idle::Private>) {
        let mut conn = self.conn().borrow_mut();
        let Some(state) = conn.listing_mut() else {
            return;
        };
        let most = self.shared.proxies[state.place.backend]
            .connections
            .session_server_connections;
        state.thread = thread.index;
        let Some(lease) = &mut state.lease else {
            return;
        };
        let spare = state.spare.take();
        let parked = match owner {
            Some(mut owner) => owner.keep_again(&self.shared, thread, most, lease, spare),
            None => idle::park_again(&self.shared, thread, lease, spare),
        };
        // A task which listens already has nothing to be told.
        let told = match parked {
            Some((receiver, id)) => {
                let (place, server) = (state.place, self.clone());
                PARKED.with_borrow_mut(|parked| parked.add(place, id, server));
                state.name = Some(id);
                let new = receiver.is_some();
                if let Some(receiver) = receiver {
                    state.parked = Some((receiver, id));
                }
                new
            }
            None => {
                lease.discard();
                state.closing = true;
                true
            }
        };
        if told {
            conn.wake();
        }
    }
}
