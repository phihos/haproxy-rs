//! Accepting connections, with the limits of the `bind` line, the frontend and
//! the process as backpressure: at a limit connections wait in the backlog.
//! An accepted connection goes to the thread which has the least of them
//! ([`spread`]).
//! C: listener.c

mod spread;

use hap_config::global::ListenerQueue;
use hap_config::proxy::options::Flags;
use hap_core::addr::Address;
use std::os::fd::AsRawFd as _;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use hap_net::{
    AcceptAction, AcceptError, AcceptOptions, ClientOptions, Detached, Listener, Peer, Pending,
    Receiver,
};
use tokio::sync::watch;
use tokio::task::{spawn_local, yield_now};

use crate::runtime::timer::sleep;
use crate::watchdog::{watched, watched_in_place};
use tokio::time::Instant;

use crate::log;
use crate::runtime::counters::{LIMITED_BY_RATE, LIMITED_BY_ROOM};
use crate::runtime::hard_stopped;
use crate::runtime::{Shared, State, Status, ThreadInfo};
use crate::session::{self, ClientMux, Session};
use crate::stick;
use crate::stream::options;
use crate::trace::session as trace;
use crate::{Owner, cli};

use self::spread::{Balance, Handed};
pub use self::spread::{Inbox, Queues, queues};
use crate::runtime::NO_CONNECTION;

/// One connection in a count with a limit, 0 being none. It gives back what it
/// took when it goes, and nothing else.
struct Count {
    count: Arc<AtomicU32>,
    /// What it came to with this one (`next_conn`, `next_feconn`), which is
    /// what a high water mark is given: others may be looking at once.
    taken: u32,
    /// It took the last room there was.
    last: bool,
}

impl Count {
    fn take(count: &Arc<AtomicU32>, limit: u32) -> Option<Count> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (limit != NO_CONNECTION && (limit == 0 || n < limit)).then(|| n + 1)
            })
            .ok()
            .map(|before| Count {
                count: count.clone(),
                taken: before + 1,
                last: limit != 0 && before + 1 >= limit,
            })
    }
}

impl Drop for Count {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The counts one connection is in: its `bind` line's, its frontend's and, for
/// those of proxies, the process's (`actconn`).
struct Counts {
    _listener: Count,
    _frontend: Count,
    _process: Option<Count>,
}

impl Counts {
    /// Whether another may have found a limit reached because of these.
    fn filled(&self) -> bool {
        self._listener.last || self._frontend.last || self._process.as_ref().is_some_and(|c| c.last)
    }

    fn frontend_taken(&self) -> u32 {
        self._frontend.taken
    }

    /// All of them, or none if one limit is reached.
    fn take(shared: &Shared, socket: &Socket) -> Option<Counts> {
        let listener = Count::take(&socket.connections, socket.max_connections)?;
        let (frontend, process) = match socket.owner {
            Owner::Frontend { proxy, .. } => {
                let limit = shared.accept_limit(proxy);
                let frontend = Count::take(&shared.states[proxy].connections, limit)?;
                let limit = shared.max_connections.load(Ordering::Relaxed);
                let process = Count::take(&shared.connections, limit)?;
                (frontend, Some(process))
            }
            // `stats socket` is not held to `global.maxconn`, and has the
            // limit of the CLI's frontend.
            Owner::Forward { section, .. } => {
                let section = &shared.logs.forward_sections[section];
                let frontend = Count::take(
                    &section.connections,
                    section.max_conn.load(Ordering::Relaxed),
                )?;
                let limit = shared.max_connections.load(Ordering::Relaxed);
                (frontend, Some(Count::take(&shared.connections, limit)?))
            }
            // Not held to `global.maxconn` either (`BC_O_UNLIMITED`).
            Owner::Peers { section, .. } => {
                let section = &shared.peers.sections[section];
                let limit = section.max_connections;
                (Count::take(&section.connections, limit)?, None)
            }
            Owner::Cli { .. } => {
                let limit = shared.cli_max_conn.load(Ordering::Relaxed);
                (Count::take(&shared.cli_connections, limit)?, None)
            }
        };
        Some(Counts {
            _listener: listener,
            _frontend: frontend,
            _process: process,
        })
    }
}

/// What an accepted connection holds while it lasts. Its end, and nothing
/// else, wakes the listeners that wait at a limit.
pub(crate) struct Slot {
    shared: Arc<Shared>,
    counts: Option<Counts>,
    /// The thread which has it, once it is there.
    held: Option<(Arc<Balance>, usize)>,
    /// The session of a connection which [`admit`] counted, for the traces;
    /// an accepted one is traced where it is served.
    traced: Option<Box<trace::Traced>>,
}

impl Slot {
    /// The connection is `thread`'s from now on.
    fn arrive(&mut self, balance: &Arc<Balance>, thread: usize) {
        balance.take(thread);
        self.held = Some((balance.clone(), thread));
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.counts = None;
        if let Some((balance, thread)) = self.held.take() {
            balance.release(thread);
        }
        self.shared.jobs.fetch_sub(1, Ordering::AcqRel);
        self.shared.released.notify_waiters();
        if let Some(traced) = &self.traced {
            trace::closed(&self.shared, || **traced);
        }
    }
}

/// A connection which may yet become a session, as the limits on sessions
/// see it until it has been looked at once.
pub(crate) struct Arriving {
    shared: Arc<Shared>,
    frontend: usize,
}

impl Arriving {
    fn new(shared: &Arc<Shared>, frontend: usize) -> Arriving {
        shared.arriving.fetch_add(1, Ordering::AcqRel);
        shared.states[frontend]
            .arriving
            .fetch_add(1, Ordering::AcqRel);
        Arriving {
            shared: shared.clone(),
            frontend,
        }
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        self.shared.arriving.fetch_sub(1, Ordering::AcqRel);
        self.shared.states[self.frontend]
            .arriving
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// What accepting came to.
enum Taken {
    /// The socket is not ours to accept on any more.
    Gone,
    Connection(Detached, Peer, Slot, Option<Arriving>),
    /// A limit is reached: the connection waits in the backlog.
    Full,
    /// A limit on the rate allows no more now.
    Limited(Duration),
    /// Another thread took it.
    Nothing,
    Failed(AcceptError),
}

/// A connection's place in the process's count (`actconn`), taken before
/// there is a session: a QUIC connection has it from its first datagram.
pub(crate) struct Reserved(Count);

pub(crate) fn reserve(shared: &Shared) -> Option<Reserved> {
    let limit = shared.max_connections.load(Ordering::Relaxed);
    Count::take(&shared.connections, limit).map(Reserved)
}

/// What [`admit`] gives a connection for the time it lasts.
pub(crate) type Admitted = (Slot, Option<Arriving>);

/// Counts a connection which does not come from accepting on `socket`, one of
/// QUIC, as [`run`] counts those which do. While a limit allows none, it is
/// given back what it brought, with how long a limit on a rate asks it to
/// wait.
pub(crate) fn admit(
    shared: &Arc<Shared>,
    socket: &Socket,
    process: Reserved,
) -> Result<Admitted, (Reserved, Option<Duration>)> {
    let _one_at_a_time = shared.accepting.lock();
    let Owner::Frontend { proxy, bind } = socket.owner else {
        return Err((process, None));
    };
    if let Some(wait) = rate_wait(shared, proxy, bind) {
        // The listener says `WAITING` until the connection is tried again.
        let (shared, at) = (shared.clone(), socket.at);
        shared.listeners[at].counters.lock().limited |= LIMITED_BY_RATE;
        spawn_local(async move {
            sleep(wait).await;
            shared.listeners[at].counters.lock().limited &= !LIMITED_BY_RATE;
        });
        return Err((process, Some(wait)));
    }
    let limit = shared.accept_limit(proxy);
    let taken = Count::take(&socket.connections, socket.max_connections).and_then(|listener| {
        let frontend = Count::take(&shared.states[proxy].connections, limit)?;
        Some((listener, frontend))
    });
    let Some((listener, frontend)) = taken else {
        note_room(shared, socket);
        return Err((process, None));
    };
    shared.jobs.fetch_add(1, Ordering::AcqRel);
    count(shared, socket, listener.taken, frontend.taken);
    note_room(shared, socket);
    shared.states[proxy]
        .accepted
        .fetch_add(1, Ordering::Relaxed);
    // QUIC and reverse connections have no descriptor of their own.
    static ADMITTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
    let traced = trace::Traced {
        session: usize::MAX / 2 + ADMITTED.fetch_add(1, Ordering::Relaxed),
        frontend: proxy + 1,
        listener: socket.at + 1,
    };
    trace::opened(shared, || traced);
    let slot = Slot {
        shared: shared.clone(),
        counts: Some(Counts {
            _listener: listener,
            _frontend: frontend,
            _process: Some(process.0),
        }),
        held: None,
        traced: Some(Box::new(traced)),
    };
    Ok((slot, Some(Arriving::new(shared, proxy))))
}

/// Whether the frontend and the process have room for one more connection.
pub(crate) fn has_room(shared: &Shared, proxy: usize, quic: bool) -> bool {
    let frontend = shared.states[proxy].connections.load(Ordering::Relaxed);
    let process = shared.connections.load(Ordering::Relaxed);
    let limit = shared.max_connections.load(Ordering::Relaxed);
    let full = |held: u32, limit: u32| limit != 0 && held >= limit;
    // `set maxconn frontend` 0 lets nothing in.
    if shared.accept_limit(proxy) == NO_CONNECTION {
        return false;
    }
    // A QUIC connection has its place in the process before it is accepted, so
    // `maxconn` of `global` never holds its listener back.
    !full(frontend, shared.frontend_limit(proxy)) && (quic || !full(process, limit))
}

/// Whether the listener at `at` waits for a limit to let it go on
/// (`LI_LIMITED`).
pub(crate) fn waits(shared: &Shared, at: usize) -> bool {
    let listener = &shared.listeners[at];
    let limited = listener.counters.lock().limited;
    let room = match listener.owner {
        Owner::Frontend { proxy, .. } => has_room(shared, proxy, listener.endpoint.datagram),
        _ => true,
    };
    limited & LIMITED_BY_RATE != 0 || (limited & LIMITED_BY_ROOM != 0 && !room)
}

/// To be called before a `maxconn` changes. C wakes the listeners which wait
/// as soon as there is room, so one which has room now does not wait any more,
/// whatever the new limit says.
pub(crate) fn forget_room(shared: &Shared) {
    for listener in shared.listeners.iter() {
        if let Owner::Frontend { proxy, .. } = listener.owner
            && has_room(shared, proxy, listener.endpoint.datagram)
        {
            listener.counters.lock().limited &= !LIMITED_BY_ROOM;
        }
    }
}

/// Notes in the listener's counters that it left no room, as C's does on
/// finding none (`limit_listener`).
fn note_room(shared: &Shared, socket: &Socket) {
    if let Owner::Frontend { proxy, .. } = socket.owner {
        let quic = shared.listeners[socket.at].endpoint.datagram;
        let full = !has_room(shared, proxy, quic);
        let mut counters = shared.listeners[socket.at].counters.lock();
        counters.limited &= !LIMITED_BY_ROOM;
        counters.limited |= u8::from(full) * LIMITED_BY_ROOM;
    }
}

/// Whether a limit on a rate holds connections of the `bind` line.
fn rate_limited(shared: &Shared, proxy: usize, bind: usize) -> bool {
    shared.conn_rate_limit.load(Ordering::Relaxed) != 0
        || shared.session_rate_limit.load(Ordering::Relaxed) != 0
        || shared.proxies[proxy].connections.session_rate_limit != 0
        || shared.proxies[proxy].binds[bind].tls.enabled
            && shared.ssl_rate_limit.load(Ordering::Relaxed) != 0
}

/// Counts the pending connection and accepts it, if the limits allow. As in C
/// the counts are taken before it is known which of the threads woken gets the
/// connection, without a lock: the others give them back.
fn accept(
    shared: &Arc<Shared>,
    socket: &Socket,
    mut pending: Pending<'_>,
    options: &AcceptOptions,
) -> Taken {
    // A stopping process takes no peer any more, though this thread may not
    // have heard yet: it would take its own connection to the new process.
    if matches!(socket.owner, Owner::Peers { .. })
        && shared.listeners[socket.at].socket.lock().is_none()
    {
        return Taken::Gone;
    }
    // Looked at again here: another thread may have taken what was left.
    let frontend = match socket.owner {
        Owner::Frontend { proxy, bind } => Some((proxy, bind)),
        Owner::Cli { .. } | Owner::Forward { .. } | Owner::Peers { .. } => None,
    };
    // A limit on a rate is looked at and counted against by one thread at a
    // time, or two would each take what is left of it.
    let _one_at_a_time = frontend
        .filter(|&(proxy, bind)| rate_limited(shared, proxy, bind))
        .map(|_| shared.accepting.lock());
    if let Some((proxy, bind)) = frontend
        && let Some(wait) = rate_wait(shared, proxy, bind)
    {
        // As C, which only finds itself limited when a connection waits.
        if pending.is_spent() {
            return Taken::Nothing;
        }
        return Taken::Limited(wait);
    }
    let Some(counts) = Counts::take(shared, socket) else {
        // Nor limited when none waits.
        if pending.is_spent() {
            return Taken::Nothing;
        }
        note_room(shared, socket);
        return Taken::Full;
    };
    match pending.accept_detached(options) {
        Some(Ok((connection, peer))) => {
            shared.jobs.fetch_add(1, Ordering::AcqRel);
            count(
                shared,
                socket,
                counts._listener.taken,
                counts.frontend_taken(),
            );
            note_room(shared, socket);
            let arriving = frontend.map(|(proxy, _)| Arriving::new(shared, proxy));
            let slot = Slot {
                shared: shared.clone(),
                counts: Some(counts),
                held: None,
                traced: None,
            };
            Taken::Connection(connection, peer, slot, arriving)
        }
        Some(Err(error)) => Taken::Failed(error),
        None => {
            // A thread which found a limit reached by these waits to be told.
            let filled = counts.filled();
            drop(counts);
            if filled {
                shared.released.notify_waiters();
            }
            Taken::Nothing
        }
    }
}

/// What one listening socket is, shared by the threads that accept on it.
#[derive(Clone)]
pub struct Socket {
    pub owner: Owner,
    /// Its place in [`Shared::listeners`].
    at: usize,
    connections: Arc<AtomicU32>,
    max_connections: u32,
    /// The threads, by number, which accept on it (`thread`).
    pub threads: Arc<[bool]>,
    balance: Arc<Balance>,
}

impl Socket {
    pub(crate) fn max_connections(&self) -> u32 {
        self.max_connections
    }

    /// Its place in [`Shared::listeners`].
    pub(crate) fn place(&self) -> usize {
        self.at
    }

    pub fn new(
        owner: Owner,
        at: usize,
        connections: Arc<AtomicU32>,
        max_connections: u32,
        threads: Arc<[bool]>,
    ) -> Socket {
        Socket {
            owner,
            at,
            connections,
            max_connections,
            balance: Arc::new(Balance::new(&threads)),
            threads,
        }
    }
}

/// Counts an accepted connection (`listener_accept`).
fn count(shared: &Shared, socket: &Socket, own: u32, frontend: u32) {
    let now = shared.clock.now();
    // `maxconn` counts as reached by the connection which leaves no room.
    let limit = shared.max_connections.load(Ordering::Relaxed);
    let reached = shared.connections.load(Ordering::Relaxed).saturating_add(1) >= limit;
    let mut totals = shared.totals.lock();
    totals.maxconn_reached += u32::from(reached);
    totals.connections += 1;
    let proxy = match socket.owner {
        Owner::Frontend { proxy, .. } => proxy,
        // The connection is a stream of the command line's own.
        Owner::Cli { .. } => {
            totals.streams += 1;
            totals.current_streams += 1;
            shared.logs.requests.fetch_add(1, Ordering::Relaxed);
            drop(totals);
            shared.listeners[socket.at].counters.lock().connections += 1;
            return;
        }
        // Its stream comes after its handshakes.
        Owner::Forward { section, .. } => {
            totals.conn_rate.count(now);
            let section = &shared.logs.forward_sections[section];
            section.accepted.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Owner::Peers { .. } => return,
    };
    totals.conn_rate.count(now);
    drop(totals);
    let (frontend, own) = (u64::from(frontend), u64::from(own));
    shared.states[proxy].front.lock().conn_rate.count(now);
    for (counters, held) in [
        (&shared.states[proxy].front, frontend),
        (&shared.listeners[socket.at].counters, own),
    ] {
        let mut counters = counters.lock();
        counters.connections += 1;
        counters.max_connections = counters.max_connections.max(held);
    }
}

/// How long the limits of the frontend and of the process on rates leave
/// connections to the `bind` line waiting, if they do.
fn rate_wait(shared: &Shared, proxy: usize, bind: usize) -> Option<Duration> {
    let tls = shared.proxies[proxy].binds[bind].tls.enabled;
    throttled(shared, tls).max(options::session_rate_wait(shared, proxy))
}

/// How long to leave connections waiting for `rate-limit` to allow one, if
/// it does not now.
fn throttled(shared: &Shared, tls: bool) -> Option<Duration> {
    let conn = shared.conn_rate_limit.load(Ordering::Relaxed);
    let session = shared.session_rate_limit.load(Ordering::Relaxed);
    // `maxsslrate` holds only the lines with TLS.
    let ssl = if tls {
        shared.ssl_rate_limit.load(Ordering::Relaxed)
    } else {
        0
    };
    if conn == 0 && session == 0 && ssl == 0 {
        return None;
    }
    let now = shared.clock.now();
    // Connections are counted as they are accepted, sessions only once their
    // task has run.
    let arriving = u64::from(shared.arriving.load(Ordering::Acquire));
    let totals = shared.totals.lock();
    let limits = [
        (conn, totals.conn_rate, 0),
        (session, totals.session_rate, arriving),
        (ssl, totals.ssl_rate, arriving),
    ];
    let waits = limits.into_iter().filter(|&(limit, ..)| limit != 0);
    waits
        .filter_map(
            |(limit, rate, coming)| match rate.now.remain(now, limit.into()) {
                0 => Some(Duration::from_millis(u64::from(1000 / limit).max(1))),
                left if left <= coming => Some(Duration::ZERO),
                _ => None,
            },
        )
        .max()
}

/// Leaves the connections of `socket` waiting for `wait`, as a limit on a rate
/// asks, or until the state of the proxies changes.
async fn limited(
    shared: &Shared,
    socket: &Socket,
    wait: Duration,
    state: &mut watch::Receiver<State>,
) {
    let counters = &shared.listeners[socket.at].counters;
    counters.lock().limited |= LIMITED_BY_RATE;
    tokio::select! {
        () = sleep(wait) => {}
        _ = state.changed() => {}
    }
    counters.lock().limited &= !LIMITED_BY_RATE;
}

/// Watches the socket for connections. It is done again after `disable
/// frontend`, and where the listener is stale although this thread has not seen
/// the frontend paused: `enable frontend` may follow at once.
fn register(receiver: &Receiver) -> Listener {
    match Listener::new(receiver.share()) {
        Ok(listener) => listener,
        Err(error) => {
            // Without it the process would look alive and serve nothing.
            eprintln!("Cannot register a listener: {error}");
            std::process::exit(1);
        }
    }
}

/// The accept loops and whether they are to end. C closes its listeners before
/// any connection says goodbye; here each thread holds the descriptor too,
/// which is closed only once all have let go of it.
#[derive(Debug, Default)]
pub(crate) struct Listening {
    held: AtomicUsize,
    stop: AtomicBool,
}

impl Listening {
    /// Tells the accept loops to end and waits for them, not for long: a thread
    /// may be busy. `wake` is to wake them.
    pub(crate) fn stop(&self, wake: impl FnOnce()) {
        self.stop.store(true, Ordering::Release);
        wake();
        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        while self.held.load(Ordering::Acquire) > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// One accept loop of a socket which can be stopped. It is dropped after what
/// the loop holds of the socket.
struct Holding(Arc<Shared>);

impl Holding {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.listening.held.fetch_add(1, Ordering::AcqRel);
        Self(shared.clone())
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.0.listening.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Accepts on `receiver` until the soft stop, giving each connection to the
/// thread of `places` which is to serve it.
pub async fn run(
    shared: Arc<Shared>,
    thread: ThreadInfo,
    places: Arc<[ThreadInfo]>,
    queues: Arc<Queues>,
    socket: Socket,
    receiver: Receiver,
) {
    if receiver.endpoint().datagram {
        if let Owner::Forward { section, .. } = socket.owner {
            return crate::log::receive::datagrams(shared, section, socket.at, receiver).await;
        }
        return crate::quic::listen(shared, thread, socket, receiver).await;
    }
    // The `master-socket`, which stays whatever happens to the others.
    let unstoppable = matches!(socket.owner, Owner::Cli { bind }
        if shared.global.stats.sockets[bind].unstoppable);
    // Declared first, so that it goes after what follows.
    let _holding = (!unstoppable).then(|| Holding::new(&shared));
    let mut registered = Some(register(&receiver));
    // Gone while the listener is paused, so that the socket can be unbound.
    let mut held = Some(receiver);
    let destination = registered
        .as_ref()
        .and_then(|l| l.local_address().ok())
        .and_then(|a| a.inet());
    let options = AcceptOptions {
        max_fd: shared.max_fd,
        reject_privileged_ports: !shared.global.privileged_ports_tcp,
        ..AcceptOptions::default()
    };
    let mut state = shared.state.subscribe();
    // Accepted since the listener last waited: C counts `tune.maxaccept` in one
    // call of `listener_accept()`.
    let mut burst = 0;
    loop {
        state.borrow_and_update();
        let told = shared.listening.stop.load(Ordering::Acquire);
        if (shared.stops_proxies() || told) && !unstoppable {
            return;
        }
        if shared.listeners[socket.at]
            .suspended
            .load(Ordering::Acquire)
        {
            registered = None;
            held = None;
            if state.changed().await.is_err() {
                return;
            }
            continue;
        }
        if let Owner::Frontend { proxy, .. } = socket.owner {
            match shared.states[proxy].status() {
                // A paused proxy may have a listener which is not: one which
                // could be resumed when others could not.
                Status::Open | Status::Paused => {}
                // The socket goes with the last thread's descriptor.
                Status::Stopped => return,
            }
        }
        if held.is_none() {
            let shared_socket = shared.listeners[socket.at].socket.lock();
            held = shared_socket.as_ref().map(Receiver::share);
        }
        let Some(receiver) = &held else {
            // Resumed and paused again before this thread saw it.
            if state.changed().await.is_err() {
                return;
            }
            continue;
        };
        let listener = registered.get_or_insert_with(|| register(receiver));
        let pending = tokio::select! {
            pending = listener.pending() => pending,
            _ = state.changed() => continue,
        };
        let Ok(pending) = pending else {
            // The runtime is going away.
            return;
        };
        // Registered before looking, so that no release is missed.
        let released = shared.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let (connection, peer, slot, arriving) = match accept(&shared, &socket, pending, &options) {
            Taken::Connection(connection, peer, slot, arriving) => {
                (connection, peer, slot, arriving)
            }
            Taken::Gone => return,
            Taken::Nothing => {
                burst = 0;
                if listener.is_stale() {
                    registered = None;
                }
                continue;
            }
            Taken::Limited(wait) => {
                burst = 0;
                limited(&shared, &socket, wait, &mut state).await;
                continue;
            }
            Taken::Full => {
                burst = 0;
                tokio::select! {
                    () = released => {}
                    _ = state.changed() => {}
                    // As C's second for a full process: the limit may have
                    // been reached by counts another thread was about to give
                    // back before any of its own.
                    () = sleep(Duration::from_secs(1)) => {}
                }
                continue;
            }
            // The master is gone: C's worker ends at once.
            Taken::Failed(AcceptError::Closed) if unstoppable => std::process::exit(1),
            Taken::Failed(error) => {
                say_of_failure(&shared, &socket, error);
                match error.action() {
                    AcceptAction::Retry => {}
                    AcceptAction::Yield => yield_now().await,
                    AcceptAction::Pause => sleep(Duration::from_millis(100)).await,
                }
                continue;
            }
        };
        if let Owner::Frontend { proxy, .. } = socket.owner {
            shared.states[proxy]
                .accepted
                .fetch_add(1, Ordering::Relaxed);
        }
        let handed = Handed {
            socket: socket.clone(),
            connection,
            peer,
            listening: destination,
            slot,
            arriving,
        };
        if let Some(activity) = shared.activity.get(thread.index) {
            activity.accepted.fetch_add(1, Ordering::Relaxed);
        }
        dispatch(&shared, thread, &places, &queues, handed);
        // Others get their turn after `tune.maxaccept` connections.
        burst += 1;
        if burst >= shared.max_accept {
            burst = 0;
            yield_now().await;
        }
    }
}

/// `send_log(p, LOG_EMERG, ..)` of `sock_accept_conn()` and of the one of
/// `sockpair@`, which names `maxsock` where that one names `actconn`. The
/// frontends of `global` and of `peers` sections have no `log` lines.
fn say_of_failure(shared: &Shared, socket: &Socket, error: AcceptError) {
    let maxsock = i32::try_from(shared.process.max_sockets).unwrap_or(i32::MAX);
    let held = match shared.listeners[socket.at].endpoint.address {
        Address::Sockpair(_) => maxsock.unsigned_abs(),
        _ => shared.connections.load(Ordering::Relaxed),
    };
    let say = |name: &[u8]| {
        let name = String::from_utf8_lossy(name);
        error.log_message(&name, held, maxsock)
    };
    match socket.owner {
        Owner::Frontend { proxy, .. } => {
            if let Some(line) = say(&shared.proxies[proxy].name) {
                log::proxy_line(shared, proxy, log::EMERG, line.as_bytes());
            }
        }
        Owner::Forward { section, .. } => {
            if let Some(line) = say(&shared.logs.forward_sections[section].proxy.name) {
                log::forward_line(shared, section, log::EMERG, line.as_bytes());
            }
        }
        Owner::Cli { .. } | Owner::Peers { .. } => {}
    }
}

/// Sends a connection just accepted by `me` to its thread.
fn dispatch(
    shared: &Arc<Shared>,
    me: ThreadInfo,
    places: &[ThreadInfo],
    queues: &Queues,
    handed: Handed,
) {
    // A thread which is stopping may not be there to take it.
    let mode = if shared.stopping() {
        ListenerQueue::Off
    } else {
        shared.global.tune.listener_queue
    };
    let thread = handed.socket.balance.choose(mode, me.index, queues);
    let handed = if thread == me.index {
        handed
    } else {
        match queues.send(thread, handed) {
            Ok(()) => {
                if let Some(activity) = shared.activity.get(thread) {
                    activity.pushed.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
            Err(handed) => *handed,
        }
    };
    start(shared.clone(), places[me.index], handed);
}

/// Serves a connection on the calling thread, which is `thread`.
fn start(shared: Arc<Shared>, thread: ThreadInfo, handed: Handed) {
    let Handed {
        socket,
        connection,
        peer,
        listening,
        mut slot,
        arriving,
    } = handed;
    // Outside a task's poll each look at the clock would read it anew.
    let _turn = crate::clock::turn();
    slot.arrive(&socket.balance, thread.index);
    // Without memory to watch it, it is closed.
    let Ok(mut transport) = connection.attach() else {
        return;
    };
    // C's session is told from others by its address, which the next one
    // tends to get once it is free; here by the descriptor.
    let traced = trace::Traced {
        session: transport.as_raw_fd() as usize + 1,
        frontend: match socket.owner {
            Owner::Frontend { proxy, .. } => proxy + 1,
            Owner::Cli { .. } => usize::MAX,
            Owner::Forward { section, .. } => usize::MAX - 1 - section,
            Owner::Peers { section, .. } => usize::MAX / 2 - section,
        },
        listener: socket.at + 1,
    };
    trace::opened(&shared, || traced);
    match socket.owner {
        Owner::Forward { section, bind } => {
            transport.apply_client_options(&ClientOptions {
                sndbuf: size(shared.global.tune.client_sndbuf),
                rcvbuf: size(shared.global.tune.client_rcvbuf),
                notsent_lowat: size(shared.global.tune.client_notsent_lowat),
                ..ClientOptions::default()
            });
            let source = peer.inet().map(|a| a.ip());
            spawn_local(watched(async move {
                crate::log::receive::connection(shared.clone(), section, bind, transport, source)
                    .await;
                trace::closed(&shared, || traced);
                drop(slot);
            }));
        }
        Owner::Peers { section, bind } => {
            transport.apply_client_options(&ClientOptions {
                sndbuf: size(shared.global.tune.client_sndbuf),
                rcvbuf: size(shared.global.tune.client_rcvbuf),
                notsent_lowat: size(shared.global.tune.client_notsent_lowat),
                ..ClientOptions::default()
            });
            spawn_local(watched(async move {
                crate::peers::serve(shared, section, bind, transport).await;
                trace::closed(&slot.shared, || traced);
                drop(slot);
            }));
        }
        Owner::Cli { bind } => {
            spawn_local(watched(async move {
                // A command line connection is a stream, which a hard stop
                // ends.
                let _stream = crate::watchdog::Stream::new();
                tokio::select! {
                    () = cli::run(shared, bind, socket.at, peer.inet(), transport) => {}
                    () = hard_stopped() => {}
                }
                trace::closed(&slot.shared, || traced);
                drop(slot);
            }));
        }
        Owner::Frontend { proxy, bind } => {
            // The number of a socket within its frontend (`luid`).
            let number = i64::from(shared.listeners[socket.at].number);
            transport.apply_client_options(&ClientOptions {
                nolinger: shared.proxies[proxy].options.on.contains(Flags::NOLINGER),
                sndbuf: size(shared.global.tune.client_sndbuf),
                rcvbuf: size(shared.global.tune.client_rcvbuf),
                notsent_lowat: size(shared.global.tune.client_notsent_lowat),
                keepalive: options::client_keep_alive(&shared.proxies[proxy]),
                ..ClientOptions::default()
            });
            // A socket bound to an address of its own has accepted nothing for
            // another, so the system need not be asked, unless `transparent`
            // lets a redirection bring one.
            let bound = listening.filter(|a| {
                !a.ip().is_unspecified() && !shared.proxies[proxy].binds[bind].transparent
            });
            let addresses = hap_sample::Addresses {
                source: peer.inet(),
                destination: bound.or_else(|| {
                    transport
                        .local_address()
                        .ok()
                        .and_then(|a| a.inet())
                        .or(listening)
                }),
            };
            let session = Session {
                frontend: proxy,
                hardening: shared.proxies[proxy].binds[bind].hardening.clone(),
                thread,
                source: addresses.source,
                destination: addresses.destination,
                connected: None,
                accepted: (0, 0),
                accepted_at: Instant::now(),
                handshake: 0,
                idle: None,
                client_socket: Some(transport.options()),
                client_fd: Some(transport.as_raw_fd()),
                listener: number,
                socket: socket.at,
                vars: Default::default(),
                counters: slots(&shared),
                glitches: Default::default(),
                private: Default::default(),
                prefer_last: Default::default(),
                tlvs: Vec::new(),
                tls: None,
                early: None,
                mux: ClientMux::H1(0),
                probe: Some(transport.probe()),
                rcvd_proxy: false,
                attach: None,
            };
            // Every future on the way down would hold a copy of it.
            let session = Box::new(session);
            // For the traces of the close: every connection holds what says it,
            // so less than the `Traced` of it.
            let (fd, proxy_number, at) = (transport.as_raw_fd(), proxy as u32, socket.at as u32);
            // C's `session_free` gives the places in the frontend and the
            // process back before what the session tracks, so another thread
            // never sees `conn_cur` gone down and `fe_conn` not.
            let tracked = session.counters.clone();
            // What C does of a session within the accept: nothing of it waits.
            let Some(run) = session::run(shared.clone(), session, bind, transport) else {
                trace::closed(&shared, || traced);
                drop(slot);
                drop(tracked);
                return;
            };
            drop(arriving);
            spawn_local(watched_in_place(|| async move {
                run.await;
                trace::closed(&slot.shared, || trace::Traced {
                    session: fd as usize + 1,
                    frontend: proxy_number as usize + 1,
                    listener: at as usize + 1,
                });
                drop(slot);
                drop(tracked);
            }));
        }
    }
}

/// Takes the connections other threads send to this one. Returns at the soft
/// stop once no connection is left, with the queue closed: who sends later
/// keeps the connection.
pub async fn serve_queue(
    shared: Arc<Shared>,
    thread: ThreadInfo,
    queues: Arc<Queues>,
    mut inbox: Inbox,
) {
    let take = |handed: Handed| {
        start(shared.clone(), thread, handed);
        queues.arrived(thread.index);
    };
    let mut ended = pin!(ended(&shared));
    let mut burst = 0;
    loop {
        tokio::select! {
            biased;
            handed = inbox.0.recv() => match handed {
                Some(handed) => take(handed),
                None => return,
            },
            () = &mut ended => break,
        }
        // C: accept_queue_process(), whose count ends with an empty queue.
        burst = if inbox.0.is_empty() { 0 } else { burst + 1 };
        if burst >= shared.max_accept {
            burst = 0;
            yield_now().await;
        }
    }
    // One may have been sent between the last look and now.
    inbox.0.close();
    while let Some(handed) = inbox.0.recv().await {
        take(handed);
    }
}

/// Waits for the soft stop and then for the last connection.
async fn ended(shared: &Shared) {
    let mut state = shared.state.subscribe();
    loop {
        state.borrow_and_update();
        if shared.stops_proxies() {
            break;
        }
        if state.changed().await.is_err() {
            return;
        }
    }
    loop {
        let released = shared.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        if shared.jobs.load(Ordering::Acquire) == 0 {
            return;
        }
        released.await;
    }
}

/// The slots of a session. Without tables there are none, and the sessions of a thread share that.
fn slots(shared: &Shared) -> Rc<stick::Slots> {
    thread_local! {
        static NONE: Rc<stick::Slots> = Rc::default();
    }
    let slots = shared.tables.slots();
    if slots.len() == 0 {
        NONE.with(Rc::clone)
    } else {
        Rc::new(slots)
    }
}

fn size(value: u32) -> Option<i32> {
    (value != 0).then_some(value as i32)
}
