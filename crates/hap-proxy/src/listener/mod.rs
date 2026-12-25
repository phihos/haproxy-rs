//! Accepting connections, with the limits of the `bind` line, the frontend and
//! the process as backpressure: at a limit connections wait in the backlog.
//! C: listener.c

use hap_config::proxy::options::Flags;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;
use std::time::Duration;

use hap_net::{
    AcceptAction, AcceptError, AcceptOptions, Accepted, ClientOptions, Listener, Pending, Receiver,
};
use tokio::task::{spawn_local, yield_now};
use tokio::time::{Instant, sleep};

use crate::runtime::{Shared, State, Status, ThreadInfo};
use crate::session::{self, Session};
use crate::stream::options;
use crate::{Owner, cli};

/// One connection in a count with a limit, 0 being none. It gives back what it
/// took when it goes, and nothing else.
struct Count(Arc<AtomicU32>);

impl Count {
    fn take(count: &Arc<AtomicU32>, limit: u32) -> Option<Count> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (limit == 0 || n < limit).then(|| n + 1)
            })
            .ok()
            .map(|_| Count(count.clone()))
    }
}

impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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
    /// All of them, or none if one limit is reached.
    fn take(shared: &Shared, socket: &Socket) -> Option<Counts> {
        let listener = Count::take(&socket.connections, socket.max_connections)?;
        let (frontend, process) = match socket.owner {
            Owner::Frontend { proxy, .. } => {
                let limit = shared.frontend_limit(proxy);
                let frontend = Count::take(&shared.states[proxy].connections, limit)?;
                let limit = shared.max_connections.load(Ordering::Relaxed);
                let Some(process) = Count::take(&shared.connections, limit) else {
                    shared.totals.lock().maxconn_reached += 1;
                    return None;
                };
                (frontend, Some(process))
            }
            // `stats socket` is not held to `global.maxconn`, and has the
            // limit of the CLI's frontend.
            Owner::Cli { .. } => {
                let limit = shared.global.stats.max_conn.max(0) as u32;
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
struct Slot {
    shared: Arc<Shared>,
    counts: Option<Counts>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.counts = None;
        self.shared.jobs.fetch_sub(1, Ordering::AcqRel);
        self.shared.released.notify_waiters();
    }
}

/// A connection which may yet become a session, as the limits on sessions
/// see it until it has been looked at once.
struct Arriving {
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
    Connection(Accepted, Slot, Option<Arriving>),
    /// A limit is reached: the connection waits in the backlog.
    Full,
    /// A limit on the rate allows no more now.
    Limited(Duration),
    /// Another thread took it.
    Nothing,
    Failed(AcceptError),
}

/// Counts the pending connection and accepts it, if the limits allow. The lock
/// keeps other threads from seeing counts taken for a connection that another
/// one gets.
fn accept(
    shared: &Arc<Shared>,
    socket: &Socket,
    pending: Pending<'_>,
    options: &AcceptOptions,
) -> Taken {
    let _one_at_a_time = shared.accepting.lock();
    // Looked at again here: another thread may have taken what was left.
    let frontend = match socket.owner {
        Owner::Frontend { proxy, bind } => Some((proxy, bind)),
        Owner::Cli { .. } => None,
    };
    if let Some((proxy, bind)) = frontend
        && let Some(wait) = rate_wait(shared, proxy, bind)
    {
        return Taken::Limited(wait);
    }
    let Some(counts) = Counts::take(shared, socket) else {
        return Taken::Full;
    };
    match pending.accept(options) {
        Some(Ok(accepted)) => {
            shared.jobs.fetch_add(1, Ordering::AcqRel);
            // While no other thread holds counts it may give back.
            count(shared, socket);
            let arriving = frontend.map(|(proxy, _)| Arriving::new(shared, proxy));
            let slot = Slot {
                shared: shared.clone(),
                counts: Some(counts),
            };
            Taken::Connection(accepted, slot, arriving)
        }
        Some(Err(error)) => Taken::Failed(error),
        None => Taken::Nothing,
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
}

impl Socket {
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
            threads,
        }
    }
}

/// Counts an accepted connection (`listener_accept`).
fn count(shared: &Shared, socket: &Socket) {
    let now = shared.clock.now();
    let mut totals = shared.totals.lock();
    totals.connections += 1;
    let Owner::Frontend { proxy, .. } = socket.owner else {
        // The connection is a stream of the command line's own.
        totals.streams += 1;
        totals.current_streams += 1;
        shared.logs.requests.fetch_add(1, Ordering::Relaxed);
        return;
    };
    totals.conn_rate.count(now);
    drop(totals);
    let frontend = u64::from(shared.states[proxy].connections.load(Ordering::Relaxed));
    let own = u64::from(socket.connections.load(Ordering::Relaxed));
    for (counters, held) in [
        (&shared.states[proxy].front, frontend),
        (&shared.listeners[socket.at].counters, own),
    ] {
        let mut counters = counters.lock();
        counters.connections += 1;
        counters.conn_rate.count(now);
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

/// Watches the socket for connections. It is done again after `disable
/// frontend`, as what the socket said while it was disconnected would stay.
fn register(receiver: &Receiver) -> Listener {
    match receiver.try_clone().and_then(Listener::new) {
        Ok(listener) => listener,
        Err(error) => {
            // Without it the process would look alive and serve nothing.
            eprintln!("Cannot register a listener: {error}");
            std::process::exit(1);
        }
    }
}

/// Accepts on `receiver` until the soft stop.
pub async fn run(shared: Arc<Shared>, thread: ThreadInfo, socket: Socket, receiver: Receiver) {
    let mut registered = Some(register(&receiver));
    let destination = registered
        .as_ref()
        .and_then(|l| l.local_address().ok())
        .and_then(|a| a.inet());
    let options = AcceptOptions {
        max_fd: shared.max_fd,
        ..AcceptOptions::default()
    };
    let mut state = shared.state.subscribe();
    let mut burst = 0;
    loop {
        let now = *state.borrow_and_update();
        match now {
            State::Stopping => return,
            State::Paused => {
                if state.changed().await.is_err() {
                    return;
                }
                continue;
            }
            State::Running => {}
        }
        if let Owner::Frontend { proxy, bind } = socket.owner {
            match shared.states[proxy].status() {
                Status::Open => {}
                // The socket goes with the last thread's descriptor.
                Status::Stopped => return,
                Status::Paused => {
                    registered = None;
                    if state.changed().await.is_err() {
                        return;
                    }
                    continue;
                }
            }
            if let Some(wait) = rate_wait(&shared, proxy, bind) {
                tokio::select! {
                    () = sleep(wait) => {}
                    _ = state.changed() => {}
                }
                continue;
            }
        }
        let listener = registered.get_or_insert_with(|| register(&receiver));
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
        let (mut accepted, slot, arriving) = match accept(&shared, &socket, pending, &options) {
            Taken::Connection(accepted, slot, arriving) => (accepted, slot, arriving),
            Taken::Nothing => continue,
            Taken::Limited(wait) => {
                tokio::select! {
                    () = sleep(wait) => {}
                    _ = state.changed() => {}
                }
                continue;
            }
            Taken::Full => {
                tokio::select! {
                    () = released => {}
                    _ = state.changed() => {}
                }
                continue;
            }
            Taken::Failed(error) => {
                match error.action() {
                    AcceptAction::Retry => {}
                    AcceptAction::Yield => yield_now().await,
                    AcceptAction::Pause => sleep(Duration::from_millis(100)).await,
                }
                continue;
            }
        };
        match socket.owner {
            Owner::Cli { bind } => {
                let shared = shared.clone();
                spawn_local(async move {
                    cli::run(shared, bind, accepted.transport).await;
                    drop(slot);
                });
            }
            Owner::Frontend { proxy, bind } => {
                // The number of a socket within its frontend (`luid`).
                let line = &shared.proxies[proxy].binds[bind];
                let number = line.id.map_or(bind as i64 + 1, i64::from);
                shared.states[proxy]
                    .accepted
                    .fetch_add(1, Ordering::Relaxed);
                accepted.transport.apply_client_options(&ClientOptions {
                    nolinger: shared.proxies[proxy].options.on.contains(Flags::NOLINGER),
                    sndbuf: size(shared.global.tune.client_sndbuf),
                    rcvbuf: size(shared.global.tune.client_rcvbuf),
                    keepalive: options::client_keep_alive(&shared.proxies[proxy]),
                    ..ClientOptions::default()
                });
                let addresses = hap_sample::Addresses {
                    source: accepted.peer.inet(),
                    destination: accepted
                        .transport
                        .local_address()
                        .ok()
                        .and_then(|a| a.inet())
                        .or(destination),
                };
                let session = Session {
                    frontend: proxy,
                    hardening: shared.proxies[proxy].binds[bind].hardening,
                    thread,
                    source: addresses.source,
                    destination: addresses.destination,
                    connection: addresses,
                    accepted: (0, 0),
                    accepted_at: Instant::now(),
                    handshake: 0,
                    idle: None,
                    listener: number,
                    socket: socket.at,
                    vars: Default::default(),
                    private: Default::default(),
                    prefer_last: Default::default(),
                    held_thread: false,
                    tlvs: Vec::new(),
                    tls: None,
                };
                let shared = shared.clone();
                spawn_local(async move {
                    let mut run = pin!(session::run(shared, session, bind, accepted.transport));
                    // As far as it goes without waiting, which is past the
                    // rules and, without a handshake, past its counting.
                    let first = poll_fn(|context| Poll::Ready(run.as_mut().poll(context))).await;
                    drop(arriving);
                    if first.is_pending() {
                        run.await;
                    }
                    drop(slot);
                });
            }
        }
        // Others get their turn after `tune.maxaccept` connections.
        burst += 1;
        if burst >= shared.max_accept {
            burst = 0;
            yield_now().await;
        }
    }
}

fn size(value: u32) -> Option<i32> {
    (value != 0).then_some(value as i32)
}
