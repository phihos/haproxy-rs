//! Accepting connections, with the limits of the `bind` line, the frontend and
//! the process as backpressure: at a limit connections wait in the backlog.
//! C: listener.c

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use hap_net::{
    AcceptAction, AcceptError, AcceptOptions, Accepted, ClientOptions, Listener, Pending, Receiver,
};
use hap_sample::vars::Vars;
use tokio::task::{spawn_local, yield_now};
use tokio::time::{Instant, sleep};

use crate::runtime::{Shared, State, ThreadInfo};
use crate::session::{self, Session};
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
                let process = Count::take(&shared.connections, shared.max_connections)?;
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

/// What accepting came to.
enum Taken {
    Connection(Accepted, Slot),
    /// A limit is reached: the connection waits in the backlog.
    Full,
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
    let Some(counts) = Counts::take(shared, socket) else {
        return Taken::Full;
    };
    match pending.accept(options) {
        Some(Ok(accepted)) => {
            shared.jobs.fetch_add(1, Ordering::AcqRel);
            let slot = Slot {
                shared: shared.clone(),
                counts: Some(counts),
            };
            Taken::Connection(accepted, slot)
        }
        Some(Err(error)) => Taken::Failed(error),
        None => Taken::Nothing,
    }
}

/// What one listening socket is, shared by the threads that accept on it.
#[derive(Clone)]
pub struct Socket {
    pub owner: Owner,
    connections: Arc<AtomicU32>,
    max_connections: u32,
}

impl Socket {
    pub fn new(owner: Owner, max_connections: u32) -> Socket {
        Socket {
            owner,
            connections: Arc::new(AtomicU32::new(0)),
            max_connections,
        }
    }
}

/// Accepts on `receiver` until the soft stop.
pub async fn run(shared: Arc<Shared>, thread: ThreadInfo, socket: Socket, receiver: Receiver) {
    let listener = match Listener::new(receiver) {
        Ok(listener) => listener,
        Err(error) => {
            // Without it the process would look alive and serve nothing.
            eprintln!("Cannot register a listener: {error}");
            std::process::exit(1);
        }
    };
    let destination = listener.local_address().ok().and_then(|a| a.inet());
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
        let (mut accepted, slot) = match accept(&shared, &socket, pending, &options) {
            Taken::Connection(accepted, slot) => (accepted, slot),
            Taken::Nothing => continue,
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
            Owner::Cli { .. } => {
                spawn_local(async move {
                    cli::run(accepted.transport).await;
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
                    sndbuf: size(shared.global.tune.client_sndbuf),
                    rcvbuf: size(shared.global.tune.client_rcvbuf),
                    ..ClientOptions::default()
                });
                let source = accepted.peer.inet();
                let session = Session {
                    frontend: proxy,
                    hardening: shared.proxies[proxy].binds[bind].hardening,
                    thread,
                    source,
                    destination: accepted
                        .transport
                        .local_address()
                        .ok()
                        .and_then(|a| a.inet())
                        .or(destination),
                    accepted: (0, 0),
                    accepted_at: Instant::now(),
                    handshake: 0,
                    idle: None,
                    listener: number,
                    vars: Vars::default(),
                    idle_server: None,
                };
                let shared = shared.clone();
                spawn_local(async move {
                    session::run(shared, session, accepted.transport).await;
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
