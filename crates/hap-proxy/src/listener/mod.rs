//! Accepting connections, with the limits of the `bind` line, the frontend and
//! the process as backpressure: at a limit connections wait in the backlog.
//! C: listener.c

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use hap_net::{AcceptAction, AcceptOptions, ClientOptions, Listener, Receiver};
use hap_sample::vars::Vars;
use tokio::task::{spawn_local, yield_now};
use tokio::time::sleep;

use crate::runtime::{Shared, State, ThreadInfo};
use crate::session::{self, Session};
use crate::{Owner, cli};

/// A count with a limit, 0 being none.
fn take(count: &AtomicU32, limit: u32) -> bool {
    count
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (limit == 0 || n < limit).then(|| n + 1)
        })
        .is_ok()
}

/// What a connection holds while it lasts.
struct Slot {
    shared: Arc<Shared>,
    listener: Arc<AtomicU32>,
    frontend: Option<usize>,
}

impl Slot {
    fn new(shared: &Arc<Shared>, socket: &Socket) -> Option<Slot> {
        if !take(&socket.connections, socket.max_connections) {
            return None;
        }
        let mut slot = Slot {
            shared: shared.clone(),
            listener: socket.connections.clone(),
            frontend: None,
        };
        match socket.owner {
            Owner::Frontend { proxy, .. } => {
                let limit = shared.frontend_limit(proxy);
                if !take(&shared.states[proxy].connections, limit) {
                    shared.released.notify_waiters();
                    return None;
                }
                slot.frontend = Some(proxy);
                if !take(&shared.connections, shared.max_connections) {
                    return None;
                }
            }
            // Stats sockets have their own limit.
            Owner::Cli { .. } => {
                shared.connections.fetch_add(1, Ordering::AcqRel);
                slot.frontend = None;
            }
        }
        Some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.listener.fetch_sub(1, Ordering::AcqRel);
        if let Some(proxy) = self.frontend {
            self.shared.states[proxy]
                .connections
                .fetch_sub(1, Ordering::AcqRel);
        }
        self.shared.connections.fetch_sub(1, Ordering::AcqRel);
        self.shared.released.notify_waiters();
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
        // Registered before looking, so that no release is missed.
        let released = shared.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let Some(slot) = Slot::new(&shared, &socket) else {
            tokio::select! {
                () = released => {}
                _ = state.changed() => {}
            }
            continue;
        };
        let accepted = tokio::select! {
            accepted = listener.accept(&options) => accepted,
            _ = state.changed() => continue,
        };
        let mut accepted = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                drop(slot);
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
            Owner::Frontend { proxy, .. } => {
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
                    thread,
                    source,
                    destination: accepted
                        .transport
                        .local_address()
                        .ok()
                        .and_then(|a| a.inet())
                        .or(destination),
                    accepted: (0, 0),
                    vars: Vars::default(),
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
