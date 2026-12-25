//! Threads, the state they share and the process's end.
//!
//! Each HAProxy thread is an OS thread with its own current-thread tokio
//! runtime and `LocalSet`; a connection is a task of the thread that accepted
//! it. The main thread waits for signals.
//! C: haproxy.c: run_poll_loop, proxy.c: soft_stop

pub mod counters;
mod shared;
mod signals;

use std::cell::Cell;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use hap_net::Receiver;
use tokio::task::{LocalSet, spawn_local};

pub use shared::{ListenerState, ProxyState, Shared, Status, ThreadInfo, is_untrusted};

pub use signals::{Signals, block_signals};

use crate::filters;
use crate::listener::{self, Inbox, Queues, Socket};

/// What the process is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    /// `SIGTTOU`: not accepting, until `SIGTTIN`.
    Paused,
    /// `SIGUSR1`: no new connections; the process ends with the last one.
    Stopping,
}

thread_local! {
    static SEED: Cell<u64> = const { Cell::new(0x9e37_79b9_7f4a_7c15) };
}

/// Seeds the calling thread's [`random`].
pub fn seed(value: u64) {
    SEED.set(value | 1);
}

/// 32 random bits (xorshift).
pub fn random() -> u32 {
    let mut x = SEED.get();
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    SEED.set(x);
    (x >> 16) as u32
}

/// The threads that serve.
pub(crate) struct Running {
    handles: Vec<thread::JoinHandle<()>>,
    /// Disconnected once every thread is gone.
    ended: mpsc::Receiver<()>,
}

impl Running {
    /// Waits for the threads, for at most `limit` if there is one. False if
    /// some still run.
    pub fn wait(self, limit: Option<Duration>) -> bool {
        let done = match limit {
            Some(limit) => !matches!(
                self.ended.recv_timeout(limit),
                Err(RecvTimeoutError::Timeout)
            ),
            None => self.ended.recv().is_err(),
        };
        if done || limit.is_none() {
            for handle in self.handles {
                let _ = handle.join();
            }
            return true;
        }
        false
    }
}

/// Starts one thread per place, each accepting on its own copy of every
/// socket.
pub(crate) fn start(
    shared: &Arc<Shared>,
    places: &[ThreadInfo],
    sockets: Vec<(Socket, Receiver)>,
    on_thread_start: Arc<dyn Fn(usize) + Send + Sync>,
) -> std::io::Result<Running> {
    let mut handles = Vec::new();
    let (alive, ended) = mpsc::channel();
    let all: Arc<[ThreadInfo]> = places.into();
    let (queues, inboxes) = listener::queues(places.len());
    for (&place, inbox) in places.iter().zip(inboxes) {
        let mut own = Vec::new();
        for (socket, receiver) in sockets
            .iter()
            .filter(|(socket, _)| socket.threads.get(place.index) != Some(&false))
        {
            own.push((socket.clone(), receiver.try_clone()?));
        }
        let shared = shared.clone();
        let on_thread_start = on_thread_start.clone();
        let alive = alive.clone();
        let (all, queues) = (all.clone(), queues.clone());
        let builder = thread::Builder::new().name(format!("haproxy-{}", place.index + 1));
        handles.push(builder.spawn(move || {
            on_thread_start(place.index);
            seed(shared.seed ^ (place.index as u64 + 1).wrapping_mul(0x2545_f491_4f6c_dd1d));
            run_thread(shared, place, all, queues, inbox, own);
            drop(alive);
        })?);
    }
    Ok(Running { handles, ended })
}

fn run_thread(
    shared: Arc<Shared>,
    place: ThreadInfo,
    places: Arc<[ThreadInfo]>,
    queues: Arc<Queues>,
    inbox: Inbox,
    sockets: Vec<(Socket, Receiver)>,
) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_io().enable_time();
    // `maxcompcpuusage` is the only limit that asks how busy a thread is.
    if shared.global.comp_min_idle > 0 {
        builder
            .on_thread_park(filters::load::sleeping)
            .on_thread_unpark(filters::load::woken);
    }
    let runtime = match builder.build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Cannot create a runtime for a thread: {error}");
            std::process::exit(1);
        }
    };
    let local = LocalSet::new();
    filters::trace::thread(shared.proxies.live().map(|(_, p)| p), place.index, true);
    let proxies = shared.clone();
    local.block_on(&runtime, async move {
        shared.lua.start_tasks(&shared, place.index);
        let forwarders = crate::log::forward::start(&shared, place.index, places.len());
        crate::checks::start(&shared, place);
        // One thread looks after the tables, which all share.
        if place.index == 0 {
            shared.tables.start_expiry(shared.clock);
            // And for what is added and removed at run time.
            spawn_local(crate::server::dynamic::purge_task(shared.clone()));
            spawn_local(crate::checks::added(shared.clone(), place));
        }
        let handed = spawn_local(listener::serve_queue(
            shared.clone(),
            place,
            queues.clone(),
            inbox,
        ));
        for (socket, receiver) in sockets {
            spawn_local(listener::run(
                shared.clone(),
                place,
                places.clone(),
                queues.clone(),
                socket,
                receiver,
            ));
        }
        let mut state = shared.state.subscribe();
        while *state.borrow_and_update() != State::Stopping {
            if state.changed().await.is_err() {
                return;
            }
        }
        // Takes what is still on its way, then closes the queue.
        let _ = handed.await;
        for forwarder in forwarders {
            let _ = forwarder.await;
        }
        // The last connections end the process.
        loop {
            let released = shared.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if shared.jobs.load(std::sync::atomic::Ordering::Acquire) == 0 {
                return;
            }
            released.await;
        }
    });
    filters::trace::thread(proxies.proxies.live().map(|(_, p)| p), place.index, false);
}
