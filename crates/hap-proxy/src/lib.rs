//! The proxy runtime: it takes the configuration and the sockets start-up has
//! bound, and serves until it is told to stop.
//!
//! One module per part, each owned by the items that extend it:
//!
//! - [`runtime`]: threads, shared state, signals, soft stop.
//! - [`listener`]: accepting, with the connection limits as backpressure.
//! - [`session`]: a client connection; HTTP/1 keep-alive creates a stream per
//!   request.
//! - [`stream`]: one transaction, phase by phase in C's analyser order, then
//!   forwarding and tunnels.
//! - [`h1`]: HTTP/1 framing and connection modes on both sides (parsing is in
//!   `hap-http`).
//! - [`http_rules`]: the actions of `http-request` and `http-response`.
//! - [`balance`]: choosing the server.
//! - [`server`]: connecting, timeouts and retries.
//! - [`errors`]: the responses the proxy makes itself.
//! - [`log`]: the `log` lines and the logging of streams.
//! - [`cli`]: `stats socket`, so far only accepted.
//!
//! Parts to come, and where they plug in:
//!
//! - `tcp`: `tcp-request` and `tcp-response` rules and `mode tcp`; called
//!   from the empty phases of `stream::phases`, forwarding with
//!   `stream::tunnel`.
//! - `stats`: counters and the statistics page; `runtime::ProxyState` holds
//!   the counters, the page intercepts in `stream::phases`.
//! - `check`: health checks; they change what `balance` may choose.
//! - `stick_table`: tables and tracked counters, fed from the phases.

mod balance;
mod cli;
mod errors;
mod h1;
mod http_rules;
mod listener;
mod log;
mod runtime;
mod server;
mod session;
mod stream;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use hap_config::env::Environment;
use hap_config::global::Global;
use hap_config::proxy::{Caps, Proxy};
use hap_config::sections::http_errors::HttpErrors;
use hap_http::error_file::Limits;
use hap_http::h1::{Hardening, Options, Violations};
use hap_net::Receiver;
use hap_sample::LocalTime;
use hap_sample::pattern::File as PatternFile;
use hap_sample::vars::{VarLimits, Vars};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

pub use runtime::ThreadInfo;
pub use stream::context::utc;

use balance::Balancer;
use listener::Socket;
use runtime::shared_parts::{ProxyState, Shared};
use runtime::{Signals, State};

/// What a socket listens for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The `bind` line at `bind` of the proxy at `proxy`.
    Frontend { proxy: usize, bind: usize },
    /// A `stats socket` line.
    Cli { bind: usize },
}

/// Everything start-up hands over.
pub struct Setup {
    pub global: Global,
    pub proxies: Vec<Proxy>,
    /// The environment as the configuration left it.
    pub env: Environment,
    pub hostname: Vec<u8>,
    /// The threads in C's order.
    pub threads: Vec<ThreadInfo>,
    /// The listening sockets.
    pub sockets: Vec<(Owner, Receiver)>,
    /// The effective `global.maxconn`.
    pub max_conn: u32,
    /// `global.maxsock`
    pub max_fd: Option<i32>,
    /// Converts to local time, which needs the system.
    pub local_time: fn(i64) -> LocalTime,
    /// Run first in every thread: what only the binary may do to it.
    pub on_thread_start: Arc<dyn Fn(usize) + Send + Sync>,
    /// Run in the main thread once all threads run.
    pub on_threads_started: Box<dyn FnOnce()>,
    /// Something unpredictable.
    pub seed: u64,
    /// The pattern files the configuration has loaded.
    pub patterns: Vec<Arc<PatternFile>>,
    /// The `http-errors` sections, which replies name.
    pub http_errors: HttpErrors,
}

fn parser_options(global: &Global, request: bool) -> Options {
    Options {
        accept: Violations::NONE,
        hardening: Hardening::TRUSTED,
        payload_with_any_method: global.h1.payload_with_any_method && request,
        keep_alive_on_te_with_cl: global.h1.keep_alive_on_te_with_cl,
        max_headers: global.tune.max_http_headers.into(),
        buffer_size: global.tune.bufsize as usize,
    }
}

fn shared(setup: &mut Setup, global: Global, threads: &[ThreadInfo]) -> Shared {
    let proxies = std::mem::take(&mut setup.proxies);
    let groups = threads.iter().map(|t| t.group + 1).max().unwrap_or(1);
    let states = proxies
        .iter()
        .map(|proxy| ProxyState {
            balancer: Balancer::new(proxy, groups),
            connections: Arc::new(AtomicU32::new(0)),
            accepted: AtomicU64::new(0),
            streams: AtomicU64::new(0),
            current: AtomicU32::new(0),
        })
        .collect();
    let max_rewrite = global.tune.max_rewrite.max(0) as usize;
    let limits = Limits {
        buffer_size: global.tune.bufsize as usize,
        max_rewrite,
        max_headers: global.tune.max_http_headers.into(),
    };
    let vars = &global.tune.vars;
    let var_limits = VarLimits {
        global: vars.global.into(),
        proc: vars.process.into(),
        sess: vars.session.into(),
        txn: vars.transaction.into(),
        reqres: vars.request_response.into(),
        check: vars.check.into(),
    };
    let max_accept = global
        .tune
        .max_accept
        .map_or(4, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
    Shared {
        logs: log::Logs::new(&global, &proxies),
        client_parser: parser_options(&global, true),
        server_parser: parser_options(&global, false),
        uri_length: global.tune.requri_len.map_or(1024, |n| n.get() as usize) - 1,
        proxies,
        states,
        state: watch::Sender::new(State::Running),
        released: Notify::new(),
        connections: Arc::new(AtomicU32::new(0)),
        cli_connections: Arc::new(AtomicU32::new(0)),
        jobs: AtomicU32::new(0),
        accepting: Mutex::new(()),
        max_connections: setup.max_conn,
        max_accept,
        max_fd: setup.max_fd,
        limits,
        proc_vars: Mutex::new(Vars::default()),
        var_limits,
        env: std::mem::take(&mut setup.env),
        hostname: std::mem::take(&mut setup.hostname),
        local_time: setup.local_time,
        started: Instant::now(),
        seed: setup.seed,
        patterns: std::mem::take(&mut setup.patterns),
        http_errors: std::mem::take(&mut setup.http_errors),
        global,
    }
}

/// The shared state and the sockets as the threads take them.
fn prepare(setup: &mut Setup, threads: &[ThreadInfo]) -> (Arc<Shared>, Vec<(Socket, Receiver)>) {
    let global = std::mem::take(&mut setup.global);
    let shared = Arc::new(shared(setup, global, threads));
    let sockets = std::mem::take(&mut setup.sockets)
        .into_iter()
        .map(|(owner, receiver)| {
            let limit = match owner {
                Owner::Frontend { proxy, bind } => shared.proxies[proxy].binds[bind].max_conn,
                Owner::Cli { bind } => shared.global.stats.sockets[bind].max_conn,
            };
            (Socket::new(owner, limit), receiver)
        })
        .collect();
    (shared, sockets)
}

/// Serves until the process is told to stop and its connections have ended.
/// `warn` shows a warning as start-up does. Returns the exit code.
pub fn serve(mut setup: Setup, warn: &mut dyn FnMut(String)) -> u8 {
    runtime::block_signals();
    let on_thread_start = setup.on_thread_start.clone();
    let threads = std::mem::take(&mut setup.threads);
    let (shared, sockets) = prepare(&mut setup, &threads);
    let on_threads_started = std::mem::replace(&mut setup.on_threads_started, Box::new(|| {}));
    let running = match runtime::start(&shared, &threads, sockets, on_thread_start) {
        Ok(running) => running,
        Err(error) => {
            warn(format!("Cannot start the threads: {error}"));
            return 1;
        }
    };
    on_threads_started();
    loop {
        match Signals::wait() {
            Signals::SoftStop => break,
            Signals::Pause => {
                shared.state.send_replace(State::Paused);
            }
            Signals::Resume => {
                shared.state.send_replace(State::Running);
            }
            Signals::Ignored => {}
        }
    }
    soft_stop(&shared, warn);
    // `hard-stop-after` ends what has not ended by itself.
    let limit = crate::server::millis(shared.global.hard_stop_after_ms);
    if !running.wait(limit) {
        warn("soft-stop running for too long, performing a hard-stop.".to_string());
        for (proxy, state) in shared.proxies.iter().zip(&shared.states) {
            let left = state.connections.load(Ordering::Relaxed);
            if left != 0 {
                warn(format!(
                    "Proxy {} hard-stopped ({left} remaining conns will be closed).",
                    String::from_utf8_lossy(&proxy.name)
                ));
            }
        }
    }
    0
}

/// Stops accepting and says which proxies have stopped: those that listened
/// first, then the others.
fn soft_stop(shared: &Arc<Shared>, warn: &mut dyn FnMut(String)) {
    shared.state.send_replace(State::Stopping);
    let listens = |p: &Proxy| p.caps.contains(Caps::FE) && !p.binds.is_empty();
    let order = [true, false].into_iter().flat_map(|wanted| {
        shared
            .proxies
            .iter()
            .zip(&shared.states)
            .filter(move |(p, _)| !p.disabled && listens(p) == wanted)
    });
    for (proxy, state) in order {
        let message = format!(
            "Proxy {} stopped (cumulated conns: FE: {}, BE: {}).",
            String::from_utf8_lossy(&proxy.name),
            state.accepted.load(Ordering::Relaxed),
            state.streams.load(Ordering::Relaxed),
        );
        log::proxy_event(shared, proxy, log::WARNING, &message);
        warn(message);
    }
}
