//! What rules ask about proxies and servers (`nbsrv`, `srv_conn` and the
//! like).
//! C: backend.c, frontend.c: smp_fetch_*, be_usable_srv

use std::sync::atomic::Ordering;

use hap_config::proxy::{Caps, Proxy, Target};
use hap_sample::{ProxyValue, ServerValue};

use crate::stream::Stream;

/// The proxy of `name` which has `side`, or with an empty name the stream's.
fn find(stream: &Stream<'_>, name: &[u8], side: Caps) -> Option<usize> {
    if name.is_empty() {
        return Some(if side == Caps::BE {
            stream.backend
        } else {
            stream.session.frontend
        });
    }
    stream
        .shared
        .proxies
        .iter()
        .position(|p| p.caps.contains(side) && p.name == name)
}

pub fn proxy_value(stream: &Stream<'_>, name: &[u8], what: ProxyValue) -> Option<i64> {
    use ProxyValue as V;
    let side = match what {
        V::FrontendConnections
        | V::FrontendRequestRate
        | V::FrontendSessionRate
        | V::ClientTimeout
        | V::FrontendTarpitTimeout => Caps::FE,
        _ => Caps::BE,
    };
    let at = find(stream, name, side)?;
    let shared = &stream.shared;
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let now = || shared.clock.now();
    let usable = || match proxy.disabled {
        true => 0,
        false => state.balancer.usable(),
    };
    let count = |n: u64| Some(n as i64);
    match what {
        V::UsableServers => count(usable().into()),
        V::BackendConnections => count(state.current.load(Ordering::Relaxed).into()),
        V::BackendFreeConnections => Some(free_connections(stream, at)),
        V::BackendSessionRate => count(state.back.lock().session_rate.now.read(now())),
        V::ConnectionSlots => Some(connection_slots(stream, at)),
        V::Queued => count(state.balancer.load().total_queued().into()),
        V::QueuedPerServer => {
            // Without a server, twice the queue, as if half of one ran.
            let queued = state.balancer.load().total_queued();
            count(match usable() {
                0 => u64::from(queued) * 2,
                servers => queued.div_ceil(servers).into(),
            })
        }
        V::FrontendConnections => count(state.connections.load(Ordering::Relaxed).into()),
        V::FrontendRequestRate => count(state.front.lock().request_rate.now.read(now())),
        V::FrontendSessionRate => count(state.front.lock().session_rate.now.read(now())),
        V::ConnectTimeout => count(proxy.timeouts.connect.into()),
        V::MaxRetries => Some(proxy.retries.into()),
        V::QueueTimeout => count(proxy.timeouts.queue.into()),
        V::ServerTimeout => count(proxy.timeouts.server.into()),
        V::BackendTarpitTimeout | V::FrontendTarpitTimeout => count(proxy.timeouts.tarpit.into()),
        V::TunnelTimeout => count(proxy.timeouts.tunnel.into()),
        V::ClientTimeout => count(proxy.timeouts.client.into()),
    }
}

/// Connections the servers that serve may still take, -1 without a limit.
fn free_connections(stream: &Stream<'_>, at: usize) -> i64 {
    let proxy = &stream.shared.proxies[at];
    let state = &stream.shared.states[at];
    let mut free = 0;
    for (server, (configured, run)) in proxy.servers.iter().zip(&state.servers).enumerate() {
        let settings = run.settings();
        // A backup counts only while it may be chosen.
        if !settings.usable() || configured.settings.backup && state.balancer.is_spare(server) {
            continue;
        }
        if settings.max_conn == 0 {
            return -1;
        }
        let max = state.balancer.load().dynamic_max(server);
        free += i64::from(max.saturating_sub(run.current.load(Ordering::Relaxed)));
    }
    free
}

/// `connslots`: room on the servers and in their queues.
fn connection_slots(stream: &Stream<'_>, at: usize) -> i64 {
    let proxy: &Proxy = &stream.shared.proxies[at];
    let state = &stream.shared.states[at];
    let mut slots = 0;
    for (server, (configured, run)) in proxy.servers.iter().zip(&state.servers).enumerate() {
        let settings = run.settings();
        if settings.operational == crate::server::state::Operational::Stopped {
            continue;
        }
        let queue = configured.settings.max_queue;
        if settings.max_conn == 0 || queue == 0 {
            return -1;
        }
        slots += i64::from(settings.max_conn) - i64::from(run.current.load(Ordering::Relaxed))
            + i64::from(queue)
            - i64::from(state.balancer.load().queued(server));
    }
    slots
}

pub fn server_value(
    stream: &Stream<'_>,
    backend: &[u8],
    server: &[u8],
    what: ServerValue,
) -> Option<i64> {
    use ServerValue as V;
    let at = find(stream, backend, Caps::BE)?;
    let proxy = &stream.shared.proxies[at];
    let number = proxy.servers.iter().position(|s| s.name == server)?;
    let configured = &proxy.servers[number].settings;
    let state = &stream.shared.states[at];
    let run = &state.servers[number];
    let settings = run.settings();
    let current = run.current.load(Ordering::Relaxed);
    let load = state.balancer.load();
    Some(match what {
        V::Connections => current.into(),
        V::FreeConnections if settings.max_conn == 0 => -1,
        V::FreeConnections => load.dynamic_max(number).saturating_sub(current).into(),
        // Without health checks only maintenance takes a server down.
        V::Up => (!settings.maint).into(),
        V::Queued => load.queued(number).into(),
        V::SessionRate => {
            let counters = run.counters.lock();
            counters.session_rate.now.read(stream.shared.clock.now()) as i64
        }
        V::Weight => state.balancer.weight(number, settings.weight).into(),
        V::InitialWeight => configured.weight.into(),
        V::UserWeight => settings.weight.into(),
    })
}

/// The name of the frontend's `default_backend`.
pub fn default_backend<'a>(stream: &'a Stream<'_>) -> Option<&'a [u8]> {
    let frontend = &stream.shared.proxies[stream.session.frontend];
    if !frontend.caps.contains(Caps::FE) {
        return None;
    }
    match frontend.default_backend {
        Some(Target::Proxy(at)) => Some(&stream.shared.proxies[at].name),
        _ => None,
    }
}
