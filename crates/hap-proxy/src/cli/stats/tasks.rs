//! `Tasks` of `show info`: the tasks C would have for the same configuration
//! and for what exists now. Ours has no such table, so they are counted when
//! asked for, and a request pays nothing.
//! C: task.h: total_allocated_tasks

use std::sync::atomic::Ordering;

use hap_config::proxy::{Caps, Mode, Proxy};

use crate::Owner;
use crate::runtime::Shared;
use crate::stream::registry::Wait;

/// Of each thread: the task which purges idle connections, the one which
/// closes them and the one which stops the multiplexers.
const PER_THREAD: u64 = 3;
/// One per bucket of the stick tables (`CONFIG_HAP_TBL_BUCKETS`).
const TABLE_BUCKETS: u64 = 64;
/// The queue of the listeners which wait, and the one which follows what
/// happens to the servers' addresses.
const OF_THE_PROCESS: u64 = 2;

pub(crate) fn count(shared: &Shared) -> u64 {
    let fixed = u64::from(shared.threads) * PER_THREAD + TABLE_BUCKETS + OF_THE_PROCESS;
    let master = u64::from(shared.master_tasks.load(Ordering::Relaxed));
    fixed + configured(shared) + existing(shared) + master
}

/// Those of the sections and lines of the configuration, and of what was added
/// or removed at run time.
fn configured(shared: &Shared) -> u64 {
    // The proxies of the clients are there in every process.
    let mut tasks = shared.internal_proxies.len() as u64;
    // The one of the command line's sockets (`global.cli_fe`).
    let cli = !shared.global.stats.sockets.is_empty()
        || shared
            .listeners
            .iter()
            .any(|l| matches!(l.owner, Owner::Cli { .. }));
    tasks += u64::from(cli);
    for (at, proxy) in shared.proxies.live() {
        tasks += of_proxy(proxy);
        if proxy.disabled {
            continue;
        }
        for (server, _) in shared.states[at].servers.live() {
            let server = &proxy.servers[server];
            tasks += u64::from(server.check.is_some())
                + u64::from(server.agent.is_some())
                + u64::from(server.settings.slow_start != 0);
        }
    }
    tasks += shared.logs.forward_sections.len() as u64;
    tasks += shared.logs.forward_tasks();
    // One per section, three per name server and one per server which follows
    // an `SRV` record.
    tasks += shared.resolvers.tasks();
    tasks += shared.peers.sections.len() as u64;
    tasks += u64::from(shared.acme.has_scheduler());
    // What updates the OCSP responses, once a certificate asks for it.
    let store = &shared.global.tls.store;
    let of_all = store.options.ocsp_update && !store.options.ocsp_update_disabled;
    tasks += u64::from(store.ocsp.enabled() || of_all);
    // The heartbeat of the file.
    tasks += u64::from(shared.global.state_files.shm_stats_file.is_some());
    tasks += u64::from(shared.stops_proxies() && shared.global.hard_stop_after_ms != 0);
    tasks
}

/// The one which manages a frontend or a stick table, and the one which purges
/// the servers of a backend.
fn of_proxy(proxy: &Proxy) -> u64 {
    let managed = proxy.caps.contains(Caps::FE) || proxy.table.is_some();
    let purged = proxy.caps.contains(Caps::BE);
    u64::from(managed) + u64::from(purged)
}

/// Those of the connections, streams, applets and scripts there are now.
fn existing(shared: &Shared) -> u64 {
    let mut tasks = u64::from(shared.lua.running_tasks());
    // The multiplexer of a check's own connection.
    for thread in 0..shared.threads {
        let load = crate::checks::load::of(shared, thread as usize);
        tasks += u64::from(load.muxes.load(Ordering::Relaxed));
    }
    // By listener: the streams of the frontends which pass bytes on.
    let mut passing = vec![0u64; shared.listeners.len()];
    for entry in shared.streams.all() {
        let identity = &entry.identity;
        // The stream of an SPOE exchange has no client: nothing else is made
        // without an address.
        let apart = identity.source.is_none() && identity.client_fd.is_none();
        let applet = apart
            || identity.internal.is_some()
            || identity.cli
            || identity.frontend == crate::lua::STREAM_FRONTEND
            || shared.internal_proxies.contains(&identity.frontend)
            || entry.doing.lock().wait == Wait::Service;
        tasks += 1 + u64::from(applet);
        if let Some(streams) = passing.get_mut(identity.socket) {
            *streams += 1;
        }
    }
    for (listener, streams) in shared.listeners.iter().zip(passing) {
        let Owner::Frontend { proxy, bind } = listener.owner else {
            continue;
        };
        let proxy = &shared.proxies[proxy];
        let connections = u64::from(listener.connections.load(Ordering::Relaxed));
        tasks += if proxy.mode != Mode::Http {
            // A session has one until its handshakes are over, when the
            // stream comes.
            connections.saturating_sub(streams)
        } else if proxy.timeouts.client == 0
            && proxy.binds[bind].mux.is_some_and(|m| m.name == "h2")
        {
            // An HTTP/2 connection without a timeout has none.
            0
        } else if listener.endpoint.datagram {
            // A QUIC connection has one for its timers and one for when it
            // is idle, its multiplexer one for `timeout client` and one which
            // paces.
            let pacing = shared.global.quic.fe.pacing;
            connections * (3 + u64::from(pacing))
        } else {
            connections
        };
    }
    // The connections to servers, which in TCP mode have none.
    // Those of C's own clients are in no list of the proxies.
    let listed = shared.proxies.live().map(|(at, _)| at);
    for at in listed.chain(shared.internal_proxies.clone()) {
        let proxy = &shared.proxies[at];
        if proxy.mode != Mode::Http && proxy.mode != Mode::Spop {
            continue;
        }
        for (server, _) in shared.states[at].servers.live() {
            let pool = &shared.states[at].servers[server].idle;
            tasks += u64::from(pool.connections()) + u64::from(pool.busy());
        }
    }
    tasks
}
