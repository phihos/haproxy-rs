//! Servers and backends added and removed while other threads use them. How
//! the lists can grow and shrink so is said in [`hap_core::slots`]; what
//! follows from it here:
//!
//! * One change at a time, under [`Shared::changes`].
//! * A server is added to every list kept by server number before the list of
//!   the backend's lines has it, which is what everything looks servers up in.
//!   It starts in maintenance, so that the balancer does not choose it.
//! * Only a server in maintenance which nothing uses is removed. It stays
//!   where it is, marked, with what it has counted; its connections are
//!   closed, its TLS clients dropped and its checks end.
//!
//! C: server.c: cli_parse_add_server, srv_check_for_deletion, srv_unregister;
//! proxy.c: be_check_for_deletion, be_unregister, proxy_process_purge

use hap_core::msg;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::sleep;
use hap_config::proxy::{Caps, Mode, Proxy, Server, ServerTarget, Target};
use hap_core::number::atol;

use super::state::{Operational, ServerState};
use crate::cli::proxies::find;
use crate::runtime::Shared;

/// Why a removal does not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not without somebody doing something.
    Never(&'static str),
    /// Not yet: something still uses it.
    Busy(&'static str),
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::Never(text) | Refusal::Busy(text) => text,
        }
    }
}

/// The server of `backend` called `name`, or numbered `#<id>`
/// (`server_find`).
pub fn find_server(shared: &Shared, backend: usize, name: &[u8]) -> Option<usize> {
    let Some(number) = name.strip_prefix(b"#") else {
        return server_named(shared, backend, name);
    };
    let number = u32::try_from(atol(number)).ok()?;
    let mut servers = shared.proxies[backend].servers.live();
    servers.find(|(_, s)| s.id == number).map(|(at, _)| at)
}

/// The server of `backend` called `name`. A backend may have thousands, so
/// where each name was last found is kept, and looked at again: names change
/// and servers go. No two servers of a backend have the same name.
pub fn server_named(shared: &Shared, backend: usize, name: &[u8]) -> Option<usize> {
    let servers = &shared.proxies[backend].servers;
    let mut known = shared.states[backend].names.lock();
    if let Some(&at) = known.get(name)
        && !servers.is_removed(at)
        && servers[at].name == name
    {
        return Some(at);
    }
    if known.is_empty() {
        known.extend(servers.live().map(|(at, s)| (s.name.to_vec(), at)));
        return known.get(name).copied();
    }
    let (at, _) = servers.live().find(|(_, s)| s.name == name)?;
    // Names of servers which have gone are not kept for ever.
    if known.len() > 2 * servers.len() {
        known.clear();
    }
    known.insert(name.to_vec(), at);
    Some(at)
}

const REFERRED_SERVER: &str = "This server cannot be removed at runtime due to other configuration \
                               elements pointing to it.";

/// The lowest number no server of the backend has (`server_get_next_id`).
pub fn free_id(proxy: &Proxy) -> u32 {
    let mut used: Vec<u32> = proxy.servers.live().map(|(_, s)| s.id).collect();
    used.sort_unstable();
    let mut next = 1;
    for id in used {
        if id == next {
            next += 1;
        }
    }
    next
}

/// Adds `server`, numbered already, to `backend`. The caller holds
/// [`Shared::changes`] and has made its TLS clients, at the position this
/// returns.
pub fn add(shared: &Shared, backend: usize, server: Server) -> usize {
    let proxy = &shared.proxies[backend];
    let state = &shared.states[backend];
    let run = ServerState::new(&server, shared.threads as usize);
    run.health.lock().enabled = false;
    run.agent.lock().enabled = false;
    run.mark_dynamic();
    let guid = server.settings.guid.as_deref();
    run.counters.attach(crate::shm_stats::attached(guid, true));
    // `srv_id_reuse_cnt`: odd since a removal. The caller's lock serialises.
    let mut removals = shared.server_removals.load(Ordering::Relaxed);
    removals += removals & 1;
    shared.server_removals.store(removals, Ordering::Relaxed);
    run.revision.store((removals / 2) as u32, Ordering::Relaxed);
    // It waits in maintenance for somebody to let it serve.
    run.change(|s| {
        s.forced_maint = true;
        s.maint = true;
        s.operational = Operational::Stopped;
    });
    let at = state.servers.add(run);
    state.balancer.add(&server);
    state.queues.lock().add_server();
    state.cookies.add(proxy, &server, at);
    let listed = proxy.servers.add(server);
    debug_assert_eq!(listed, at);
    crate::lua::events::added(shared, (backend, at));
    at
}

/// Makes `server` follow `followed` (`srv_apply_track`). Its state is left:
/// only what changes from now on is passed on. The caller holds
/// [`Shared::changes`].
pub fn follow(shared: &Shared, server: (usize, usize), followed: (usize, usize)) {
    let of = &shared.states[followed.0].servers[followed.1];
    of.trackers.lock().insert(0, server);
    // `srv_cancel_purge` of what is now tracked.
    cancel_purge(shared, followed);
}

/// Whether something still uses the server (`srv_in_use`).
fn in_use(shared: &Shared, (backend, at): (usize, usize)) -> bool {
    let state = &shared.states[backend];
    let run = &state.servers[at];
    let load = state.balancer.load();
    run.current.load(Ordering::Relaxed) != 0
        || load.is_held(at)
        || load.queued(at) != 0
        || run.idle.connections() != 0
}

/// Whether other parts of the configuration name the server.
fn referred(shared: &Shared, (backend, at): (usize, usize)) -> bool {
    let proxy = &shared.proxies[backend];
    let trackers = &shared.states[backend].servers[at].trackers;
    let used = proxy
        .server_rules
        .iter()
        .any(|rule| matches!(rule.target, ServerTarget::Server(n) if n == at));
    // C keeps a server which was tracked once, whoever tracks it now.
    used || proxy.servers[at].name_referred || !trackers.lock().is_empty()
}

/// Why a server cannot be renamed, or its new name.
/// `srv_update_server_name`
pub fn rename(shared: &Shared, server: (usize, usize), to: &[u8]) -> Result<(), &'static str> {
    let (backend, at) = server;
    let proxy = &shared.proxies[backend];
    let named = |c: &u8| c.is_ascii_alphanumeric() || b".:_-".contains(c);
    if !to.iter().all(named) {
        return Err("Server name contains invalid characters.\n");
    }
    // The size of the event which tells of it.
    if to.len() >= 64 {
        return Err("Server name too long.\n");
    }
    let _one_at_a_time = shared.changes.lock();
    if !shared.states[backend].servers[at].settings().maint {
        return Err(
            "Server must be in maintenance mode to be renamed (set server <b>/<s> state maint).\n",
        );
    }
    if referred(shared, server) {
        return Err(
            "Cannot rename: server's name is statically referenced (use-server, track, or sample \
             argument).\n",
        );
    }
    let current = &proxy.servers[at].name;
    if current == to {
        return Ok(());
    }
    if proxy.servers.live().any(|(_, s)| s.name == to) || proxy.has_default_server(to) {
        return Err("A server with the same name already exists in this backend.\n");
    }
    let old = current.to_vec();
    proxy.servers[at].name.rename(to.to_vec());
    if let Some(runtime) = shared.runtime.lock().as_mut() {
        runtime.rename_server(&proxy.name, &old, to);
    }
    crate::lua::events::altered(shared, server, hap_lua::api::kind::SERVER_NAME);
    notice(
        shared,
        &msg!("Server {} renamed from '{}'.", name_of(shared, server), old),
    );
    Ok(())
}

/// `srv_check_for_deletion`. With `purging`, maintenance is not asked for,
/// which the caller sees to.
pub fn removable(shared: &Shared, server: (usize, usize), purging: bool) -> Result<(), Refusal> {
    let (backend, at) = server;
    let run = &shared.states[backend].servers[at];
    // One with a `resolvers` section stays (`SRV_F_NON_PURGEABLE`).
    if referred(shared, server) || shared.resolvers.uses(server) {
        return Err(Refusal::Never(REFERRED_SERVER));
    }
    let maint = run.settings().maint;
    if !maint && !purging {
        return Err(Refusal::Never(
            "Only servers in maintenance mode can be deleted.",
        ));
    }
    // `srv_cleanup_connections`: maintenance keeps none for later.
    if maint {
        run.idle.clear();
    }
    if !maint || in_use(shared, server) {
        return Err(Refusal::Busy(
            "Server still has connections attached to it, cannot remove it.",
        ));
    }
    Ok(())
}

/// Takes the server out of its backend. The caller holds [`Shared::changes`]
/// and has found it [`removable`].
pub fn remove(shared: &Shared, (backend, at): (usize, usize)) {
    let run = &shared.states[backend].servers[at];
    run.to_purge.store(false, Ordering::Relaxed);
    shared.server_removals.fetch_or(1, Ordering::Relaxed);
    shared.tls.certificates.state().remove_server(backend, at);
    let tracked = shared.proxies[backend].servers[at].tracked;
    if let Some((p, s)) = tracked {
        let trackers = &shared.states[p].servers[s].trackers;
        trackers.lock().retain(|&t| t != (backend, at));
    }
    if let Some(runtime) = shared.runtime.lock().as_mut() {
        let proxy = &shared.proxies[backend];
        runtime.forget_server(&proxy.name, &proxy.servers[at].name);
    }
    let guid = &shared.proxies[backend].servers[at].settings.guid;
    crate::shm_stats::forget(guid.as_deref());
    shared.proxies[backend].servers.remove(at);
    shared.states[backend].servers.remove(at);
    // After the server is marked: a check which finds its client gone sees that.
    let server = &shared.proxies[backend].servers[at];
    shared.tls.servers.remove((backend, at), server);
    // Its handlers find it gone, as C's do.
    crate::lua::events::removed(shared, (backend, at));
    run.idle.clear();
    // Ends its check.
    run.health.lock().enabled = false;
    run.health.wake.notify_one();
    run.agent.lock().enabled = false;
    run.agent.wake.notify_one();
    shared.removed_servers.fetch_add(1, Ordering::Relaxed);
}

/// `be_check_for_deletion`. With `purging`, its servers may be there still,
/// each flagged.
pub fn backend_removable(shared: &Shared, name: &[u8], purging: bool) -> Result<usize, Refusal> {
    let never = |text| Err(Refusal::Never(text));
    let Some(at) = find(shared, name, Caps::BE) else {
        return never("No such backend.");
    };
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    if proxy.caps.contains(Caps::FE) {
        return never("Cannot delete a listen section.");
    }
    if proxy.table.is_some() {
        return never("Cannot remove a backend with stick-table.");
    }
    if proxy.name_referred || backend_referred(shared, at) {
        return never(
            "This proxy cannot be removed at runtime due to other configuration elements \
             pointing to it.",
        );
    }
    if !matches!(proxy.mode, Mode::Tcp | Mode::Http) {
        return never("Only TCP or HTTP proxies can be removed at runtime.");
    }
    if !state.unpublished.load(Ordering::Relaxed) {
        return never("Backend must be unpublished prior to its deletion.");
    }
    let mut servers = proxy.servers.live().peekable();
    if servers.peek().is_some() {
        if !purging {
            return never("Only a backend without server can be deleted.");
        }
        if servers.any(|(n, _)| !state.servers[n].to_purge.load(Ordering::Relaxed)) {
            return never("At least one server not flagged for purge.");
        }
    }
    if state.current.load(Ordering::Relaxed) != 0 {
        return Err(Refusal::Busy("Backend still has attached streams on it."));
    }
    Ok(at)
}

/// Whether rules or `track` of other proxies name the backend.
fn backend_referred(shared: &Shared, at: usize) -> bool {
    let names = |target: &Target| matches!(target, Target::Proxy(n) if *n == at);
    shared.proxies.live().any(|(_, proxy)| {
        proxy.default_backend.as_ref().is_some_and(names)
            || proxy.switching_rules.iter().any(|r| names(&r.target))
    })
}

/// Takes the backend out of the list. The caller holds [`Shared::changes`].
pub fn remove_backend(shared: &Shared, at: usize) {
    shared.states[at].to_purge.store(false, Ordering::Relaxed);
    // Those which still wait for their purge go with it.
    let left: Vec<usize> = shared.proxies[at].servers.live().map(|(n, _)| n).collect();
    for server in left {
        remove(shared, (at, server));
    }
    crate::server::backend::removed(shared, at);
    let deleted = crate::lua::events::removing(shared, at);
    shared.proxies.remove(at);
    shared.states.remove(at);
    deleted();
}

/// What `ha_notice` prints for a change.
pub fn notice(shared: &Shared, text: &[u8]) {
    crate::usermsgs::say("NOTICE", b"", text, shared.quiet);
}

fn name_of(shared: &Shared, (backend, at): (usize, usize)) -> Vec<u8> {
    let proxy = &shared.proxies[backend];
    msg!("{}/{}", proxy.name, proxy.servers[at].name)
}

/// `srv_cancel_purge`: an administrative state was asked for.
pub fn cancel_purge(shared: &Shared, server: (usize, usize)) {
    let run = &shared.states[server.0].servers[server.1];
    if run.to_purge.swap(false, Ordering::Relaxed) {
        let name = name_of(shared, server);
        notice(shared, &msg!("Server '{}' purge cancelled.", name));
    }
}

/// `proxy_cancel_purge`
pub fn cancel_backend_purge(shared: &Shared, at: usize) {
    if shared.states[at].to_purge.swap(false, Ordering::Relaxed) {
        let name = &shared.proxies[at].name;
        notice(shared, &msg!("Backend '{}' purge cancelled.", name));
    }
}

/// Removes what is flagged and no longer used, and says whether something
/// still waits.
fn purge_pass(shared: &Shared) -> bool {
    let _one_at_a_time = shared.changes.lock();
    let mut waiting = false;
    for (at, proxy) in shared.proxies.live() {
        let state = &shared.states[at];
        for (number, _) in proxy.servers.live() {
            if !state.servers[number].to_purge.load(Ordering::Relaxed) {
                continue;
            }
            let server = (at, number);
            if removable(shared, server, false).is_ok() {
                let name = name_of(shared, server);
                notice(shared, &msg!("Server '{}' purged.", name));
                remove(shared, server);
            } else {
                waiting = true;
            }
        }
        if state.to_purge.load(Ordering::Relaxed) {
            if state.current.load(Ordering::Relaxed) == 0 {
                notice(shared, &msg!("Backend '{}' purged.", proxy.name));
                remove_backend(shared, at);
            } else {
                waiting = true;
            }
        }
    }
    waiting
}

/// The task which removes later what could not be removed at once. One thread
/// runs it; [`Shared::purge`] wakes it.
pub async fn purge_task(shared: Arc<Shared>) {
    loop {
        shared.purge.notified().await;
        let mut wait = Duration::from_millis(50);
        loop {
            sleep(wait).await;
            if !purge_pass(&shared) {
                break;
            }
            wait = Duration::from_secs(1);
        }
    }
}
