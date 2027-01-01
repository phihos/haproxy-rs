//! Health checks: every server with `check` is connected to from time to time
//! by a task of one thread, which runs the steps of its ruleset and makes of
//! the result the state of the server and of those which track it.
//! C: check.c, tcpcheck.c, server.c: srv_set_*()
//!
//! [`run`] is one run of the steps, [`health`] what is kept between runs,
//! [`schedule`] when the runs are, [`agent`] what `agent-check` adds.

pub mod agent;
mod context;
mod custom;
mod expect;
mod external;
pub mod health;
pub mod load;
mod now;
mod observe;
mod pace;
pub(crate) mod reap;
mod request;
mod run;
pub(crate) use run::strerror;
mod schedule;
mod spawner;
pub mod status;

use hap_core::msg;
use hap_core::slots::Slots;
use std::sync::Arc;

use hap_config::proxy::checks::{Action, CheckTarget, Protocol, over_quic};
use hap_config::proxy::server::Mux;
use hap_config::proxy::{Balance, Proxy, Server};

pub use observe::{Observed, observe};
pub use schedule::{added, start, watch};

use crate::cli::announce;
use crate::runtime::{ProxyState, Shared};
use crate::server::state::{self, Cause, Change, Operational};

/// Which of a server's checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Health,
    Agent,
}

/// What a check asks for which the runtime does not have, as the start says
/// it.
pub fn refusal(proxies: &[Proxy]) -> Result<(), String> {
    for proxy in proxies.iter().filter(|p| !p.disabled) {
        for server in &proxy.servers {
            refusal_of(proxy, server)?;
        }
    }
    Ok(())
}

/// The same for one server.
pub fn refusal_of(proxy: &Proxy, server: &Server) -> Result<(), String> {
    let refuse = |what: &str, why: &str| {
        Err(format!(
            "Proxy '{}': cannot serve {what} server '{}' at [{}:{}]: {why}.",
            String::from_utf8_lossy(&proxy.name),
            String::from_utf8_lossy(&server.name),
            String::from_utf8_lossy(&server.file),
            server.line
        ))
    };
    // Nothing sends QUIC through a SOCKS4 proxy, and what names one is not
    // left out without a word.
    let checked_over_quic = server
        .check
        .as_ref()
        .is_some_and(|c| c.via_socks4 && over_quic(server));
    if server.settings.socks4_proxy().is_some() && (server.settings.quic || checked_over_quic) {
        return refuse("QUIC", "'socks4'");
    }
    let Some(check) = &server.check else {
        return Ok(());
    };
    let CheckTarget::Rules(rules) = &check.target else {
        return Ok(());
    };
    let other = |mux: Option<&Mux>| {
        mux.filter(|m| {
            !matches!(
                m.name,
                "h1" | "h2" | "fcgi" | "spop" | "none" | "quic" | "qmux"
            )
        })
        .map(|m| format!("checks over '{}'", m.name))
    };
    let mut why = other(check.mux);
    if rules.protocol == Protocol::Agent {
        why = why.or(Some("an agent check as health check".to_string()));
    }
    for step in &rules.steps {
        why = why.or(match &step.action {
            Action::Connect(connect) => other(connect.mux),
            _ => None,
        });
    }
    if let Some(why) = why {
        return refuse("the check of", &why);
    }
    Ok(())
}

/// Links the trackers to what they follow and passes on the state the
/// configuration gives the followed servers (`srv_propagate_admin_state`).
pub fn prepare(proxies: &Slots<Proxy>, states: &mut Slots<ProxyState>) {
    for (at, proxy) in proxies.iter().enumerate() {
        for (number, server) in proxy.servers.iter().enumerate() {
            if let Some((followed, of)) = server.tracked
                && let Some(state) = states.get_mut(followed)
                && let Some(run) = state.servers.get_mut(of)
            {
                // Each is put in front of those before it.
                run.trackers.get_mut().insert(0, (at, number));
            }
        }
    }
    let served = |state: &ProxyState| state.servers.iter().any(|s| s.settings().usable());
    // Those whose name gave no address were up until it was looked up.
    let looked_up = |server: &Server| {
        let settings = &server.settings;
        server.unresolved && !settings.disabled && !settings.starts_down && settings.weight != 0
    };
    let before: Vec<bool> = proxies
        .iter()
        .zip(states.iter())
        .map(|(proxy, state)| served(state) || proxy.servers.iter().any(looked_up))
        .collect();
    for (at, proxy) in proxies.iter().enumerate() {
        for number in 0..proxy.servers.len() {
            inherit(states, (at, number));
        }
    }
    // A backend which loses its last server so counts it, without a word.
    for (state, before) in states.iter().zip(before) {
        if before && !served(state) {
            state.back.lock().down_transitions += 1;
        }
    }
    // What is down from the start is none the balancer may choose.
    for (proxy, state) in proxies.iter().zip(states.iter()) {
        // `balance sticky` starts with a weight of one for every server, also
        // for one whose weight is zero (`init_server_ss`).
        let sticky = proxy.balance == Balance::Sticky;
        for (number, _) in proxy.servers.iter().enumerate() {
            let mut settings = state.servers[number].settings();
            if sticky && settings.weight == 0 {
                settings.weight = 1;
            }
            if !settings.usable() {
                state.balancer.update(number, None);
            }
        }
    }
}

fn inherit(states: &Slots<ProxyState>, (at, number): (usize, usize)) {
    let settings = states[at].servers[number].settings();
    for (proxy, server) in states[at].servers[number].trackers.lock().clone() {
        let run = &states[proxy].servers[server];
        let before = run.settings();
        run.change(|s| {
            s.inherited_maint |= settings.maint;
            s.inherited_drain |= settings.drain;
            s.maint |= settings.maint;
            s.drain |= settings.drain;
            // One which a state file has put there already keeps its state.
            if settings.maint && !before.inherited_maint {
                s.operational = Operational::Stopped;
            }
        });
        if before.maint != run.settings().maint || before.drain != run.settings().drain {
            inherit(states, (proxy, server));
        }
    }
}

/// `proxy/server`
fn path(shared: &Shared, (at, number): (usize, usize)) -> Vec<u8> {
    let proxy = &shared.proxies[at];
    msg!("{}/{}", proxy.name, proxy.servers[number].name)
}

/// Makes a change to a server and, where C does, to those which track it.
/// The caller holds [`Shared::changes`]. `reason` is what the message of this
/// server says of why.
fn pass_on(
    shared: &Arc<Shared>,
    (at, number): (usize, usize),
    change: Change,
    reason: &[u8],
    by: Kind,
) {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let tracked = proxy.servers[number].tracked;
    let followed = tracked.map(|(p, s)| shared.states[p].servers[s].settings().operational);
    let via = tracked.map(|t| path(shared, t)).unwrap_or_default();
    let cause = Cause {
        reason,
        followed,
        via: &via,
    };
    let before = state.servers[number].settings();
    let warming = before.warming;
    let (events, passed, requeued) = state::apply(proxy, state, number, change, &cause);
    let booting = shared.lua.booting();
    for event in events
        .into_iter()
        .filter(|e| !(booting && e.unsaid_at_start))
    {
        let logged = event.logged.as_deref();
        announce(
            shared,
            proxy,
            event.alert,
            event.level,
            &event.message,
            logged,
        );
    }
    // Those which warm up at start get their task with the threads.
    if !booting && warming.is_none() && state.servers[number].settings().warming.is_some() {
        schedule::warm_up(shared.clone(), (at, number));
    }
    if shared.lua.events.wanted() {
        let at = (at, number);
        crate::lua::events::changed(shared, at, &before, change, reason, requeued, by);
    }
    if !passed {
        return;
    }
    let inherited = match change {
        Change::Maint(on) | Change::ResolveMaint(on) => Change::InheritedMaint(on),
        Change::Drain(on) => Change::InheritedDrain(on),
        other => other,
    };
    for tracker in state.servers[number].trackers.lock().clone() {
        // The trackers say why they are held, not why they changed.
        let why = match inherited {
            Change::InheritedMaint(_) | Change::InheritedDrain(_) => reason,
            _ => b"",
        };
        pass_on(shared, tracker, inherited, why, Kind::Health);
    }
}

/// What a command asks of a server.
pub fn command(shared: &Arc<Shared>, server: (usize, usize), changes: &[Change]) {
    let _one_at_a_time = shared.changes.lock();
    command_held(shared, server, changes);
}

/// [`command`] for a caller which holds [`Shared::changes`] already.
pub fn command_held(shared: &Arc<Shared>, server: (usize, usize), changes: &[Change]) {
    for &change in changes {
        let reason: &[u8] = match change {
            Change::Health(_) => b", changed from CLI",
            _ => b"",
        };
        request(shared, server, change, reason);
    }
}

/// `set server ... agent up|down` and the like, which set what the agent's
/// check holds and the server's state with it.
pub fn force_agent(shared: &Arc<Shared>, server: (usize, usize), up: bool, reason: &[u8]) {
    let _one_at_a_time = shared.changes.lock();
    let run = &shared.states[server.0].servers[server.1];
    let to = {
        let mut agent = run.agent.lock();
        agent.health = if up { agent.rise + agent.fall - 1 } else { 0 };
        match up {
            true => Operational::Running,
            false => Operational::Stopped,
        }
    };
    pass_on(shared, server, Change::Health(to), reason, Kind::Health);
}

/// The same from the statistics page or the resolver, whose `reason` the
/// message says.
pub fn web_command(
    shared: &Arc<Shared>,
    server: (usize, usize),
    changes: &[Change],
    reason: &[u8],
) {
    let _one_at_a_time = shared.changes.lock();
    for &change in changes {
        request(shared, server, change, reason);
    }
}

fn request(shared: &Arc<Shared>, server: (usize, usize), change: Change, reason: &[u8]) {
    // `set server ... health` sets the health with the state.
    if let Change::Health(to) = change {
        let mut check = shared.states[server.0].servers[server.1].health.lock();
        check.health = match to {
            Operational::Stopped => 0,
            _ => check.rise + check.fall - 1,
        };
    }
    pass_on(shared, server, change, reason, Kind::Health);
}
