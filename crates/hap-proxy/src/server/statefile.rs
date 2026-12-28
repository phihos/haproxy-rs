//! What a server state file made of the servers (`hap-config` has applied it
//! and said what there is to say), put into what runs.
//! C: server_state.c: apply_server_state()

use hap_config::global::state::{self as loaded, Loaded, LoadedCheck};
use hap_config::proxy::Proxy;
use hap_config::proxy::server::{Forced, Scripted};

use super::state::{Operational, ServerState, Warming};
use crate::checks::health::CheckState;
use crate::checks::status::Status;
use crate::runtime::ProxyState;
use crate::runtime::counters::epoch_seconds;
use hap_core::slots::Slots;

/// `HCHK_STATUS_*` as `show servers state` writes it.
fn status(number: u8) -> Option<Status> {
    use Status as S;
    let all = [
        S::Initializing,
        S::Checked,
        S::Analyze,
        S::SocketError,
        S::L4Ok,
        S::L4Timeout,
        S::L4Connection,
        S::L6Ok,
        S::L6Timeout,
        S::L6Response,
        S::L7Timeout,
        S::L7Response,
        S::L7Ok,
        S::L7OkConditional,
        S::L7Status,
        S::ProcessError,
        S::ProcessTimeout,
        S::ProcessOk,
    ];
    all.into_iter().find(|s| s.number() == number)
}

fn check(to: &mut CheckState, from: &LoadedCheck) {
    to.enabled = from.enabled;
    to.paused = from.paused;
    to.health = from.health;
    to.port = from.port;
    if let Some((number, result)) = from.result {
        // 2 and 14 are never written and have no text.
        if let Some(status) = status(number) {
            to.status = status;
        }
        to.result = result;
    }
}

fn server(run: &ServerState, loaded: &Loaded, slow_start: u32) {
    let now = epoch_seconds();
    let ago = loaded.changed_ago;
    // C counts from before now, also from after it.
    let before = |ago: i64| now.saturating_add_signed(ago.saturating_neg());
    let since = ago.map(before);
    let weighed = loaded.weighed_ago.map(before);
    run.change(|s| {
        s.operational = match loaded.operational {
            loaded::Operational::Stopped => Operational::Stopped,
            loaded::Operational::Stopping => Operational::Stopping,
            loaded::Operational::Starting | loaded::Operational::Running => Operational::Running,
        };
        s.warming = (loaded.operational == loaded::Operational::Starting).then(|| Warming {
            since: weighed.or(since).unwrap_or(now),
            length: slow_start,
        });
        s.forced_maint = loaded.forced_maint;
        s.inherited_maint = loaded.inherited_maint;
        // A drain a script asked for stays.
        s.forced_drain |= loaded.forced_drain;
        s.inherited_drain = loaded.inherited_drain;
        s.maint = loaded.forced_maint || loaded.inherited_maint || s.resolve_maint;
        s.drain = s.forced_drain || loaded.inherited_drain;
        s.weight = loaded.weight;
        s.renamed = loaded.renamed;
        if let Some(port) = loaded.port {
            s.port = port;
        }
        // The port of a server which `SRV` records fill stops being mapped.
        s.map_ports &= loaded.service_host.is_none();
        s.down_time += loaded.down_time;
    });
    check(&mut run.health.lock(), &loaded.check);
    {
        let mut agent = run.agent.lock();
        check(&mut agent, &loaded.agent);
        agent.address = loaded.agent.address;
    }
    if let Some(use_ssl) = loaded.use_ssl {
        run.load_use_ssl(use_ssl);
    }
    let mut counters = run.counters.lock();
    counters.down_transitions += loaded.down_transitions;
    if let Some(since) = since {
        counters.last_change = since;
    }
}

/// `srv_set_admin_flag(SRV_ADMF_RMAINT)` of a server which was applied.
fn hold_unresolved(run: &ServerState, was_up: bool) {
    run.change(|s| {
        s.maint = true;
        s.resolve_maint = true;
        s.operational = Operational::Stopped;
        s.warming = None;
    });
    let mut check = run.health.lock();
    if check.enabled {
        check.paused = true;
        check.health = 0;
    }
    if was_up {
        check.health = 0;
        let mut counters = run.counters.lock();
        counters.down_transitions += 1;
        counters.last_change = epoch_seconds();
    }
}

/// What `check_force_*` and `set_drain` have done while the scripts were loaded, which the file comes
/// after.
fn scripted(run: &ServerState, scripted: Scripted) {
    run.change(|s| {
        s.forced_drain = scripted.drain;
        s.drain = scripted.drain || s.inherited_drain;
        match scripted.forced {
            None => {}
            Some(Forced::Up) => s.operational = Operational::Running,
            Some(Forced::NoLb) => s.operational = Operational::Stopping,
            Some(Forced::Down) => s.operational = Operational::Stopped,
        }
    });
    if let Some(forced) = scripted.forced {
        let mut check = run.health.lock();
        check.health = match forced {
            Forced::Down => 0,
            Forced::Up | Forced::NoLb => (check.rise + check.fall).saturating_sub(1),
        };
    }
}

/// Before the trackers take over what the followed servers are.
pub(crate) fn apply(proxies: &Slots<Proxy>, states: &mut Slots<ProxyState>) {
    for (proxy, state) in proxies.iter().zip(states.iter()) {
        state.back.lock().down_transitions += proxy.server_state.downs;
        for (number, configured) in proxy.servers.iter().enumerate() {
            let run = &state.servers[number];
            if configured.scripted != Scripted::default() {
                scripted(run, configured.scripted);
                let settings = run.settings();
                let weight = settings.usable().then_some(settings.weight);
                state.balancer.update(number, weight);
            }
            let Some(loaded) = &configured.loaded else {
                continue;
            };
            // Its name gives no address: `init-addr none` puts it into
            // maintenance after the file has been applied.
            let was = loaded.operational;
            let slow_start = configured.settings.slow_start;
            server(run, loaded, slow_start);
            if configured.unresolved {
                hold_unresolved(run, was != loaded::Operational::Stopped);
            }
            let settings = run.settings();
            let weight = settings.usable().then_some(settings.weight);
            state.balancer.update(number, weight);
            if weight.is_some() && loaded.weight != configured.settings.weight {
                state.balancer.reweighed(number, settings.weight);
            }
            // One which was down when the file starts it gets the first step
            // of a slowstart, with or without the keyword, and keeps it until
            // something computes its weight anew.
            if loaded.started_down && settings.warming.is_some() && state.balancer.warms_in_parts()
            {
                let first = u32::from(settings.weight);
                if weight.is_some() {
                    state.balancer.update_part(number, first);
                }
                state.balancer.keep_part(number, Some(first));
            }
            // With no `slowstart` it stays starting until a check says more.
            // One which was down is left to the first step of its warm-up.
            if settings.warming.is_some() && slow_start != 0 && !loaded.started_down {
                super::state::warm(proxy, state, number, b"");
                let since = run.counters.lock().last_change;
                run.change(|s| {
                    if let Some(warming) = &mut s.warming {
                        warming.since = since;
                    }
                });
            }
        }
    }
}
