//! What the engine does to the servers of the running proxy.
//! C: server.c: server_set_inetaddr(), server_atomic_sync()

use std::net::IpAddr;
use std::sync::Arc;

use hap_core::addr::Address;
use hap_core::ip::format_ip;

use super::answer::ServerId;
use super::engine::{Cause, Current, Target, World};
use super::members::Updater;
use crate::cli::proxies::announce;
use crate::log;
use crate::runtime::{Shared, State};
use crate::server::state::Change;

/// The level of `LOG_NOTICE`.
const NOTICE: u8 = 5;

/// The servers as the engine sees them. New addresses wait in `addresses`
/// until it is done, as C applies them from a task of their own.
pub struct Servers<'a> {
    pub shared: &'a Arc<Shared>,
    pub addresses: Vec<(ServerId, Target, bool)>,
}

/// `backend/server`
pub fn name(shared: &Shared, (backend, at): ServerId) -> String {
    let proxy = &shared.proxies[backend];
    format!(
        "{}/{}",
        String::from_utf8_lossy(&proxy.name),
        String::from_utf8_lossy(&proxy.servers[at].name)
    )
}

impl World for Servers<'_> {
    fn current(&mut self, (backend, at): ServerId) -> Current {
        let settings = self.shared.states[backend].servers[at].settings();
        let (address, foreign) = match settings.address {
            Address::V4(ip) => (Some(IpAddr::V4(ip)), false),
            Address::V6(ip) => (Some(IpAddr::V6(ip)), false),
            Address::Unresolved(_) => (None, false),
            _ => (None, true),
        };
        Current {
            target: Target {
                address,
                port: settings.port,
                mapped: settings.map_ports,
            },
            foreign,
            down: settings.resolve_maint,
        }
    }

    fn name(&mut self, server: ServerId) -> String {
        name(self.shared, server)
    }

    fn renamed(&mut self, (backend, at): ServerId) {
        self.shared.states[backend].servers[at].change(|s| s.renamed = true);
    }

    fn set_down(&mut self, server: ServerId, cause: Cause) {
        let reason = format!(" ({})", cause.text());
        let change = [Change::ResolveMaint(true)];
        crate::checks::web_command(self.shared, server, &change, reason.as_bytes());
    }

    fn set_target(&mut self, server: ServerId, target: Target, by: Updater) {
        // C publishes what differs from what the server has now; its task
        // applies it later. What says nothing new is not to come after what
        // is waiting there, such as an address being taken away.
        if differences(self.shared, server, target).is_none() {
            return;
        }
        say(self.shared, server, target, &by);
        self.addresses.push((server, target, by != Updater::None));
    }

    fn set_weight(&mut self, server: ServerId, weight: u16) {
        let initial = self.shared.proxies[server.0].servers[server.1]
            .settings
            .weight;
        let state = &self.shared.states[server.0];
        // A static algorithm takes all of the weight or none of it.
        if weight != 0 && weight != initial && !state.balancer.takes_any_weight() {
            return;
        }
        // What it has already costs nothing (`srv_lb_status_changed()`), but
        // tells its new name; in its slowstart the same weight is worth more
        // by now.
        let run = &state.servers[server.1];
        let now = run.settings();
        if now.weight == weight && now.warming.is_none() {
            run.change(|s| s.renamed_told = s.renamed);
            return;
        }
        crate::checks::command(self.shared, server, &[Change::Weight(weight)]);
    }

    fn notice(&mut self, server: ServerId, message: Vec<u8>) {
        let proxy = &self.shared.proxies[server.0];
        let message = message.strip_suffix(b"\n").unwrap_or(&message);
        log::proxy_event(self.shared, proxy, NOTICE, message);
    }

    fn log(&mut self, message: String) {
        let line = format!("{message}\n");
        let logs = &self.shared.logs;
        logs.send_global(NOTICE, line.as_bytes(), self.shared.local_time);
    }

    fn stopped(&mut self, proxy: usize) -> bool {
        self.shared.proxies[proxy].disabled
    }

    fn stopping(&mut self) -> bool {
        *self.shared.state.borrow() >= State::Stopping
    }

    fn random(&mut self) -> u16 {
        crate::runtime::random() as u16
    }
}

/// What a new address and port of a server change, as messages say it; `None`
/// if it has both already.
pub fn differences(shared: &Shared, (backend, at): ServerId, target: Target) -> Option<String> {
    let before = shared.states[backend].servers[at].settings();
    let text = |address: &Address| match address {
        Address::V4(ip) => ip.to_string(),
        Address::V6(ip) => format_ip(IpAddr::V6(*ip)),
        _ => "(none)".to_owned(),
    };
    let new = address_of(target);
    let same = new == before.address
        || matches!(new, Address::Unresolved(_))
            && matches!(before.address, Address::Unresolved(_));
    let moved = target.mapped != before.map_ports || target.port != before.port;
    let mut changes = Vec::new();
    if !same {
        changes.push(format!(
            "IP changed from '{}' to '{}'",
            text(&before.address),
            text(&new)
        ));
    }
    // Ports are not told of when the address is unset.
    if moved && (same || target.address.is_some()) {
        let sign = |mapped: bool| if mapped { "+" } else { "" };
        changes.push(format!(
            "port changed from '{}{}' to '{}{}'",
            sign(before.map_ports),
            before.port,
            sign(target.mapped),
            target.port
        ));
    }
    (!changes.is_empty()).then(|| changes.join(", "))
}

fn address_of(target: Target) -> Address {
    match target.address {
        Some(IpAddr::V4(ip)) => Address::V4(ip),
        Some(IpAddr::V6(ip)) => Address::V6(ip),
        None => Address::Unresolved(None),
    }
}

/// Puts the address and port of a server and what follows from them. `resolved`
/// tells that a resolver found the address.
pub fn change_address(shared: &Arc<Shared>, server: ServerId, target: Target, resolved: bool) {
    if differences(shared, server, target).is_none() {
        return;
    }
    let (backend, at) = server;
    let state = &shared.states[backend];
    let run = &state.servers[at];
    run.change(|settings| {
        settings.address = address_of(target);
        settings.port = target.port;
        settings.map_ports = target.mapped;
        settings.generation = settings.generation.wrapping_add(1);
    });
    state.balancer.set_address(at, target.address, target.port);
    if let Some(ip) = target.address {
        let proxy = &shared.proxies[backend];
        state.cookies.moved(proxy, at, ip, target.port.into());
        // What the resolver found is of use again.
        if run.settings().resolve_maint {
            let hostname = shared.resolvers.hostname(server).flatten();
            let hostname = hostname.unwrap_or_else(|| b"(null)".to_vec());
            let change = [Change::ResolveMaint(false)];
            crate::checks::web_command(shared, server, &change, &hostname);
            if resolved {
                let message = format!(
                    "Server {} administratively READY thanks to valid DNS answer.",
                    name(shared, server)
                );
                let proxy = &shared.proxies[backend];
                announce(shared, proxy, false, NOTICE, message.as_bytes(), None);
            }
        }
    }
    crate::lua::events::altered(shared, server, hap_lua::api::kind::SERVER_INETADDR);
}

/// Says what an address of the resolver's changes, unless it does it in
/// silence. It is applied later, by [`change_address`].
fn say(shared: &Shared, server: ServerId, target: Target, by: &Updater) {
    let by = match by {
        Updater::None => return,
        Updater::Resolver(section, nameserver) => format!(
            "{}/{}",
            String::from_utf8_lossy(section),
            String::from_utf8_lossy(nameserver)
        ),
        Updater::Cache => "DNS cache".to_owned(),
        Updater::Additional => "DNS additional record".to_owned(),
    };
    let Some(changes) = differences(shared, server, target) else {
        return;
    };
    let message = format!("{}: {changes} by '{by}'.", name(shared, server));
    let proxy = &shared.proxies[server.0];
    announce(shared, proxy, false, NOTICE, message.as_bytes(), None);
}
