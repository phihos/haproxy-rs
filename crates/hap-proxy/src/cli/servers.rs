//! `set server`, `set weight`, `get weight`, `enable server`, `disable server`
//! and `set maxconn server`.
//! C: server.c

use std::net::IpAddr;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;
use hap_core::addr::{Address, parse_ip};
use hap_core::ip::format_ip;
use hap_core::number::{atol, strtol};

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use super::proxies::{announce, find};
use crate::runtime::Status;
use crate::server::state::{self, Change, Operational};
use crate::stream::queue;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["disable", "server"],
        "disable server (DEPRECATED)             : disable a server for maintenance (use 'set \
         server' instead)",
        disable,
    ),
    Command::new(
        &["enable", "server"],
        "enable server  (DEPRECATED)             : enable a disabled server (use 'set server' \
         instead)",
        enable,
    ),
    Command::new(
        &["set", "maxconn", "server"],
        "set maxconn server <bk>/<srv>           : change a server's maxconn setting",
        set_maxconn,
    ),
    Command::new(
        &["set", "server"],
        "set server <bk>/<srv> [opts]            : change a server's state, weight, address, name \
         or ssl",
        set_server,
    ),
    Command::new(
        &["get", "weight"],
        "get weight <bk>/<srv>                   : report a server's current weight",
        get_weight,
    ),
    Command::new(
        &["set", "weight"],
        "set weight <bk>/<srv>  (DEPRECATED)     : change a server's weight (use 'set server' \
         instead)",
        set_weight,
    ),
];

/// A server a command names.
#[derive(Debug, Clone, Copy)]
pub(super) struct Target {
    pub proxy: usize,
    pub server: usize,
}

/// `<backend>/<server>`, either by name or by number after `#`.
fn lookup(client: &Client, text: &[u8]) -> Result<Target, &'static str> {
    let slash = text.iter().position(|&c| c == b'/');
    let (backend, server) = match slash {
        Some(at) => (&text[..at], &text[at + 1..]),
        None => (text, &[][..]),
    };
    if server.is_empty() {
        return Err("Require 'backend/server'.\n");
    }
    let shared = &client.shared;
    let proxy = find(shared, backend, Caps::BE).ok_or("No such backend.\n")?;
    let servers = &shared.proxies[proxy].servers;
    let server = match server.strip_prefix(b"#") {
        Some(number) => {
            let number = u32::try_from(atol(number)).ok();
            servers.iter().position(|s| Some(s.id) == number)
        }
        None => servers.iter().position(|s| s.name == server),
    };
    let server = server.ok_or("No such server.\n")?;
    Ok(Target { proxy, server })
}

/// `cli_find_server`
pub(super) fn target(client: &Client, text: &[u8]) -> Result<Target, Reply> {
    let target = lookup(client, text).map_err(error)?;
    let shared = &client.shared;
    let stopped = shared.states[target.proxy].status() == Status::Stopped;
    if shared.proxies[target.proxy].disabled || stopped {
        return Err(error("Proxy is disabled.\n"));
    }
    Ok(target)
}

/// Changes the state of a server and says what follows.
fn change(client: &Client, target: Target, changes: &[Change]) {
    let shared = &client.shared;
    let proxy = &shared.proxies[target.proxy];
    let state = &shared.states[target.proxy];
    let _one_at_a_time = state.administration.lock();
    for &change in changes {
        for event in state::apply(proxy, state, target.server, change) {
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
    }
}

const READY: [Change; 2] = [Change::Drain(false), Change::Maint(false)];
const MAINT: [Change; 2] = [Change::Maint(true), Change::Drain(false)];
const DRAIN: [Change; 2] = [Change::Drain(true), Change::Maint(false)];

/// The new weight `text` asks for (`server_parse_weight_change_request`).
fn weight(text: &[u8], initial: u16) -> Result<u16, &'static str> {
    if text.is_empty() {
        return Err("Require <weight> or <weight%>.\n");
    }
    let (value, used) = strtol(text, 10);
    let rest = &text[used..];
    let value = if used == 0 {
        return Err("Empty weight string empty or preceded by garbage\n");
    } else if rest == b"%" {
        if value < 0 {
            return Err("Relative weight must be positive.\n");
        }
        (i64::from(initial) * value.min(25600) / 100).min(256)
    } else if !(0..=256).contains(&value) {
        return Err("Absolute weight can only be between 0 and 256 inclusive.\n");
    } else if !rest.is_empty() {
        return Err("Trailing garbage in weight string\n");
    } else {
        value
    };
    Ok(value as u16)
}

fn change_weight(client: &Client, at: Target, text: &[u8]) -> Answer {
    let proxy = &client.shared.proxies[at.proxy];
    let initial = proxy.servers[at.server].settings.weight;
    let weight = weight(text, initial).map_err(error)?;
    let balancer = &client.shared.states[at.proxy].balancer;
    if weight != 0 && weight != initial && !balancer.takes_any_weight() {
        return Err(error(
            "Backend is using a static LB algorithm and only accepts weights '0%' and '100%'.\n",
        ));
    }
    change(client, at, &[Change::Weight(weight)]);
    Ok(Reply::Silent)
}

fn set_weight(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    change_weight(client, at, args.get(3))
}

fn get_weight(client: &mut Client, args: &Args<'_>) -> Answer {
    // Unlike the others it does not mind a disabled proxy.
    let at = lookup(client, args.get(2)).map_err(error)?;
    let shared = &client.shared;
    let now = shared.states[at.proxy].servers[at.server].settings().weight;
    let initial = shared.proxies[at.proxy].servers[at.server].settings.weight;
    Ok(Reply::Output(
        format!("{now} (initial {initial})\n").into_bytes(),
    ))
}

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    change(client, at, &READY);
    Ok(Reply::Silent)
}

fn disable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    change(client, at, &MAINT);
    Ok(Reply::Silent)
}

fn set_maxconn(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(3))?;
    let text = args.get(4);
    if text.is_empty() {
        return Err(error("Require <maxconn>.\n"));
    }
    let (value, used) = strtol(text, 10);
    if used == 0 {
        return Err(error("maxconn string empty or preceded by garbage\n"));
    }
    if used != text.len() {
        return Err(error("Trailing garbage in maxconn string\n"));
    }
    let state = &client.shared.states[at.proxy];
    let load = state.balancer.load();
    state.servers[at.server].change(|settings| settings.max_conn = value as u32);
    load.set_max_conn(at.server, value as u32);
    // More may be waiting than the server could take.
    queue::dequeue(state, &mut state.queues.lock(), at.server);
    Ok(Reply::Silent)
}

/// An address as messages write it.
fn address_text(address: &Address) -> String {
    match address {
        Address::V4(ip) => ip.to_string(),
        Address::V6(ip) => format_ip(IpAddr::V6(*ip)),
        _ => String::new(),
    }
}

/// `srv_update_addr_port`: changes the address, the port or both and says
/// what changed.
fn update_address(client: &Client, at: Target, address: &[u8], port: Option<&[u8]>) -> Vec<u8> {
    let run = &client.shared.states[at.proxy].servers[at.server];
    let before = run.settings();
    if !matches!(before.address, Address::V4(_) | Address::V6(_)) {
        return b"Update for the current server address family is only supported through \
                 configuration file."
            .to_vec();
    }
    let Some(ip) = parse_ip(address, None, None) else {
        return [b"Invalid addr '", address, b"'"].concat();
    };
    let new = match ip {
        IpAddr::V4(ip) => Address::V4(ip),
        IpAddr::V6(ip) => Address::V6(ip),
    };
    let (mut new_port, mut map) = (before.port, before.map_ports);
    if let Some(text) = port {
        let (value, used) = strtol(text, 10);
        if used == 0 {
            return [b"problem converting port '", text, b"' to an int"].concat();
        }
        map = matches!(text.first(), Some(b'-' | b'+'));
        new_port = value as u16;
    }
    let sign = |map: bool| if map { "+" } else { "" };
    let mut changes = Vec::new();
    if new != before.address {
        changes.push(format!(
            "IP changed from '{}' to '{}'",
            address_text(&before.address),
            address_text(&new)
        ));
    }
    if map != before.map_ports || new_port != before.port {
        changes.push(format!(
            "port changed from '{}{}' to '{}{new_port}'",
            sign(before.map_ports),
            before.port,
            sign(map)
        ));
    }
    if changes.is_empty() {
        return b"nothing changed".to_vec();
    }
    run.change(|settings| {
        settings.address = new;
        settings.port = new_port;
        settings.map_ports = map;
        settings.generation = settings.generation.wrapping_add(1);
    });
    client.shared.states[at.proxy]
        .balancer
        .set_address(at.server, Some(ip), new_port);
    format!("{} by 'stats socket command'", changes.join(", ")).into_bytes()
}

const SET_SERVER: &str = "usage: set server <backend>/<server> addr | agent | agent-addr | \
     agent-port | agent-send | check-addr | check-port | fqdn | health | name | ssl | state | \
     weight\n";

fn set_server(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    let value = args.get(4);
    let needs = |message: &'static str| {
        if value.is_empty() {
            Err(error(message))
        } else {
            Ok(())
        }
    };
    let warning = |message: &str| Reply::Message(Severity::Warning, message.into());
    match args.get(3) {
        b"weight" => return change_weight(client, at, value),
        b"state" => {
            let changes = match value {
                b"ready" => READY,
                b"drain" => DRAIN,
                b"maint" => MAINT,
                _ => {
                    return Err(error(
                        "'set server <srv> state' expects 'ready', 'drain' and 'maint'.\n",
                    ));
                }
            };
            change(client, at, &changes);
        }
        b"health" => {
            let to = match value {
                b"up" => Operational::Running,
                b"stopping" => Operational::Stopping,
                b"down" => Operational::Stopped,
                _ => {
                    return Err(error(
                        "'set server <srv> health' expects 'up', 'stopping', or 'down'.\n",
                    ));
                }
            };
            change(client, at, &[Change::Health(to)]);
        }
        // Checks and agents are not there yet, so no server has them.
        b"agent" | b"agent-send" => {
            return Err(error("agent checks are not enabled on this server.\n"));
        }
        b"agent-addr" => {
            needs("set server <b>/<s> agent-addr requires an address and optionally a port.\n")?;
            return Ok(warning("agent checks are not enabled on this server"));
        }
        b"agent-port" => {
            needs("set server <b>/<s> agent-port requires a port.\n")?;
            return Ok(warning("agent checks are not enabled on this server"));
        }
        b"check-addr" => {
            needs("set server <b>/<s> check-addr requires an address and optionally a port.\n")?;
            return Ok(warning("health checks are not enabled on this server"));
        }
        b"check-port" => {
            needs("set server <b>/<s> check-port requires a port.\n")?;
            return Ok(warning("health checks are not enabled on this server"));
        }
        b"addr" => {
            needs("set server <b>/<s> addr requires an address and optionally a port.\n")?;
            let port = (args.get(5) == b"port").then(|| args.get(6));
            let message = update_address(client, at, value, port);
            return Ok(Reply::Message(Severity::Warning, message));
        }
        b"fqdn" => {
            needs("set server <b>/<s> fqdn requires a FQDN.\n")?;
            return Err(error(
                "set server <b>/<s> fqdn failed because no resolution is configured.\n",
            ));
        }
        // TLS to servers is not there yet, so no server has its settings.
        b"ssl" => {
            return Err(error(
                "'set server <srv> ssl' cannot be set.  default-server should define ssl \
                 settings\n",
            ));
        }
        b"name" => {
            needs("set server <b>/<s> name requires a new name.\n")?;
            // Renaming is not there.
            return Err(error(SET_SERVER));
        }
        _ => return Err(error(SET_SERVER)),
    }
    Ok(Reply::Silent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_as_the_command_takes_them() {
        assert_eq!(weight(b"5", 10), Ok(5));
        assert_eq!(weight(b"50%", 10), Ok(5));
        assert_eq!(weight(b"9999%", 10), Ok(256));
        assert!(weight(b"257", 10).is_err());
        assert!(weight(b"-1%", 10).is_err());
        assert!(weight(b"1x", 10).is_err());
        assert!(weight(b"x", 10).is_err());
    }
}
