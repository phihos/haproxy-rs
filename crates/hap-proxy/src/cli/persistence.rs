//! `enable` and `disable dynamic-cookie backend`, `set dynamic-cookie-key
//! backend`.
//! C: proxy.c

use std::net::IpAddr;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Mode};
use hap_core::addr::Address;

use super::command::{Answer, Args, Client, Command, Reply, error};
use super::proxies::find;
use crate::runtime::Shared;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["enable", "dynamic-cookie", "backend"],
        "enable dynamic-cookie backend <bk>      : enable dynamic cookies on a specific backend",
        enable,
    ),
    Command::new(
        &["disable", "dynamic-cookie", "backend"],
        "disable dynamic-cookie backend <bk>     : disable dynamic cookies on a specific backend",
        disable,
    ),
    Command::new(
        &["set", "dynamic-cookie-key", "backend"],
        "set dynamic-cookie-key backend <bk> <k> : change a backend secret key for dynamic cookies",
        set_key,
    ),
];

/// `cli_find_backend`, which answers for a name which is missing too.
fn backend(client: &Client, name: &[u8]) -> Result<usize, Reply> {
    if name.is_empty() {
        return Err(error("A backend name is expected.\n"));
    }
    find(&client.shared, name, Caps::BE).ok_or_else(|| error("No such backend.\n"))
}

/// The backend of a command on dynamic cookies.
fn cookie_backend(client: &Client, name: &[u8]) -> Result<usize, Reply> {
    client.require(AccessLevel::Admin)?;
    let at = backend(client, name)?;
    if !matches!(client.shared.proxies[at].mode, Mode::Tcp | Mode::Http) {
        return Err(error("Not available.\n"));
    }
    Ok(at)
}

/// The IP address and port of each server, as they are now.
fn addresses(shared: &Shared, at: usize) -> Vec<(usize, IpAddr, u32)> {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let servers = proxy.servers.iter().zip(&state.servers).enumerate();
    servers
        .filter_map(|(number, (server, run))| {
            let settings = run.settings();
            let address = match settings.address {
                Address::V4(ip) => IpAddr::from(ip),
                Address::V6(ip) => IpAddr::from(ip),
                _ => return None,
            };
            // A port offset may be negative.
            let port = if settings.port == server.address.port as u16 {
                server.address.port as u32
            } else {
                settings.port.into()
            };
            Some((number, address, port))
        })
        .collect()
}

/// Says which other servers have the dynamic cookie of this one, though
/// their address is another. A new cookie of a server in forced maintenance
/// is not looked at, as its address may be a place holder (`skip_maint`).
/// C: server.c: srv_check_for_dup_dyncookie()
pub(crate) fn warn_of_equal_cookies(
    shared: &Shared,
    (backend, server): (usize, usize),
    skip_maint: bool,
) {
    let proxy = &shared.proxies[backend];
    let state = &shared.states[backend];
    // Every change of an address comes here, so no list is made and nothing
    // copied for the servers gone through.
    let look = |at: usize| {
        state.servers[at].peek(|settings| {
            let ip = match settings.address {
                Address::V4(ip) => Some(IpAddr::from(ip)),
                Address::V6(ip) => Some(IpAddr::from(ip)),
                _ => None,
            };
            // Two addresses are told apart with the ports they carry, not
            // with those in use.
            (ip, settings.address_port, settings.forced_maint)
        })
    };
    let (address, port, forced_maint) = look(server);
    if skip_maint && forced_maint || !state.cookies.is_dynamic(proxy, server) {
        return;
    }
    let Some(cookie) = state.cookies.of(server) else {
        return;
    };
    let Some(address) = address.filter(|address| !address.is_unspecified()) else {
        return;
    };
    for (other, _) in proxy.servers.iter().enumerate() {
        if other == server {
            continue;
        }
        let (their, their_port, forced_maint) = look(other);
        let Some(their) = their.filter(|_| !forced_maint) else {
            continue;
        };
        if their.is_unspecified() {
            return;
        }
        if (their, their_port) == (address, port)
            || state.cookies.of(other).as_deref() != Some(&*cookie)
        {
            continue;
        }
        let kind = proxy.type_name().as_bytes();
        let message = [
            b"We generated two equal cookies for two different servers in ",
            kind,
            b" '",
            &proxy.name,
            b"' ('",
            &proxy.name,
            b"/",
            &proxy.servers[server].name,
            b"' and '",
            &proxy.name,
            b"/",
            &proxy.servers[other].name,
            b"').\nPlease change the secret key for ",
            kind,
            b" '",
            &proxy.name,
            b"'.",
        ]
        .concat();
        crate::usermsgs::say("WARNING", b"", &message, shared.quiet);
        shared.warnings.fetch_add(1, Ordering::Relaxed);
    }
}

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    let at = cookie_backend(client, args.get(3))?;
    let shared = &client.shared;
    let servers = addresses(shared, at);
    shared.states[at]
        .cookies
        .enable(&shared.proxies[at], &servers, None, |server| {
            warn_of_equal_cookies(shared, (at, server), true);
        });
    Ok(Reply::Silent)
}

fn disable(client: &mut Client, args: &Args<'_>) -> Answer {
    let at = cookie_backend(client, args.get(3))?;
    let shared = &client.shared;
    shared.states[at].cookies.disable(&shared.proxies[at]);
    Ok(Reply::Silent)
}

fn set_key(client: &mut Client, args: &Args<'_>) -> Answer {
    let at = cookie_backend(client, args.get(3))?;
    let key = args.get(4);
    if key.is_empty() {
        return Err(error("String value expected.\n"));
    }
    let shared = &client.shared;
    let servers = addresses(shared, at);
    shared.states[at]
        .cookies
        .enable(&shared.proxies[at], &servers, Some(key), |server| {
            warn_of_equal_cookies(shared, (at, server), true);
        });
    Ok(Reply::Silent)
}
