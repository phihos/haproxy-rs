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
pub(super) fn warn_of_equal_cookies(
    shared: &Shared,
    (backend, server): (usize, usize),
    skip_maint: bool,
) {
    let proxy = &shared.proxies[backend];
    let state = &shared.states[backend];
    if skip_maint && state.servers[server].settings().forced_maint {
        return;
    }
    if !state.cookies.is_dynamic(proxy, server) {
        return;
    }
    let Some(cookie) = state.cookies.of(server) else {
        return;
    };
    let servers = addresses(shared, backend);
    let Some(&(_, address, _)) = servers.iter().find(|s| s.0 == server) else {
        return;
    };
    if address.is_unspecified() {
        return;
    }
    // Whether two addresses are one is asked with the ports of the `server`
    // lines, which `set server ... port` leaves as they were in there.
    let line_port = |at: usize| proxy.servers[at].address.port as u16;
    for (other, their, _) in servers {
        if other == server || state.servers[other].settings().forced_maint {
            continue;
        }
        if their.is_unspecified() {
            return;
        }
        if (their, line_port(other)) == (address, line_port(server))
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
