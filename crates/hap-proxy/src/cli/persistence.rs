//! `enable` and `disable dynamic-cookie backend`, `set dynamic-cookie-key
//! backend`.
//! C: proxy.c

use std::net::IpAddr;

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Mode};
use hap_core::addr::Address;

use super::command::{Answer, Args, Client, Command, Reply, error};
use super::proxies::find;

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
fn addresses(client: &Client, at: usize) -> Vec<(usize, IpAddr, u32)> {
    let proxy = &client.shared.proxies[at];
    let state = &client.shared.states[at];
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

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    let at = cookie_backend(client, args.get(3))?;
    let shared = &client.shared;
    let servers = addresses(client, at);
    shared.states[at]
        .cookies
        .enable(&shared.proxies[at], &servers, None);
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
    let servers = addresses(client, at);
    shared.states[at]
        .cookies
        .enable(&shared.proxies[at], &servers, Some(key));
    Ok(Reply::Silent)
}
