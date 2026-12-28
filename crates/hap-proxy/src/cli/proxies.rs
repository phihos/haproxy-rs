//! Commands on frontends and on the limits of the process.
//! C: proxy.c, cli.c

use hap_core::msg;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Proxy};
use hap_core::number::atol;

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use crate::listener;
use crate::log;
use crate::runtime::control::Member;
use crate::runtime::{NO_CONNECTION, Shared, Status, control};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["disable", "frontend"],
        "disable frontend <frontend>             : temporarily disable specific frontend",
        disable,
    ),
    Command::new(
        &["enable", "frontend"],
        "enable frontend <frontend>              : re-enable specific frontend",
        enable,
    ),
    Command::new(
        &["set", "maxconn", "frontend"],
        "set maxconn frontend <frontend> <value> : change a frontend's maxconn setting",
        set_maxconn_frontend,
    ),
    Command::new(
        &["shutdown", "frontend"],
        "shutdown frontend <frontend>            : stop a specific frontend",
        shutdown,
    ),
    Command::new(
        &["set", "maxconn", "global"],
        "set maxconn global <value>              : change the per-process maxconn setting",
        set_maxconn_global,
    ),
    Command::new(
        &["set", "rate-limit"],
        "set rate-limit <setting> <value>        : change a rate limiting value",
        set_rate_limit,
    ),
    Command::new(
        &["show", "backend"],
        "show backend                            : list backends in the current running config",
        show_backend,
    ),
    Command::new(
        &["show", "default-server"],
        "show default-server [<backend>]         : list default-server instances in all or a single backend",
        show_default_server,
    ),
];

fn show_backend(client: &mut Client, _: &Args<'_>) -> Answer {
    let mut out = b"# name\n".to_vec();
    for (_, proxy) in client.shared.proxies.live() {
        if proxy.caps.contains(Caps::BE) {
            out.extend_from_slice(&proxy.name);
            out.push(b'\n');
        }
    }
    Ok(Reply::Output(out))
}

fn show_default_server(client: &mut Client, args: &Args<'_>) -> Answer {
    let shared = &client.shared;
    let asked = args.get(2);
    let only = match asked {
        b"" => None,
        name => Some(find(shared, name, Caps::BE).ok_or_else(|| error("Can't find backend.\n"))?),
    };
    let mut out = Vec::new();
    for (at, proxy) in shared.proxies.live() {
        if !proxy.caps.contains(Caps::BE) || only.is_some_and(|only| only != at) {
            continue;
        }
        for (position, instance) in proxy.default_servers().into_iter().enumerate() {
            out.extend_from_slice(if position == 0 { b"* " } else { b"  " });
            out.extend_from_slice(&proxy.name);
            if let Some(name) = instance {
                out.push(b'/');
                out.extend_from_slice(name);
            }
            out.push(b'\n');
        }
    }
    Ok(Reply::Output(out))
}

/// The proxy `name` names among those which can do `caps`: by name, or by
/// number after `#` (`proxy_find_by_name`).
pub(crate) fn find(shared: &Shared, name: &[u8], caps: Caps) -> Option<usize> {
    let fits = |p: &Proxy| p.caps.contains(caps);
    match name.strip_prefix(b"#") {
        Some(number) => {
            let number = u32::try_from(atol(number)).ok()?;
            shared
                .proxies
                .live()
                .find(|(_, p)| fits(p) && p.uuid == number)
                .map(|(at, _)| at)
        }
        None => shared
            .proxies
            .live()
            .find(|(_, p)| fits(p) && p.name == name)
            .map(|(at, _)| at),
    }
}

/// Says something about `proxy` on the standard error and to its logs
/// (`ha_warning`, `ha_alert`, `send_log`).
pub(crate) fn announce(
    shared: &Shared,
    proxy: &Proxy,
    alert: bool,
    level: u8,
    message: &[u8],
    logged: Option<&[u8]>,
) {
    let label = if alert { "ALERT" } else { "WARNING" };
    crate::usermsgs::say(label, b"", message, shared.quiet);
    if !alert {
        shared.warnings.fetch_add(1, Ordering::Relaxed);
    }
    log::proxy_event(shared, proxy, level, logged.unwrap_or(message));
}

fn kind(proxy: &Proxy) -> &'static str {
    if proxy.caps.contains(Caps::LISTEN) {
        "proxy"
    } else {
        "frontend"
    }
}

/// A frontend of the configuration, or `GLOBAL`, that of the `stats socket`
/// lines.
#[derive(Clone, Copy)]
enum Frontend {
    Cli,
    Proxy(usize),
    /// A `log-forward` section.
    Forward(usize),
}

/// `cli_find_frontend`. `GLOBAL` has no name here, but the number 0, which is
/// also what `atoi()` makes of what is no number.
fn frontend(client: &Client, name: &[u8]) -> Result<Frontend, Reply> {
    if name.is_empty() {
        return Err(error("A frontend name is expected.\n"));
    }
    if name
        .strip_prefix(b"#")
        .is_some_and(|number| atoi(number) == 0)
    {
        return Ok(Frontend::Cli);
    }
    if let Some(at) = find(&client.shared, name, Caps::FE) {
        return Ok(Frontend::Proxy(at));
    }
    // A `log-forward` section is a frontend too, by name and by number.
    let number = name.strip_prefix(b"#").map(atoi);
    let sections = &client.shared.logs.forward_sections;
    sections
        .iter()
        .position(|section| match number {
            Some(number) => i64::from(section.proxy.uuid) == i64::from(number),
            None => section.proxy.name == name,
        })
        .map(Frontend::Forward)
        .ok_or_else(|| error("No such frontend.\n"))
}

/// What `disable`, `enable` and `shutdown` ask of a frontend which is no proxy
/// of the list: its sockets and whether it is stopped or paused.
fn member(shared: &Shared, found: Frontend) -> (Member, bool, bool) {
    match found {
        Frontend::Forward(at) => {
            let section = &shared.logs.forward_sections[at];
            (
                Member::Forward(at),
                section.stopped.load(Ordering::Acquire),
                section.paused.load(Ordering::Acquire),
            )
        }
        _ => (
            Member::Cli,
            shared.cli_stopped.load(Ordering::Acquire),
            shared.cli_paused.load(Ordering::Acquire),
        ),
    }
}

const DISABLE_STOPPED: &str = "Frontend was previously shut down, cannot disable.\n";
const ENABLE_STOPPED: &str = "Frontend was previously shut down, cannot enable.\n";
const DISABLE_FAILED: &str = "Failed to pause frontend, check logs for precise cause.\n";
const ENABLE_FAILED: &str =
    "Failed to resume frontend, check logs for precise cause (port conflict?).\n";

fn stopped(shared: &Shared, at: usize) -> bool {
    shared.proxies[at].disabled || shared.states[at].status() == Status::Stopped
}

fn notice(text: &str) -> Reply {
    Reply::Message(Severity::Notice, text.into())
}

/// The frontend's listening sockets.
fn sockets(shared: &Shared, proxy: usize) -> impl Iterator<Item = usize> {
    shared
        .listeners
        .iter()
        .enumerate()
        .filter(
            move |(_, l)| matches!(l.owner, crate::Owner::Frontend { proxy: p, .. } if p == proxy),
        )
        .map(|(at, _)| at)
}

fn disable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let found = frontend(client, args.get(2))?;
    let shared = &client.shared;
    let at = match found {
        Frontend::Proxy(at) => at,
        other => {
            return match member(shared, other) {
                (_, true, _) => Ok(notice(DISABLE_STOPPED)),
                (_, _, true) => Ok(notice("All sockets are already disabled.\n")),
                (member, ..) if control::suspend_member(shared, member) => Ok(Reply::Silent),
                _ => Err(error(DISABLE_FAILED)),
            };
        }
    };
    if stopped(shared, at) {
        return Ok(notice(DISABLE_STOPPED));
    }
    if shared.states[at].status() == Status::Paused || sockets(shared, at).next().is_none() {
        return Ok(notice("All sockets are already disabled.\n"));
    }
    if !pause(shared, at) {
        return Err(error(DISABLE_FAILED));
    }
    Ok(Reply::Silent)
}

/// `pause_proxy` for one which may be paused: `false` if a socket would not stop, which is said.
pub(crate) fn pause(shared: &Shared, at: usize) -> bool {
    // What cannot be stopped goes on accepting.
    let mut all = true;
    for socket in sockets(shared, at) {
        all &= control::suspend_listener(shared, socket);
    }
    control::wake(shared);
    if !all {
        let proxy = &shared.proxies[at];
        let message = msg!("{} {} failed to enter pause mode.", kind(proxy), proxy.name);
        announce(shared, proxy, false, log::WARNING, &message, None);
    }
    all
}

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let found = frontend(client, args.get(2))?;
    let shared = &client.shared;
    let at = match found {
        Frontend::Proxy(at) => at,
        other => {
            return match member(shared, other) {
                (_, true, _) => Err(error(ENABLE_STOPPED)),
                (_, _, false) => Ok(notice("All sockets are already enabled.\n")),
                (member, ..) if control::resume_member(shared, member) => Ok(Reply::Silent),
                _ => Err(error(ENABLE_FAILED)),
            };
        }
    };
    if stopped(shared, at) {
        return Err(error(ENABLE_STOPPED));
    }
    if shared.states[at].status() == Status::Open {
        return Ok(notice("All sockets are already enabled.\n"));
    }
    if !resume(shared, at) {
        return Err(error(ENABLE_FAILED));
    }
    Ok(Reply::Silent)
}

/// `resume_proxy` for one which is paused: `false` if a port is taken, which is said.
pub(crate) fn resume(shared: &Shared, at: usize) -> bool {
    // C: resume_proxy does nothing for one with no paused listener, which the
    // closed abstract sockets of a paused frontend are not.
    if !sockets(shared, at).any(|socket| control::is_socket_paused(shared, socket)) {
        return true;
    }
    let proxy = &shared.proxies[at];
    // C's frontend has a listener's clones before the listener itself, and
    // they cannot be resumed while its socket is closed.
    let mut order: Vec<usize> = sockets(shared, at).collect();
    order.sort_by_key(|&socket| match control::source_of(shared, socket) {
        Some(source) => (source, 0, socket),
        None => (socket, 1, socket),
    });
    for socket in order {
        if !control::resume_listener(shared, socket) {
            let listener = &shared.listeners[socket];
            let port = listener.endpoint.port;
            let what = if port != 0 {
                format!("Port {port} busy")
            } else {
                // C's clone has the number of its source.
                let numbered = control::source_of(shared, socket).unwrap_or(socket);
                let number = shared.listeners[numbered].number;
                format!("Bind on socket {number} busy")
            };
            let message = msg!(
                "{} while trying to enable {} {}.",
                what,
                kind(proxy),
                proxy.name
            );
            announce(shared, proxy, false, log::WARNING, &message, None);
            // What another port had enabled is paused again (`resume_proxy`).
            for socket in sockets(shared, at) {
                control::suspend_listener(shared, socket);
            }
            control::wake(shared);
            return false;
        }
    }
    control::wake(shared);
    true
}

fn shutdown(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let found = frontend(client, args.get(2))?;
    let shared = &client.shared;
    let gone = match found {
        Frontend::Proxy(at) => stopped(shared, at),
        other => member(shared, other).1,
    };
    if gone {
        return Ok(notice("Frontend was already shut down.\n"));
    }
    match found {
        Frontend::Proxy(at) => stop(shared, at),
        other => control::stop_member(shared, member(shared, other).0),
    }
    Ok(Reply::Silent)
}

/// `stop_proxy` for one which runs: its listeners go, and with the last of them it is said to have stopped.
pub(crate) fn stop(shared: &Shared, at: usize) {
    let listening = sockets(shared, at).next().is_some();
    shared.states[at].set_status(Status::Stopped);
    // The threads drop their descriptors, and with this one the socket goes.
    for socket in sockets(shared, at) {
        control::suspend_socket(shared, socket);
        shared.listeners[socket].socket.lock().take();
    }
    control::wake(shared);
    // One without a listener stops in silence.
    if !listening {
        return;
    }
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let message = msg!(
        "Proxy {} stopped (cumulated conns: FE: {}, BE: {}).",
        proxy.name,
        state.front.lock().connections,
        state.back.lock().sessions,
    );
    announce(shared, proxy, false, log::WARNING, &message, None);
}

/// `atoi()`
fn atoi(text: &[u8]) -> i32 {
    atol(text) as i32
}

fn set_maxconn_frontend(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let found = frontend(client, args.get(3))?;
    if args.get(4).is_empty() {
        return Err(error("Integer value expected.\n"));
    }
    let value = u32::try_from(atoi(args.get(4))).map_err(|_| error("Value out of range.\n"))?;
    let value = match value {
        0 => NO_CONNECTION,
        value => value,
    };
    let limit = match found {
        Frontend::Proxy(at) => &client.shared.states[at].max_conn,
        Frontend::Cli => &client.shared.cli_max_conn,
        Frontend::Forward(at) => &client.shared.logs.forward_sections[at].max_conn,
    };
    listener::forget_room(&client.shared);
    limit.store(value, Ordering::Relaxed);
    control::wake(&client.shared);
    Ok(Reply::Silent)
}

fn set_maxconn_global(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    if args.get(3).is_empty() {
        return Err(error("Expects an integer value.\n"));
    }
    let value = atoi(args.get(3));
    let hard = client.shared.hard_max_connections;
    if i64::from(value) > i64::from(hard) {
        return Err(error("Value out of range.\n"));
    }
    let value = u32::try_from(value)
        .ok()
        .filter(|&v| v != 0)
        .unwrap_or(hard);
    listener::forget_room(&client.shared);
    client
        .shared
        .max_connections
        .store(value, Ordering::Relaxed);
    control::wake(&client.shared);
    Ok(Reply::Silent)
}

const RATE_LIMITS: &str = "'set rate-limit' only supports :\n\
\x20  - 'connections global' to set the per-process maximum connection rate\n\
\x20  - 'sessions global' to set the per-process maximum session rate\n\
\x20  - 'ssl-sessions global' to set the per-process maximum SSL session rate\n\
\x20  - 'http-compression global' to set the per-process maximum compression speed in kB/s\n";

fn set_rate_limit(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = &client.shared;
    let global = args.get(3) == b"global";
    let (limit, factor) = match args.get(2) {
        b"connections" if global => (&shared.conn_rate_limit, 1),
        b"sessions" if global => (&shared.session_rate_limit, 1),
        b"ssl-sessions" if global => (&shared.ssl_rate_limit, 1),
        b"http-compression" if global => (&shared.compression_rate_limit, 1024),
        _ => return Err(error(RATE_LIMITS)),
    };
    if args.get(4).is_empty() {
        return Err(error("Expects an integer value.\n"));
    }
    let value = u32::try_from(atoi(args.get(4))).map_err(|_| error("Value out of range.\n"))?;
    limit.store(value.wrapping_mul(factor), Ordering::Relaxed);
    control::wake(shared);
    Ok(Reply::Silent)
}
