//! Commands on frontends and on the limits of the process.
//! C: proxy.c, cli.c

use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Proxy};
use hap_core::number::atol;

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use crate::log;
use crate::runtime::{Shared, Status};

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
];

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
    message: &str,
    logged: Option<&str>,
) {
    let pid = std::process::id();
    if alert {
        eprintln!("[ALERT]    ({pid}) : {message}");
    } else {
        eprintln!("[WARNING]  ({pid}) : {message}");
        shared.warnings.fetch_add(1, Ordering::Relaxed);
    }
    log::proxy_event(shared, proxy, level, logged.unwrap_or(message));
}

/// Wakes the listeners, which look again at what they may do.
fn wake(shared: &Shared) {
    shared.state.send_modify(|_| {});
    shared.released.notify_waiters();
}

fn kind(proxy: &Proxy) -> &'static str {
    if proxy.caps.contains(Caps::LISTEN) {
        "proxy"
    } else {
        "frontend"
    }
}

/// `cli_find_frontend`
fn frontend(client: &Client, name: &[u8]) -> Result<usize, Reply> {
    if name.is_empty() {
        return Err(error("A frontend name is expected.\n"));
    }
    find(&client.shared, name, Caps::FE).ok_or_else(|| error("No such frontend.\n"))
}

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

/// Stops the socket at `listener` from accepting at once (`suspend_listener`).
/// One handed down is shared with the process which did: it is only left
/// alone.
fn disconnect(shared: &Shared, listener: usize) {
    let listener = &shared.listeners[listener];
    let crate::Owner::Frontend { proxy, bind } = listener.owner else {
        return;
    };
    let inherited = shared.proxies[proxy].binds[bind]
        .argument
        .starts_with(b"fd@");
    if !inherited && let Some(socket) = listener.socket.lock().as_ref() {
        // What cannot be stopped is no longer accepted from.
        let _ = socket.suspend();
    }
}

fn disable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = frontend(client, args.get(2))?;
    let shared = &client.shared;
    if stopped(shared, at) {
        return Ok(notice(
            "Frontend was previously shut down, cannot disable.\n",
        ));
    }
    if shared.states[at].status() == Status::Paused || sockets(shared, at).next().is_none() {
        return Ok(notice("All sockets are already disabled.\n"));
    }
    shared.states[at].set_status(Status::Paused);
    for socket in sockets(shared, at) {
        disconnect(shared, socket);
    }
    wake(shared);
    let proxy = &shared.proxies[at];
    let message = format!(
        "Paused {} {}.",
        kind(proxy),
        String::from_utf8_lossy(&proxy.name)
    );
    announce(shared, proxy, false, log::WARNING, &message, None);
    Ok(Reply::Silent)
}

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = frontend(client, args.get(2))?;
    let shared = &client.shared;
    if stopped(shared, at) {
        return Err(error("Frontend was previously shut down, cannot enable.\n"));
    }
    if shared.states[at].status() == Status::Open {
        return Ok(notice("All sockets are already enabled.\n"));
    }
    let proxy = &shared.proxies[at];
    let name = String::from_utf8_lossy(&proxy.name);
    for socket in sockets(shared, at) {
        let listener = &shared.listeners[socket];
        let crate::Owner::Frontend { bind, .. } = listener.owner else {
            continue;
        };
        let line = &proxy.binds[bind];
        let backlog = hap_net::listener_backlog(
            line.backlog,
            proxy.backlog,
            line.max_conn,
            shared.frontend_limit(at),
        );
        let resumed = listener
            .socket
            .lock()
            .as_ref()
            .map_or(Ok(()), |socket| socket.resume(backlog));
        if resumed.is_err() {
            let port = listener.endpoint.port;
            let what = if port != 0 {
                format!("Port {port} busy")
            } else {
                format!("Bind on socket {} busy", listener.number)
            };
            let message = format!("{what} while trying to enable {} {name}.", kind(proxy));
            announce(shared, proxy, false, log::WARNING, &message, None);
            return Err(error(
                "Failed to resume frontend, check logs for precise cause (port conflict?).\n",
            ));
        }
    }
    shared.states[at].set_status(Status::Open);
    wake(shared);
    let message = format!("Resumed {} {name}.", kind(proxy));
    announce(shared, proxy, false, log::WARNING, &message, None);
    Ok(Reply::Silent)
}

fn shutdown(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = frontend(client, args.get(2))?;
    let shared = &client.shared;
    if stopped(shared, at) {
        return Ok(notice("Frontend was already shut down.\n"));
    }
    shared.states[at].set_status(Status::Stopped);
    // The threads drop their descriptors, and with this one the socket goes.
    for socket in sockets(shared, at) {
        disconnect(shared, socket);
        shared.listeners[socket].socket.lock().take();
    }
    wake(shared);
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let message = format!(
        "Proxy {} stopped (cumulated conns: FE: {}, BE: {}).",
        String::from_utf8_lossy(&proxy.name),
        state.front.lock().connections,
        state.back.lock().sessions,
    );
    announce(shared, proxy, false, log::WARNING, &message, None);
    Ok(Reply::Silent)
}

/// `atoi()`
fn atoi(text: &[u8]) -> i32 {
    atol(text) as i32
}

fn set_maxconn_frontend(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = frontend(client, args.get(3))?;
    if args.get(4).is_empty() {
        return Err(error("Integer value expected.\n"));
    }
    let value = u32::try_from(atoi(args.get(4))).map_err(|_| error("Value out of range.\n"))?;
    client.shared.states[at]
        .max_conn
        .store(value, Ordering::Relaxed);
    wake(&client.shared);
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
    client
        .shared
        .max_connections
        .store(value, Ordering::Relaxed);
    wake(&client.shared);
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
    wake(shared);
    Ok(Reply::Silent)
}
