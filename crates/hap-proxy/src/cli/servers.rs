//! `set server`, `set weight`, `get weight`, `enable server`, `disable server`
//! and `set maxconn server`.
//! C: server.c

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;
use hap_core::addr::{Address, IpFamily, parse_ip};
use hap_core::ip::format_ip;
use hap_core::number::{atol, strtol};

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use super::persistence::warn_of_equal_cookies;
use super::proxies::find;
use crate::checks;
use crate::resolvers;
use crate::runtime::counters::epoch_seconds;
use crate::runtime::{Shared, Status};
use crate::server::dynamic;
use crate::server::state::{self, Change, Operational};
use crate::stream::queue;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["disable", "agent"],
        "disable agent                           : disable agent checks",
        disable_agent,
    ),
    Command::new(
        &["disable", "health"],
        "disable health                          : disable health checks",
        disable_health,
    ),
    Command::new(
        &["enable", "agent"],
        "enable agent                            : enable agent checks",
        enable_agent,
    ),
    Command::new(
        &["enable", "health"],
        "enable health                           : enable health checks",
        enable_health,
    ),
    Command::new(
        &["show", "servers", "state"],
        "show servers state [<backend>]          : dump volatile server information (all or for \
         a single backend)",
        show_state,
    ),
    Command::new(
        &["show", "servers", "conn"],
        "show servers conn [<backend>]           : dump server connections status (all or for a \
         single backend)",
        show_conn,
    ),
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
        &["shutdown", "sessions", "server"],
        "shutdown sessions server <bk>/<srv>     : kill sessions on a server",
        shutdown_sessions,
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
            servers.live().find(|(_, s)| Some(s.id) == number)
        }
        None => servers.live().find(|(_, s)| s.name == server),
    };
    let (server, _) = server.ok_or("No such server.\n")?;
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
pub(crate) fn change(shared: &Arc<Shared>, server: (usize, usize), changes: &[Change]) {
    let states = |c: &Change| matches!(c, Change::Maint(_) | Change::Drain(_));
    if changes.iter().any(states) {
        dynamic::cancel_purge(shared, server);
    }
    checks::command(shared, server, changes);
}

pub(crate) const READY: [Change; 2] = [Change::Drain(false), Change::Maint(false)];
pub(crate) const MAINT: [Change; 2] = [Change::Maint(true), Change::Drain(false)];
pub(crate) const DRAIN: [Change; 2] = [Change::Drain(true), Change::Maint(false)];

/// The new weight `text` asks for (`server_parse_weight_change_request`).
pub(crate) fn weight(text: &[u8], initial: u16) -> Result<u16, &'static str> {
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

/// `server_parse_weight_change_request`
pub(crate) fn new_weight(
    shared: &Arc<Shared>,
    (proxy, server): (usize, usize),
    text: &[u8],
) -> Result<(), &'static str> {
    let initial = shared.proxies[proxy].servers[server].settings.weight;
    let weight = weight(text, initial)?;
    let balancer = &shared.states[proxy].balancer;
    if weight != 0 && weight != initial && !balancer.takes_any_weight() {
        return Err(
            "Backend is using a static LB algorithm and only accepts weights '0%' and '100%'.\n",
        );
    }
    change(shared, (proxy, server), &[Change::Weight(weight)]);
    Ok(())
}

fn change_weight(client: &Client, at: Target, text: &[u8]) -> Answer {
    new_weight(&client.shared, (at.proxy, at.server), text).map_err(error)?;
    Ok(Reply::Silent)
}

fn shutdown_sessions(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(3))?;
    let shared = &client.shared;
    state::shut_down_streams(
        &shared.proxies[at.proxy],
        &shared.states[at.proxy],
        at.server,
    );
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

/// `SRV_STATE_FILE_FIELD_NAMES`, after the version of the format.
const STATE_HEADER: &str = "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state \
    srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status \
    srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id \
    srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr \
    srv_agent_addr srv_agent_port\n";

/// An address of the dump, `-` for one which is not of the network.
fn dumped(address: Option<&Address>) -> String {
    let text = address.map(address_text).unwrap_or_default();
    if text.is_empty() {
        "-".to_string()
    } else {
        text
    }
}

/// The lines of `show servers state` for the servers of one backend.
fn state_lines(shared: &Shared, at: usize, out: &mut Vec<u8>) {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    for (number, server) in proxy.servers.live() {
        let run = &state.servers[number];
        let settings = run.settings();
        let check = run.health.snapshot();
        let operational = match settings.operational {
            Operational::Stopped => 0,
            Operational::Running if settings.warming.is_some() => 1,
            Operational::Running => 2,
            Operational::Stopping => 3,
        };
        // `SRV_ADMF_*`
        let admin = [
            (settings.forced_maint, 0x01),
            (settings.inherited_maint, 0x02),
            // `SRV_ADMF_CMAINT`, which no command takes away.
            (server.settings.disabled && !server.file.is_empty(), 0x04),
            (settings.forced_drain, 0x08),
            (settings.inherited_drain, 0x10),
            (settings.resolve_maint, 0x20),
            (settings.renamed, 0x40),
        ]
        .into_iter()
        .filter(|&(set, _)| set)
        .fold(0, |all, (_, bit)| all | bit);
        // `CHK_ST_*`
        let check_state = [
            (check.in_progress, 0x01),
            (check.configured, 0x02),
            (check.enabled, 0x04),
            (check.paused, 0x08),
        ]
        .into_iter()
        .filter(|&(set, _)| set)
        .fold(0, |all, (_, bit)| all | bit);
        let agent = run.agent.snapshot();
        // Its `CHK_ST_AGENT` is among what is written.
        let agent_state = [
            (agent.in_progress, 0x01),
            (agent.configured, 0x02 | 0x10),
            (agent.enabled, 0x04),
        ]
        .into_iter()
        .filter(|&(set, _)| set)
        .fold(0, |all, (_, bit)| all | bit);
        let since = run.counters.lock().last_change;
        let configured = server.settings.check.address.as_ref().map(|a| &a.address);
        // The name of an `SRV` record is not the server's host name.
        let record = server
            .address
            .fqdn
            .as_deref()
            .filter(|n| n.starts_with(b"_"));
        let line = format!(
            "{} {} {} {} {} {operational} {admin} {} {} {} {} {} {} {check_state} {agent_state} \
             {} {} {} {} {} {} {} {} {} {}\n",
            proxy.uuid,
            String::from_utf8_lossy(&proxy.name),
            server.id,
            String::from_utf8_lossy(&server.name),
            dumped(Some(&settings.address)),
            settings.weight,
            server.settings.weight,
            epoch_seconds().saturating_sub(since),
            check.status.number(),
            check.result,
            check.health,
            u8::from(proxy.forced_uuid),
            u8::from(server.forced_id),
            shared
                .resolvers
                .hostname((at, number))
                .unwrap_or_else(|| server.address.fqdn.clone().filter(|_| record.is_none()))
                .map_or_else(
                    || "-".to_string(),
                    |n| String::from_utf8_lossy(&n).into_owned()
                ),
            settings.port,
            shared
                .resolvers
                .service((at, number))
                // C: finalize takes the record from a server without a
                // `resolvers` section, one added at run time keeps it.
                .or(record.filter(|_| run.is_dynamic()))
                .map_or("-".into(), String::from_utf8_lossy),
            run.use_ssl(),
            check.port,
            dumped(configured),
            dumped(
                agent
                    .address
                    .map(|ip| match ip {
                        IpAddr::V4(ip) => Address::V4(ip),
                        IpAddr::V6(ip) => Address::V6(ip),
                    })
                    .as_ref()
            ),
            agent.port,
        );
        out.extend_from_slice(line.as_bytes());
    }
}

/// The lines of `show servers conn` for the servers of one backend.
fn conn_lines(shared: &Shared, at: usize, out: &mut Vec<u8>) {
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    for (number, server) in proxy.servers.live() {
        let run = &state.servers[number];
        let settings = run.settings();
        let counts = run.idle.counts();
        let line = format!(
            "{}/{} {}/{} {} {} - {} {} {} {} {} {} {} {} {} {}",
            String::from_utf8_lossy(&proxy.name),
            String::from_utf8_lossy(&server.name),
            proxy.uuid,
            server.id,
            dumped(Some(&settings.address)),
            settings.port,
            server.settings.pool_purge_delay,
            state.balancer.load().served(number),
            counts.used,
            counts.max_used,
            counts.need,
            counts.private,
            counts.idle,
            counts.safe,
            server.settings.pool_max_conn,
            counts.shared(),
        );
        out.extend_from_slice(line.as_bytes());
        // A server which keeps no connections has no counts of them.
        if server.settings.pool_max_conn != 0 {
            for count in run.idle.idle_by_thread(shared.threads as usize) {
                out.extend_from_slice(format!(" {count}").as_bytes());
            }
        }
        out.push(b'\n');
    }
}

fn show_state(client: &mut Client, args: &Args<'_>) -> Answer {
    let header = STATE_HEADER.as_bytes().to_vec();
    show_servers(client, args, header, state_lines)
}

fn show_conn(client: &mut Client, args: &Args<'_>) -> Answer {
    let header = format!(
        "# bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est \
         idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[{}]\n",
        client.shared.threads
    );
    show_servers(client, args, header.into_bytes(), conn_lines)
}

/// `show servers state` and `conn`: the servers of the backend named, or of all.
fn show_servers(
    client: &Client,
    args: &Args<'_>,
    mut out: Vec<u8>,
    lines: fn(&Shared, usize, &mut Vec<u8>),
) -> Answer {
    let shared = &client.shared;
    let name = args.get(3);
    let only = if name.is_empty() {
        None
    } else {
        Some(find(shared, name, Caps::BE).ok_or_else(|| error("Can't find backend.\n"))?)
    };
    for (at, proxy) in shared.proxies.live() {
        if proxy.caps.contains(Caps::BE) && only.is_none_or(|only| only == at) {
            lines(shared, at, &mut out);
        }
    }
    Ok(Reply::Output(out))
}

fn disable_health(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    client.shared.states[at.proxy].servers[at.server]
        .health
        .lock()
        .enabled = false;
    Ok(Reply::Silent)
}

fn enable_health(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    let run = &client.shared.states[at.proxy].servers[at.server];
    let mut check = run.health.lock();
    if !check.configured {
        return Err(error(
            "Health check was not configured on this server, cannot enable.\n",
        ));
    }
    check.enabled = true;
    Ok(Reply::Silent)
}

fn disable_agent(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    client.shared.states[at.proxy].servers[at.server]
        .agent
        .lock()
        .enabled = false;
    Ok(Reply::Silent)
}

fn enable_agent(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    let mut agent = client.shared.states[at.proxy].servers[at.server]
        .agent
        .lock();
    if !agent.configured {
        return Err(error(
            "Agent was not configured on this server, cannot enable.\n",
        ));
    }
    agent.enabled = true;
    Ok(Reply::Silent)
}

const NO_AGENT: &str = "agent checks are not enabled on this server";

/// `srv_update_agent_addr_port`: where the agent checks of a server go. What
/// is wrong with either leaves both.
fn agent_target(client: &Client, at: Target, address: Option<&[u8]>, port: Option<&[u8]>) -> Reply {
    let warning = |message: String| Reply::Message(Severity::Warning, message.into());
    let run = &client.shared.states[at.proxy].servers[at.server];
    if !run.agent.lock().enabled {
        return warning(NO_AGENT.to_string());
    }
    let address = match address {
        Some(text) => match parse_ip(text, None, Some(&resolve)) {
            Some(ip) => Some(ip),
            None => {
                let shown = String::from_utf8_lossy(text);
                return warning(format!("invalid addr '{shown}'"));
            }
        },
        None => None,
    };
    let port = match port.map(new_port) {
        Some(Err(why)) => return warning(why.to_string()),
        Some(Ok(port)) => Some(port),
        None => None,
    };
    let mut agent = run.agent.lock();
    if let Some(address) = address {
        agent.address = Some(address);
    }
    if let Some(port) = port {
        agent.port = port;
    }
    Reply::Silent
}

/// The address a host name stands for, as `gethostbyname` would say it.
fn resolve(name: &[u8], family: Option<IpFamily>) -> Option<IpAddr> {
    let name = std::str::from_utf8(name).ok()?;
    let mut found = (name, 0).to_socket_addrs().ok()?.map(|a| a.ip());
    found.find(|ip| family != Some(IpFamily::V4) || ip.is_ipv4())
}

/// The port of `agent-port` and `check-port`.
fn new_port(text: &[u8]) -> Result<u16, &'static str> {
    let (value, used) = strtol(text, 10);
    if used != text.len() || text.is_empty() {
        return Err("provided port is not an integer");
    }
    u16::try_from(value).map_err(|_| "provided port is invalid")
}

fn enable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    change(&client.shared, (at.proxy, at.server), &READY);
    warn_of_equal_cookies(&client.shared, (at.proxy, at.server), false);
    Ok(Reply::Silent)
}

fn disable(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(2))?;
    change(&client.shared, (at.proxy, at.server), &MAINT);
    Ok(Reply::Silent)
}

fn set_maxconn(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let at = target(client, args.get(3))?;
    new_max_conn(&client.shared, (at.proxy, at.server), args.get(4)).map_err(error)?;
    Ok(Reply::Silent)
}

/// `server_parse_maxconn_change_request`
pub(crate) fn new_max_conn(
    shared: &Shared,
    (proxy, server): (usize, usize),
    text: &[u8],
) -> Result<(), &'static str> {
    if text.is_empty() {
        return Err("Require <maxconn>.\n");
    }
    let (value, used) = strtol(text, 10);
    if used == 0 {
        return Err("maxconn string empty or preceded by garbage\n");
    }
    if used != text.len() {
        return Err("Trailing garbage in maxconn string\n");
    }
    let state = &shared.states[proxy];
    let load = state.balancer.load();
    state.servers[server].change(|settings| settings.max_conn = value as u32);
    load.set_max_conn(server, value as u32);
    // More may be waiting than the server could take.
    queue::dequeue(state, &mut state.queues.lock(), server);
    Ok(())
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
/// what changed, `by` whom. With `later` it changes once the caller has let go of the thread, as C does it
/// by an event.
pub(crate) fn update_address(
    shared: &Arc<Shared>,
    server: (usize, usize),
    address: &[u8],
    port: Option<&[u8]>,
    by: &str,
    later: bool,
) -> Vec<u8> {
    let run = &shared.states[server.0].servers[server.1];
    let before = run.settings();
    if !matches!(before.address, Address::V4(_) | Address::V6(_)) {
        return b"Update for the current server address family is only supported through \
                 configuration file."
            .to_vec();
    }
    let Some(ip) = parse_ip(address, None, None) else {
        return [b"Invalid addr '", address, b"'"].concat();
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
    let target = resolvers::Target {
        address: Some(ip),
        port: new_port,
        mapped: map,
    };
    let Some(changes) = resolvers::differences(shared, server, target) else {
        return b"nothing changed".to_vec();
    };
    if later {
        let shared = shared.clone();
        tokio::task::spawn_local(async move {
            resolvers::change_address(&shared, server, target, false);
            warn_of_equal_cookies(&shared, server, true);
        });
    } else {
        resolvers::change_address(shared, server, target, false);
        warn_of_equal_cookies(shared, server, true);
    }
    format!("{changes} by '{by}'").into_bytes()
}

/// `srv_update_check_addr_port`: where the checks of a server go.
fn check_target(client: &Client, at: Target, address: Option<&[u8]>, port: Option<&[u8]>) -> Reply {
    let warning = |message: String| Reply::Message(Severity::Warning, message.into());
    let run = &client.shared.states[at.proxy].servers[at.server];
    if !run.health.lock().enabled {
        return warning("health checks are not enabled on this server".to_string());
    }
    // C parses the address with no kind of address allowed, so that every
    // one of them is refused.
    if let Some(text) = address {
        let shown = String::from_utf8_lossy(text);
        return warning(format!("invalid addr '{shown}'"));
    }
    let new_port = match port.map(new_port) {
        Some(Err(why)) => return warning(why.to_string()),
        Some(Ok(port)) => Some(port),
        None => None,
    };
    let mut check = run.health.lock();
    if let Some(port) = new_port {
        check.port = port;
    }
    Reply::Silent
}

const SET_SERVER: &str = "usage: set server <backend>/<server> addr | agent | agent-addr | \
     agent-port | agent-send | check-addr | check-port | fqdn | health | name | ssl | state | \
     weight\n";

/// `set server ... ssl on|off`, for a server which has the settings of TLS.
fn set_ssl(client: &Client, at: Target, value: &[u8]) -> Answer {
    let shared = &client.shared;
    let server = &shared.proxies[at.proxy].servers[at.server];
    let run = &shared.states[at.proxy].servers[at.server];
    if run.is_dynamic() {
        return Err(error(
            "'set server <srv> ssl' not supported on dynamic servers\n",
        ));
    }
    let ssl = &server.settings.ssl;
    if ssl.enabled != 1 && server.settings.check.use_ssl != 1 && !ssl.inherited {
        return Err(error(
            "'set server <srv> ssl' cannot be set.  default-server should define ssl \
             settings\n",
        ));
    }
    match value {
        b"on" => run.set_use_ssl(true),
        b"off" => run.set_use_ssl(false),
        _ => return Err(error("'set server <srv> ssl' expects 'on' or 'off'.\n")),
    }
    Ok(Reply::Message(
        Severity::Notice,
        "server ssl setting updated.\n".into(),
    ))
}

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
            change(&client.shared, (at.proxy, at.server), &changes);
        }
        b"health" => {
            let proxy = &client.shared.proxies[at.proxy];
            if proxy.servers[at.server].tracked.is_some() {
                return Err(error("cannot change health on a tracking server.\n"));
            }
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
            change(&client.shared, (at.proxy, at.server), &[Change::Health(to)]);
        }
        b"agent" | b"agent-send" => {
            let run = &client.shared.states[at.proxy].servers[at.server];
            if !run.agent.lock().enabled {
                return Err(error("agent checks are not enabled on this server.\n"));
            }
            if args.get(3) == b"agent-send" {
                run.agent.lock().send = Some(value.to_vec());
            } else {
                let up = match value {
                    b"up" => true,
                    b"down" => false,
                    _ => {
                        return Err(error("'set server <srv> agent' expects 'up' or 'down'.\n"));
                    }
                };
                let server = (at.proxy, at.server);
                checks::force_agent(&client.shared, server, up, b", changed from CLI");
            }
        }
        b"agent-addr" => {
            needs("set server <b>/<s> agent-addr requires an address and optionally a port.\n")?;
            let port = (args.get(5) == b"port").then(|| args.get(6));
            return Ok(agent_target(client, at, Some(value), port));
        }
        b"agent-port" => {
            needs("set server <b>/<s> agent-port requires a port.\n")?;
            return Ok(agent_target(client, at, None, Some(value)));
        }
        b"check-addr" => {
            needs("set server <b>/<s> check-addr requires an address and optionally a port.\n")?;
            let port = (args.get(5) == b"port").then(|| args.get(6));
            return Ok(check_target(client, at, Some(value), port));
        }
        b"check-port" => {
            needs("set server <b>/<s> check-port requires a port.\n")?;
            return Ok(check_target(client, at, None, Some(value)));
        }
        b"addr" => {
            needs("set server <b>/<s> addr requires an address and optionally a port.\n")?;
            let port = (args.get(5) == b"port").then(|| args.get(6));
            let message = update_address(
                &client.shared,
                (at.proxy, at.server),
                value,
                port,
                "stats socket command",
                false,
            );
            return Ok(Reply::Message(Severity::Warning, message));
        }
        b"fqdn" => {
            needs("set server <b>/<s> fqdn requires a FQDN.\n")?;
            let server = (at.proxy, at.server);
            return match resolvers::set_fqdn(&client.shared, server, value) {
                Ok(message) => Ok(Reply::Message(Severity::Warning, message.into())),
                Err(resolvers::Refused::NoResolution) => Err(error(
                    "set server <b>/<s> fqdn failed because no resolution is configured.\n",
                )),
                Err(resolvers::Refused::Service) => Err(error(
                    "set server <b>/<s> fqdn failed because SRV resolution is configured.\n",
                )),
            };
        }
        b"ssl" => return set_ssl(client, at, value),
        b"name" => {
            needs("set server <b>/<s> name requires a new name.\n")?;
            dynamic::rename(&client.shared, (at.proxy, at.server), value).map_err(error)?;
            return Ok(Reply::Message(
                Severity::Notice,
                "Server name updated.\n".into(),
            ));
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
