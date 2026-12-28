//! `server`, `default-server` and `server-template` lines.
//! C: server.c: parse_server(), srv_init_addr()

mod change;
mod check;
mod dynamic;
mod name;
mod network;
mod options;
mod settings;
mod ssl;
mod target;
#[cfg(test)]
mod tests;
mod validate;

pub(crate) use options::listed as listed_options;
use std::collections::HashMap;
use std::net::IpAddr;

pub use change::{
    NewAddress, STATIC_WEIGHTS, address_changes, address_request, max_conn_request, weight_request,
};
pub use name::Name;

use crate::proxy::checks::{AgentCheck, Protocol, RulesetId, ServerCheck};
use crate::proxy::persistence::Reuse;

use hap_core::addr::valid_hostname;
use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, SockType, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::number::atol;
use hap_core::slots::Slots;
use hap_core::text::{invalid_name_char, invalid_prefix_char};
use hap_sample::expr::{ArgContext, Expr, ParseEnv};
use hap_sample::logformat;
use hap_sample::place::{source_names, val};

use super::keywords::{Failure, Line, Outcome, Table};
use super::sample::with_env;
use super::{Caps, Mode, Proxies, Proxy};
use crate::diag::Diagnostics;
use crate::global::{ParserEnv, System};
use hap_core::msg;
pub(super) use network::{header_source, source_address};
use options::{EXTRA, OPTIONS};
pub use settings::*;
use target::{Prefix, Problem, Target};
pub(super) use validate::{
    HTTP_CLIENT, check_http_clients, check_modes, check_muxes, check_servers, post_check,
};
pub(crate) use validate::{ca_loads, load_http_client_ca, prepare_peer_tls};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[
    ("default-server", default_server),
    ("server", server),
    ("server-template", server_template),
];

/// A `server` line, or one server of a `server-template` line.
#[derive(Debug, Clone)]
pub struct Server {
    pub name: Name,
    /// The number within its backend (`puid`).
    pub id: u32,
    /// `id` gave it.
    pub forced_id: bool,
    pub file: Vec<u8>,
    pub line: u32,
    /// `address` and `port` as parsed; a host name is in `fqdn`.
    pub address: ParsedAddr,
    /// The port of the client's connection, plus `address.port`, is used.
    pub map_ports: bool,
    pub settings: ServerSettings,
    /// What the host name of the address resolved to.
    pub resolved: Option<IpAddr>,
    /// Its host name did not resolve, which `-dr` or `init-addr` lets pass.
    pub unresolved: bool,
    /// `sni`
    pub sni: Option<Expr>,
    /// `pool-conn-name`, or `sni` in its place.
    pub pool_conn_name: Option<Expr>,
    /// The proxy and server that `track` names.
    pub tracked: Option<(usize, usize)>,
    /// An argument names it (`SRV_F_NAME_REFD`).
    pub name_referred: bool,
    /// The ruleset of the `healthcheck` section it names.
    pub(crate) healthcheck: Option<RulesetId>,
    /// The health check, if the server has one.
    pub check: Option<Box<ServerCheck>>,
    pub agent: Option<Box<AgentCheck>>,
    /// The prefix, for the first server of a `server-template` line.
    pub template: Option<Vec<u8>>,
    /// What a server state file makes of it.
    pub loaded: Option<Box<crate::global::state::Loaded>>,
    /// What a script has made of it while the configuration was read.
    pub scripted: Scripted,
}

/// The state a script has put a server into while it was loaded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scripted {
    /// `set_drain`
    pub drain: bool,
    /// The last of `check_force_*`.
    pub forced: Option<Forced>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forced {
    Up,
    NoLb,
    Down,
}

/// A named `default-server`.
#[derive(Debug, Clone)]
pub(super) struct NamedDefaults {
    pub name: Vec<u8>,
    pub line: u32,
    pub settings: ServerSettings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Server,
    Default,
    Template,
    /// `add server`: a server added at run time.
    Dynamic,
}

/// `server <name> <address>[:<port>] [option ...]`
pub(super) fn server(line: &mut Line) -> Outcome {
    parse(line, Kind::Server, &mut PeerLine::default())
}

/// `default-server [name <name>] [option ...]`
pub(super) fn default_server(line: &mut Line) -> Outcome {
    parse(line, Kind::Default, &mut PeerLine::default())
}

/// `server-template <prefix> <count | low-high> <address>[:<port>] [option ...]`
pub(super) fn server_template(line: &mut Line) -> Outcome {
    parse(line, Kind::Template, &mut PeerLine::default())
}

/// Says what is wrong with the line and ends it.
fn reject(line: &mut Line, prefix: &mut Prefix, message: &[u8]) -> Failure {
    prefix.alert(line.context.diag, message);
    Failure::Reported
}

/// The line being made into a server or into defaults.
struct Parsed {
    /// `newsrv->id`
    name: Option<Vec<u8>>,
    settings: ServerSettings,
    address: Option<ParsedAddr>,
    map_ports: bool,
    id: u32,
    /// The range of a template.
    range: (i64, i64),
}

/// How a line of a `peers` section is read (`SRV_PARSE_IN_PEER_SECTION`).
#[derive(Default)]
struct PeerLine {
    /// The local peer's `server` line has no address (`SRV_PARSE_PARSE_ADDR`).
    no_address: bool,
    /// The reference has made a server of the line, whatever came after.
    added: bool,
    /// What the server had got by the time the line failed.
    settings: Option<Box<ServerSettings>>,
}

/// What a `peer` or `server` line of a `peers` section made.
pub(crate) struct PeerServer {
    /// The reference has a server for the line, even a broken one.
    pub added: bool,
    /// The server, or what it had got when the line failed.
    pub settings: Option<Box<ServerSettings>>,
}

/// A `peer` or `server` line of a `peers` section. A server that could be
/// made is the last of `line.proxy`.
pub(crate) fn peer_server(line: &mut Line, parse_address: bool) -> (Outcome, PeerServer) {
    let mut peer = PeerLine {
        no_address: !parse_address,
        ..PeerLine::default()
    };
    let before = line.proxy.servers.len();
    let outcome = parse(line, Kind::Server, &mut peer);
    let made = line.proxy.servers.get(before);
    let settings = made
        .map(|s| Box::new(s.settings.clone()))
        .or(peer.settings.take());
    (
        outcome,
        PeerServer {
            added: peer.added,
            settings,
        },
    )
}

fn parse(line: &mut Line, kind: Kind, peer: &mut PeerLine) -> Outcome {
    let statement = line.statement;
    let keyword = statement.arg(0);
    let file = line.context.file.to_vec();
    let at = match kind {
        Kind::Dynamic => Vec::new(),
        _ => msg!("[{}:{}] : ", file, line.context.line),
    };
    let mut prefix = Prefix::new(at.clone());

    if kind != Kind::Default && line.proxy.caps.contains(Caps::DEF) {
        let message = [b"'", keyword, b"' not allowed in 'defaults' section."].concat();
        return Err(reject(line, &mut prefix, &message));
    }
    if !line.proxy.caps.contains(Caps::BE) {
        let message = [
            &b"parsing "[..],
            msg!("[{}:{}]", file, line.context.line).as_slice(),
            b" : '",
            keyword,
            b"' not allowed because ",
            line.proxy.type_name().as_bytes(),
            b" '",
            &line.proxy.name,
            b"' has no backend capability.",
        ]
        .concat();
        return Err(reject(line, &mut prefix, &message));
    }

    let mut parsed = Parsed {
        name: None,
        // Servers added at run time do not take after the `default-server`.
        settings: match kind {
            Kind::Dynamic => ServerSettings::default(),
            _ => line.proxy.server_defaults.inherit(),
        },
        address: None,
        map_ports: false,
        id: 0,
        range: (0, 0),
    };
    // Where a named `default-server` keeps its settings.
    let mut named = None;
    let mut next = 1;
    if kind != Kind::Default {
        // The settings are the proxy's `default-server`'s.
        parsed.settings.ssl.inherited |= parsed.settings.ssl.enabled == 1;
        next = address_part(line, kind, &mut prefix, &at, &mut parsed, peer)?;
    } else if statement.arg(1) == b"name" {
        if line.proxy.mode == Mode::Peers {
            let message = b"named default-server are not supported in a peers section.";
            return Err(reject(line, &mut prefix, message));
        }
        let name = statement.arg(2);
        if name.is_empty() {
            let message = b"default-server name: missing value.";
            return Err(reject(line, &mut prefix, message));
        }
        next = 3;
        named = Some(match find_named(line.proxy, name) {
            Some(at) => at,
            None => {
                if let Some(other) = line.proxy.servers.iter().find(|s| s.name == name) {
                    let message = [
                        b"default-server name '",
                        name,
                        format!("' conflicts with server defined at line {}.", other.line)
                            .as_bytes(),
                    ]
                    .concat();
                    // Reported, the line is dropped and nothing fails:
                    // the keyword only passes fatal errors on.
                    prefix.alert(line.context.diag, &message);
                    return Ok(());
                }
                line.proxy.named_defaults.push(NamedDefaults {
                    name: name.to_vec(),
                    line: line.context.line,
                    settings: ServerSettings::default(),
                });
                line.proxy.named_defaults.len() - 1
            }
        });
        parsed.name = Some(name.to_vec());
    }
    if let Some(at) = named {
        parsed.settings = line.proxy.named_defaults[at].settings.clone();
    } else if kind == Kind::Default {
        parsed.settings = line.proxy.server_defaults.clone();
    }
    next = from(line, kind, &mut prefix, named, next, &mut parsed)?;

    if kind != Kind::Default {
        // Nothing, unless `from` copied settings (`srv_settings_cpy`).
        let settings = &mut parsed.settings;
        settings.added_health = 0;
        settings.starts_down = false;
        if settings.starts_at_rise && !settings.disabled {
            settings.added_health = settings.check.rise;
            settings.init_added_health();
        }
    }
    let outcome = apply_options(line, kind, &mut prefix, next, &mut parsed, peer.no_address);
    if outcome.is_err() && peer.added {
        peer.settings = Some(Box::new(parsed.settings.clone()));
    }
    match kind {
        Kind::Default => {
            // Defaults keep what was applied, whatever came after it.
            if outcome.is_ok() {
                weight_diagnostic(line, &mut prefix, parsed.settings.weight);
            }
            // The copies of it start healthy (`srv_settings_cpy`).
            parsed.settings.starts_at_rise = true;
            parsed.settings.resolve.written = true;
            match named {
                Some(at) => line.proxy.named_defaults[at].settings = parsed.settings,
                None => {
                    line.proxy.unnamed_defaults = true;
                    line.proxy.server_defaults = parsed.settings;
                }
            }
            outcome
        }
        _ => {
            outcome?;
            let settings = peer.added.then(|| Box::new(parsed.settings.clone()));
            let added = add_servers(line, kind, &mut prefix, parsed);
            if added.is_err() {
                peer.settings = settings;
            }
            added
        }
    }
}

fn find_named(proxy: &Proxy, name: &[u8]) -> Option<usize> {
    proxy.named_defaults.iter().position(|d| d.name == name)
}

/// The first server of each name, of those looked at so far. A section may
/// have thousands of servers, and each asks for its name.
#[derive(Debug, Default, Clone)]
pub(super) struct NameIndex {
    seen: usize,
    first: HashMap<Vec<u8>, usize>,
}

impl NameIndex {
    /// The server called `name`.
    fn find(&mut self, servers: &Slots<Server>, name: &[u8]) -> Option<usize> {
        for at in self.seen..servers.len() {
            let server = &servers[at];
            self.first.entry(server.name.to_vec()).or_insert(at);
        }
        self.seen = servers.len();
        self.first.get(name).copied()
    }
}

/// The line of the server or named `default-server` called `name`
/// (`server_find_by_name2()`).
fn defined_at(proxy: &mut Proxy, name: &[u8]) -> Option<u32> {
    let server = proxy.server_names.find(&proxy.servers, name);
    server
        .map(|at| proxy.servers[at].line)
        .or_else(|| find_named(proxy, name).map(|at| proxy.named_defaults[at].line))
}

fn already_defined(name: &[u8], line: u32) -> Vec<u8> {
    let tail = format!("' was already defined at line {line}, please use a distinct name.");
    [b"another server named '", name, tail.as_bytes()].concat()
}

/// The name, the range of a template and the address. Returns where the
/// options start.
fn address_part(
    line: &mut Line,
    kind: Kind,
    prefix: &mut Prefix,
    at: &[u8],
    parsed: &mut Parsed,
    peer: &mut PeerLine,
) -> Result<usize, Failure> {
    let statement = line.statement;
    let keyword = statement.arg(0);
    let in_peers = line.proxy.mode == Mode::Peers;
    let template = kind == Kind::Template;
    let name = statement.arg(1);
    if !peer.no_address && statement.arg(if template { 3 } else { 2 }).is_empty() {
        let expects: &[u8] = if template {
            b"' expects <prefix> <nb | range> <addr>[:<port>] as arguments."
        } else {
            b"' expects <name> and <addr>[:<port>] as arguments."
        };
        let message = [b"'", keyword, expects].concat();
        return Err(reject(line, prefix, &message));
    }
    let bad = if template {
        invalid_prefix_char(name)
    } else {
        invalid_name_char(name)
    };
    if let Some(bad) = bad.filter(|_| !peer.no_address) {
        let what: &[u8] = if template { b" prefix '" } else { b" name '" };
        let message = [
            b"character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in ",
            keyword,
            what,
            name,
            b"'.",
        ]
        .concat();
        return Err(reject(line, prefix, &message));
    }
    let label = [
        at,
        &b"'"[..],
        // The object is named, whatever the keyword of the line.
        if template {
            b"server-template"
        } else {
            b"server"
        },
        b" ",
        &line.proxy.name,
        b"/",
        name,
        b"' : ",
    ]
    .concat();
    let mut address_at = 2;
    if template {
        let range = statement.arg(2);
        let Some(range) = template_range(range) else {
            let message = [b"Wrong ", keyword, b" number or range arg '", range, b"'."].concat();
            return Err(reject(line, prefix, &message));
        };
        parsed.range = range;
        address_at = 3;
    }
    *prefix = Prefix::new(label);
    peer.added = in_peers;
    if !template {
        parsed.name = Some(name.to_vec());
        if let Some(other) = defined_at(line.proxy, name) {
            let message = already_defined(name, other);
            return Err(reject(line, prefix, &message));
        }
    }

    if peer.no_address {
        parsed.address = Some(no_address());
        return Ok(address_at);
    }

    let address = statement.arg(address_at);
    // The servers of rings and peers are looked up at once
    // (`SRV_PARSE_INITIAL_RESOLVE`).
    let resolve = if line.proxy.caps.contains(Caps::INT) || in_peers {
        AddrOpts::RESOLVE
    } else {
        AddrOpts::empty()
    };
    let result = {
        let context = &*line.context;
        let port = if in_peers {
            AddrOpts::PORT_MAND
        } else {
            AddrOpts::PORT_OFS
        };
        let request = AddrRequest {
            opts: resolve
                | AddrOpts::PORT_OK
                | port
                | AddrOpts::STREAM
                | AddrOpts::DGRAM
                | AddrOpts::XPRT,
            want_fqdn: true,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        parse_address(address, &request, &env)
    };
    let address = match result {
        Ok(address) => address,
        Err(message) => return Err(reject(line, prefix, &message)),
    };
    if is_quic(&address) && !line.context.global.experimental_allowed {
        let shown = parsed.name.as_deref().unwrap_or(b"(null)");
        let message = [
            b"QUIC is experimental for server '",
            shown,
            b"', must be allowed via a global 'expose-experimental-directives'",
        ]
        .concat();
        return Err(reject(line, prefix, &message));
    }
    line.context.global.experimental_used |= address.used_experimental;
    parsed.map_ports =
        (address.port_low == 0 || address.port_high == 0) && address.address != Address::Rhttp;
    if address.address == Address::Rhttp {
        parsed.settings.check.reuse_pool = true;
    }
    if let Some(host) = &address.fqdn
        && !is_domain_name(host)
    {
        let object: &[u8] = if template {
            b"server-template"
        } else {
            b"server"
        };
        // A name of an SRV record has its own complaint
        // (`new_resolv_srvrq()`), which is said also where the server is
        // only skipped.
        let srvrq = host.starts_with(b"_").then(|| {
            [
                line.proxy.caps.type_name().as_bytes(),
                b" '",
                &line.proxy.name,
                if template {
                    b"', server template '"
                } else {
                    b"', server '"
                },
                statement.arg(1),
                b"': failed to parse FQDN '",
                host,
                b"'.",
            ]
            .concat()
        });
        if !line.context.global.unresolvable_server_warns {
            let message = srvrq.unwrap_or_else(|| {
                let shown = parsed.name.as_deref().unwrap_or(b"(null)");
                [
                    b"Can't create DNS resolution for server '",
                    shown,
                    b"' ('",
                    host,
                    b"'). If you have no control over the server's syntax and wish to start \
                      regardless of this error, please consider setting 'unresolvable-server-fqdn' \
                      to 'warn'.",
                ]
                .concat()
            });
            return Err(reject(line, prefix, &message));
        }
        if let Some(message) = srvrq {
            prefix.alert(line.context.diag, &message);
        }
        let message = [
            object,
            b" ",
            &line.proxy.name,
            b"/",
            statement.arg(if template { 2 } else { 1 }),
            b": invalid FQDN <",
            host,
            b">, skipping.",
        ]
        .concat();
        prefix.warning(line.context.diag, &message);
    } else {
        parsed.address = Some(address);
    }
    Ok(address_at + 1)
}

/// Datagrams carrying a stream are QUIC (`srv_is_quic()`).
pub(super) fn is_quic(address: &ParsedAddr) -> bool {
    address.sock_type == SockType::Dgram && address.transport == SockType::Stream
}

/// Whether a list of protocols, as TLS has it, names HTTP/0.9 over QUIC and not
/// HTTP/3.
fn only_hq_interop(mut alpn: Option<&[u8]>) -> bool {
    let mut names = Vec::new();
    while let Some((&length, rest)) = alpn.and_then(<[u8]>::split_first) {
        let Some((name, rest)) = rest.split_at_checked(length.into()) else {
            break;
        };
        names.push(name);
        alpn = Some(rest);
    }
    names.contains(&&b"hq-interop"[..]) && !names.contains(&&b"h3"[..])
}

/// The address of a local peer whose `server` line names none.
fn no_address() -> ParsedAddr {
    ParsedAddr {
        address: Address::Unresolved(None),
        port: 0,
        port_low: 0,
        port_high: 0,
        fd: None,
        fqdn: None,
        sock_type: SockType::Stream,
        transport: SockType::Stream,
        explicit_type: false,
        alt: false,
        protocol: None,
        used_experimental: false,
    }
}

/// `resolv_str_to_dn_label()`: labels of up to 63 characters, none empty.
fn is_domain_name(host: &[u8]) -> bool {
    let host = host.strip_suffix(b".").unwrap_or(host);
    host.split(|&c| c == b'.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

/// `<count>` or `<low>-<high>` (`_srv_parse_tmpl_range()`).
fn template_range(text: &[u8]) -> Option<(i64, i64)> {
    let number = |t: &[u8]| i64::from(atol(t) as i32);
    let (low, high) = match text.iter().position(|&c| c == b'-') {
        Some(dash) => (number(&text[..dash]), number(&text[dash + 1..])),
        None => (1, number(text)),
    };
    (low >= 0 && high >= low).then_some((low, high))
}

/// The optional `from` in front of the options: which settings the line
/// starts with (`_srv_parse_from()`). `parsed.settings` holds what it starts
/// with without one.
fn from(
    line: &mut Line,
    kind: Kind,
    prefix: &mut Prefix,
    named: Option<usize>,
    at: usize,
    parsed: &mut Parsed,
) -> Result<usize, Failure> {
    let statement = line.statement;
    if statement.arg(at) != b"from" {
        return Ok(at);
    }
    let value = statement.arg(at + 1);
    // Whether the source is the unnamed `default-server` of this proxy.
    let mut own_defaults = false;
    // `None` for `from none`.
    let (settings, map_ports) = if line.proxy.mode == Mode::Peers {
        return Err(reject(
            line,
            prefix,
            b"'from' not supported in a peers section.",
        ));
    } else if value.is_empty() {
        return Err(reject(line, prefix, b"from: missing value."));
    } else if value == b"none" {
        (None, false)
    } else if let Some(backend) = value.strip_prefix(b"be:") {
        // The inner `None`: there is no unnamed `default-server` to take,
        // which is what `from none` does.
        let found = if backend.is_empty() || is_current(line.proxy, backend) {
            own_defaults = true;
            Some(unnamed_of(line.proxy))
        } else {
            line.context.proxies.server_defaults_of(backend)
        };
        let Some(found) = found else {
            let message = [
                b"from: unknown backend or defaults instance '",
                backend,
                b"'.",
            ]
            .concat();
            return Err(reject(line, prefix, &message));
        };
        (found.map(ServerSettings::inherit), false)
    } else if let Some(server) = value.strip_prefix(b"srv:") {
        match find_server(line, server) {
            Ok((mut found, map_ports)) => {
                found.starts_at_rise = true;
                (Some(found), map_ports)
            }
            Err(why) => {
                let message = [b"from: ", &why[..], b"."].concat();
                return Err(reject(line, prefix, &message));
            }
        }
    } else {
        let message = [b"invalid '", value, b"' value for 'from' keyword."].concat();
        return Err(reject(line, prefix, &message));
    };
    if statement.arg(at + 2) == b"from" {
        let message = b"'from' keyword can only be specified once.";
        return Err(reject(line, prefix, message));
    }
    // An unnamed `default-server` taking from itself changes nothing.
    if !(own_defaults && kind == Kind::Default && named.is_none()) {
        match settings {
            None if kind == Kind::Default => parsed.settings.reinit(),
            None => parsed.settings = ServerSettings::default(),
            Some(mut settings) => {
                settings.ssl.inherited |= own_defaults && settings.ssl.enabled == 1;
                parsed.map_ports |= map_ports;
                if kind == Kind::Default {
                    parsed.settings.copy_from(&settings);
                } else {
                    parsed.settings = settings;
                }
            }
        }
    }
    Ok(at + 2)
}

fn unnamed_of(proxy: &Proxy) -> Option<&ServerSettings> {
    proxy.unnamed_defaults.then_some(&proxy.server_defaults)
}

/// Whether `name` is the backend being read.
fn is_current(proxy: &Proxy, name: &[u8]) -> bool {
    proxy.name == name && proxy.caps.contains(Caps::BE) && !proxy.caps.contains(Caps::DEF)
}

/// `[<backend>/]<server>` (`lookup_srv_be_arg()`).
fn find_server(line: &Line, text: &[u8]) -> Result<(ServerSettings, bool), Vec<u8>> {
    let (backend, name) = match text.iter().position(|&c| c == b'/') {
        Some(slash) => (Some(&text[..slash]), &text[slash + 1..]),
        None => (None, text),
    };
    let proxy: &Proxy = match backend {
        Some(backend) if !is_current(line.proxy, backend) => {
            let found = line.context.proxies.named(backend);
            found.ok_or_else(|| [b"unknown backend or defaults '", backend, b"'"].concat())?
        }
        _ => line.proxy,
    };
    if name.is_empty() {
        return Err(b"require <backend>/<server>".to_vec());
    }
    if let Some(server) = proxy.servers.iter().find(|s| s.name == name) {
        return Ok((server.settings.inherit(), server.map_ports));
    }
    if let Some(at) = find_named(proxy, name) {
        return Ok((proxy.named_defaults[at].settings.inherit(), false));
    }
    Err([
        b"unknown server '",
        name,
        b"' in backend '",
        &proxy.name,
        b"'",
    ]
    .concat())
}

/// Everything after the address: the options of all kinds of line.
fn apply_options(
    line: &mut Line,
    kind: Kind,
    prefix: &mut Prefix,
    mut next: usize,
    parsed: &mut Parsed,
    no_address: bool,
) -> Outcome {
    let statement = line.statement;
    let is_default = kind == Kind::Default;
    let inet = parsed
        .address
        .as_ref()
        .is_some_and(|a| a.address.ip().is_some());
    while !statement.arg(next).is_empty() {
        let word = statement.arg(next);
        let Some(keyword) = options::find(word) else {
            let known = OPTIONS
                .iter()
                .map(|k| k.name)
                .chain(EXTRA.iter().copied())
                .map(str::as_bytes);
            let mut message = [b"unknown keyword '", word, b"'"].concat();
            match best_match(word, known) {
                Some(best) => message.extend([b"; did you mean '", best, b"' maybe ?"].concat()),
                None => message.push(b'.'),
            }
            // Said wherever no address is read (`SRV_PARSE_PARSE_ADDR`).
            if is_default || no_address {
                message.extend_from_slice(b" Hint: no address was expected for this server.");
            }
            return Err(reject(line, prefix, &message));
        };
        if is_default && !keyword.default_server {
            // Reported, and the line goes on as if nothing had happened.
            let message = [
                b"'",
                word,
                b"' option is not accepted in default-server sections",
            ];
            prefix.alert(line.context.diag, &message.concat());
            parsed.settings.modified = true;
            next += 1 + keyword.values;
            continue;
        }
        if kind == Kind::Dynamic && dynamic::refuses(word) {
            let message = [b"'", word, b"' option is not accepted for dynamic server"];
            return Err(reject(line, prefix, &message.concat()));
        }
        if !keyword.served {
            let kind: &[u8] = if is_default {
                b"default-server "
            } else {
                b"server "
            };
            let shown = [kind, keyword.name.as_bytes()].concat();
            line.context.not_served(&shown);
        }
        let mut target = Target {
            context: &mut *line.context,
            proxy: &mut *line.proxy,
            statement,
            at: next,
            used: 0,
            settings: &mut parsed.settings,
            name: parsed.name.as_deref(),
            id: &mut parsed.id,
            inet,
            added: kind == Kind::Dynamic,
            prefix: &mut *prefix,
        };
        let result = (keyword.apply)(&mut target);
        let used = target.used.max(keyword.values);
        let succeeded = result.is_ok();
        match result {
            Ok(()) => {}
            Err(Problem::Warning(mut message)) => {
                message.push(b'.');
                prefix.warning(line.context.diag, &message);
            }
            Err(Problem::Alert(mut message)) => {
                message.push(b'.');
                prefix.alert(line.context.diag, &message);
            }
            Err(Problem::Fatal(mut message)) => {
                message.push(b'.');
                return Err(reject(line, prefix, &message));
            }
            Err(Problem::Unexplained(token)) => {
                let message = [b"error encountered while processing '", &token[..], b"'."].concat();
                return Err(reject(line, prefix, &message));
            }
        }
        parsed.settings.modified = true;
        // `add server` stops at whatever is not a success.
        if kind == Kind::Dynamic && !succeeded {
            return Err(Failure::Reported);
        }
        next += 1 + used;
    }
    Ok(())
}

/// Parses `text` as an expression that is evaluated for each connection to the
/// server (`parse_srv_expr()`).
fn server_expression(line: &mut Line, text: &[u8]) -> Result<Expr, Vec<u8>> {
    let parsed = with_env(line.context, line.proxy, ArgContext::Srv, |env| {
        Expr::parse(&[text], &mut 0, env)
    })?;
    if parsed.fetch.places() & val::BE_SRV_CON == 0 {
        return Err(msg!(
            "fetch method '{}' extracts information from '{}', none of which is available here.",
            text,
            source_names(parsed.fetch.use_bits)
        ));
    }
    Ok(parsed)
}

/// The expressions of `sni` and `pool-conn-name` (`server_parse_exprs()`).
fn expressions(
    line: &mut Line,
    settings: &ServerSettings,
) -> Result<(Option<Expr>, Option<Expr>), Vec<u8>> {
    let sni_text = settings.ssl.sni.as_deref();
    let pool = settings.pool_conn_name.as_deref();
    let pool = pool.or(sni_text.filter(|_| settings.ssl.enabled == 1));
    let sni = sni_text.map(|t| server_expression(line, t)).transpose()?;
    let pool = pool.map(|t| server_expression(line, t)).transpose()?;
    Ok((sni, pool))
}

/// Gives the servers with TLS of a proxy in `mode http` without `sni` the
/// name the client's `Host` header asks for (`srv_configure_auto_sni`).
pub(super) fn auto_sni(servers: &mut Slots<Server>, env: &mut ParseEnv) {
    for server in servers {
        let ssl = &server.settings.ssl;
        if ssl.enabled != 1 || server.sni.is_some() || ssl.no_auto_sni {
            continue;
        }
        let text: &[u8] = b"req.hdr(host),field(1,:)";
        // Nothing can be wrong with it.
        let Ok(expr) = Expr::parse(&[text], &mut 0, env) else {
            continue;
        };
        server.pool_conn_name.get_or_insert_with(|| expr.clone());
        server.sni = Some(expr);
    }
}

/// What `_srv_parse_finalize()` says about the protocols chosen, and what a
/// server over QUIC gets without asking.
fn check_protocols(
    line: &mut Line,
    prefix: &mut Prefix,
    settings: &mut ServerSettings,
    quic: bool,
) -> Outcome {
    if quic {
        // `no-ssl` is left as it is.
        if settings.ssl.enabled == 0 {
            settings.ssl.enabled = 1;
            prefix.warning(
                line.context.diag,
                b"QUIC protocol detected, enabling ssl. Use 'ssl' to shut this warning.",
            );
        }
        settings.ssl.alpn.get_or_insert_with(|| b"\x02h3".to_vec());
    }
    let ssl = &settings.ssl;
    let alpn = ssl.alpn.as_deref().unwrap_or_default();
    let http3 = alpn.windows(3).any(|w| w == b"\x02h3");
    if !quic && line.proxy.mode == Mode::Http && settings.mux.is_none() && http3 {
        if !line.context.global.experimental_allowed {
            let message = b"HTTP/3 on TCP listed via ALPN requires the QMUX protocol which is \
                            experimental, must be allowed via a global \
                            'expose-experimental-directives'.";
            return Err(reject(line, prefix, message));
        }
        line.context.global.experimental_used = true;
    }
    if ssl.enabled != 0 && ssl.post_handshake_auth {
        let wrong = if ssl.alpn.is_some() && alpn != b"\x08http/1.1" {
            "alpn"
        } else if settings.mux.is_some_and(|m| m.name != "h1") {
            "proto"
        } else {
            return Ok(());
        };
        let message = format!(
            "Post Handshake Authentication can only be used with 'http/1.1' protocol (wrong \
             '{wrong}' value)."
        );
        prefix.warning(line.context.diag, message.as_bytes());
    }
    Ok(())
}

fn weight_diagnostic(line: &mut Line, prefix: &mut Prefix, weight: u16) {
    // Only proxies that balance, which a `defaults` section or an internal
    // one does not (`PR_CAP_LB`).
    let balances =
        !line.proxy.caps.intersects(Caps::DEF | Caps::INT) && line.proxy.mode != Mode::Peers;
    if weight == 0 && line.context.diag.diag && balances {
        let message = prefix.take(
            b"configured with weight of 0 will never be selected by load balancing algorithms",
        );
        line.context.diag.diag_warning(message);
    }
}

/// `_srv_parse_finalize()` and `_srv_parse_tmpl_init()`
fn add_servers(line: &mut Line, kind: Kind, prefix: &mut Prefix, mut parsed: Parsed) -> Outcome {
    let settings = &parsed.settings;
    let tracking = settings.track.is_some();
    if settings.check.enabled && tracking {
        let message = b"unable to enable checks and tracking at the same time!";
        return Err(reject(line, prefix, message));
    }
    if settings.init_state != InitState::None && tracking {
        let message = b"unable to set init-state and tracking at the same time!";
        return Err(reject(line, prefix, message));
    }
    if settings.agent.enabled && settings.agent.port == 0 {
        let shown = parsed.name.as_deref().unwrap_or(b"(null)");
        let message = [
            b"server ",
            shown,
            b" does not have agent port. Agent check has been disabled.",
        ]
        .concat();
        return Err(reject(line, prefix, &message));
    }
    let (sni, pool_conn_name) = match expressions(line, &parsed.settings) {
        Ok(parsed) => parsed,
        Err(why) => {
            let message = msg!(
                "error detected while parsing sni or pool-conn-name expressions : {}.",
                why
            );
            return Err(reject(line, prefix, &message));
        }
    };
    let mut tlvs = std::mem::take(&mut parsed.settings.tlvs);
    for tlv in &mut tlvs {
        let compiled = with_env(line.context, line.proxy, ArgContext::Srv, |env| {
            logformat::compile(&tlv.format, env, 0, val::BE_SRV_CON)
        });
        match compiled {
            Ok(format) => tlv.compiled = Some(std::sync::Arc::new(format)),
            Err(why) => return Err(reject(line, prefix, why.as_slice())),
        }
    }
    parsed.settings.tlvs = tlvs;
    let quic = parsed.address.as_ref().is_some_and(is_quic);
    parsed.settings.quic = quic;
    check_protocols(line, prefix, &mut parsed.settings, quic)?;
    if quic && kind != Kind::Default && only_hq_interop(parsed.settings.ssl.alpn.as_deref()) {
        line.context
            .not_served(b"server 'alpn hq-interop' over QUIC");
    }
    if kind != Kind::Default {
        for what in ssl::unusable(&parsed.settings) {
            line.context
                .not_served(&[b"server ", what.as_bytes()].concat());
        }
    }

    let statement = line.statement;
    let names: Box<dyn Iterator<Item = Vec<u8>>> = match kind {
        Kind::Template => {
            let base = statement.arg(1).to_vec();
            let (low, high) = parsed.range;
            Box::new((low..=high).map(move |n| [base.clone(), n.to_string().into_bytes()].concat()))
        }
        _ => Box::new(parsed.name.clone().into_iter()),
    };
    let Some(address) = parsed.address.take() else {
        return Ok(());
    };
    let weight = parsed.settings.weight;
    for (number, name) in names.enumerate() {
        if let Some(other) = defined_at(line.proxy, &name) {
            let message = already_defined(&name, other);
            return Err(reject(line, prefix, &message));
        }
        // A template's `guid` is its first server's, whose name is known
        // only now.
        if number == 0
            && kind == Kind::Template
            && let Some(guid) = &parsed.settings.guid
        {
            let owner = [b"server ", &line.proxy.name[..], b"/", &name].concat();
            line.context.proxies.own_guid(guid, owner);
        }
        line.proxy.servers.push(Server {
            name: name.into(),
            id: if number == 0 { parsed.id } else { 0 },
            forced_id: number == 0 && parsed.id != 0,
            file: line.context.file.to_vec(),
            line: line.context.line,
            map_ports: parsed.map_ports,
            address: address.clone(),
            // The other servers of a template are copies of the first, as
            // one which took from a `default-server` is (`srv_settings_cpy`).
            settings: {
                let mut settings = parsed.settings.clone();
                settings.resolve.written = true;
                if number > 0 {
                    settings.guid = None;
                    settings.starts_at_rise = true;
                    settings.added_health = 0;
                    settings.starts_down = false;
                    if !settings.disabled {
                        settings.added_health = settings.check.rise;
                        settings.init_added_health();
                    }
                    settings.pin_family();
                }
                settings
            },
            resolved: None,
            unresolved: false,
            sni: sni.clone(),
            pool_conn_name: pool_conn_name.clone(),
            tracked: None,
            name_referred: false,
            healthcheck: None,
            check: None,
            agent: None,
            template: (kind == Kind::Template && number == 0).then(|| statement.arg(1).to_vec()),
            loaded: None,
            scripted: Scripted::default(),
        });
    }
    weight_diagnostic(line, prefix, weight);
    // The mode of an internal proxy is known here already, which C looks at
    // at once (`_srv_check_proxy_mode`).
    if (line.proxy.caps.contains(Caps::INT) || line.proxy.mode == Mode::Peers)
        && let Some(mut server) = line.proxy.servers.pop()
    {
        let refused = validate::check_mode(line.proxy, &mut server, line.context.diag);
        // C does not register the name of a refused one.
        if refused {
            return Err(Failure::Reported);
        }
        line.proxy.servers.push(server);
    }
    Ok(())
}

impl Proxy {
    /// Gives the servers without an `id` the lowest free numbers.
    pub(super) fn number_servers(&mut self) {
        let mut used: Vec<u32> = self.servers.iter().map(|s| s.id).collect();
        used.sort_unstable();
        let mut next = 1u32;
        for server in &mut self.servers {
            if server.id == 0 {
                while used.binary_search(&next).is_ok() {
                    next += 1;
                }
                server.id = next;
            }
            next += 1;
        }
    }
}

impl Proxies {
    /// `proxy_be_by_name()`, then a `defaults` section of the name.
    fn named(&self, name: &[u8]) -> Option<&Proxy> {
        match self.find(name, Caps::BE) {
            Some(at) => Some(&self.list[at]),
            None => self.find_defaults(name),
        }
    }

    fn server_defaults_of(&self, name: &[u8]) -> Option<Option<&ServerSettings>> {
        self.named(name).map(unnamed_of)
    }

    /// What `-dD` says about servers once the start is certain
    /// (`cfg_run_diagnostics()`).
    pub fn diagnose_servers(&self, diag: &mut Diagnostics) {
        for proxy in &self.list {
            let mut cookies = std::collections::BTreeSet::new();
            for server in &proxy.servers {
                let about = msg!(
                    "parsing [{}:{}] : 'server {}'",
                    &server.file,
                    server.line,
                    &server.name
                );
                if let Some(cookie) = &server.settings.cookie
                    && !server.settings.backup
                    && !cookies.insert(cookie)
                {
                    diag.diag_warning(msg!(
                        "{} : same cookie value is set for a previous non-backup server in \
                         the same backend, it may break connection persistence",
                        about
                    ));
                }
                if server.settings.check.enabled && server.settings.check.reuse_pool {
                    let rules = proxy.checks.rules.and_then(|id| self.rulesets.get(id));
                    // Reverse HTTP always reuses.
                    let reuses = server.address.address == Address::Rhttp
                        || proxy.persistence.reuse >= Reuse::Aggressive;
                    let why = if rules.is_some_and(|r| r.protocol != Protocol::Http) {
                        "for non http-check rulesets"
                    } else if !reuses {
                        "due to http-reuse policy"
                    } else {
                        continue;
                    };
                    diag.diag_warning(msg!("{}: check-reuse-pool is ineffective {}.", about, why));
                }
            }
        }
    }

    /// Looks up the host names of the server addresses, which comes after the
    /// configuration has been checked. False ends the start.
    pub fn resolve_servers(
        &mut self,
        system: &dyn System,
        gai: bool,
        dontfail: bool,
        diag: &mut Diagnostics,
    ) -> bool {
        let mut resolved_all = true;
        let proxies = self.list.iter_mut();
        for proxy in proxies.filter(|p| p.caps.contains(Caps::BE) && !p.disabled) {
            for server in &mut proxy.servers {
                resolved_all &= server.init_address(&proxy.name, system, gai, dontfail, diag);
            }
        }
        if !resolved_all {
            diag.alert("Failed to initialize server(s) addr.");
        }
        resolved_all
    }
}

impl Server {
    /// `[file:line] : 'server backend/name' : `, which goes in front of
    /// messages about it. The first server of a template goes by the
    /// template's keyword and prefix.
    fn label(&self, proxy: &[u8]) -> Vec<u8> {
        let (keyword, name) = match &self.template {
            Some(prefix) => ("server-template", prefix),
            None => ("server", &*self.name),
        };
        // One added at run time has no line.
        if self.file.is_empty() {
            return [b"'server ", proxy, b"/", name, b"' : "].concat();
        }
        let place = format!(":{}] : '{keyword} ", self.line);
        [
            b"[",
            &self.file[..],
            place.as_bytes(),
            proxy,
            b"/",
            name,
            b"' : ",
        ]
        .concat()
    }

    /// Goes through the `init-addr` methods (`srv_iterate_initaddr()`).
    fn init_address(
        &mut self,
        proxy: &[u8],
        system: &dyn System,
        gai: bool,
        dontfail: bool,
        diag: &mut Diagnostics,
    ) -> bool {
        // A server of an SRV record which a server state file has named goes
        // by that name.
        let named = self.loaded.as_ref().and_then(|l| l.service_host.clone());
        let is_named = named.is_some();
        let Some(name) = named.or_else(|| self.address.fqdn.clone()) else {
            return true;
        };
        // An SRV name is only ever resolved by a `resolvers` section: without
        // one the server is none of its business.
        let service = !is_named && name.starts_with(b"_");
        if service && self.settings.resolvers.is_none() {
            return true;
        }
        let family = match self.address.address {
            Address::Unresolved(family) => family,
            _ => None,
        };
        let mut methods = self.settings.init_addr.clone();
        if methods.is_empty() {
            methods = vec![InitAddr::Last, InitAddr::Libc];
            if self.settings.resolvers.is_some() {
                methods.push(InitAddr::None);
            }
        }
        if dontfail {
            methods.push(InitAddr::None);
        }
        let about = self.label(proxy);
        let say = |what: &[u8], end: &[u8]| [&about[..], what, &name, end].concat();
        let mut failed = false;
        for method in methods {
            match method {
                InitAddr::Last => {
                    let loaded = self.loaded.as_ref();
                    let Some(last) = loaded.and_then(|l| l.last_address.as_deref()) else {
                        continue;
                    };
                    // `str2ip2()`: an address of the wanted family only.
                    self.resolved = hap_core::addr::parse_ip(last, family, None);
                    if self.resolved.is_some() {
                        return true;
                    }
                    // C: ERR_WARN, which fails nothing later.
                    failed = true;
                }
                // There is no host to look up before a record names one.
                InitAddr::Libc if service => {}
                InitAddr::Libc => {
                    // `str2ip2()`, which does not look up what no host name is.
                    self.resolved = valid_hostname(&name)
                        .then(|| system.resolve(&name, family, gai))
                        .flatten();
                    if self.resolved.is_some() {
                        return true;
                    }
                    failed = true;
                }
                InitAddr::None => {
                    self.unresolved = true;
                    if failed {
                        diag.notice(say(b"could not resolve address '", b"', disabling server."));
                    }
                    return true;
                }
                InitAddr::Ip => {
                    self.resolved = self.settings.init_addr_ip;
                    if failed {
                        diag.notice(say(
                            b"could not resolve address '",
                            b"', falling back to configured address.",
                        ));
                    }
                    return true;
                }
            }
        }
        let what: &[u8] = if failed {
            b"could not resolve address '"
        } else {
            b"no method found to resolve address '"
        };
        diag.alert(say(what, b"'."));
        false
    }
}
