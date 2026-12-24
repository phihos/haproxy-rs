//! `server` and `default-server` lines.
//! C: server.c: parse_server(), srv_init_addr()

mod options;

use std::net::IpAddr;

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, SockType, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::text::invalid_name_char;

use super::keywords::{Failure, Line, Outcome, Table};
use super::{Caps, Proxies, Proxy};
use crate::diag::Diagnostics;
use crate::global::{ParserEnv, System};
use options::{EXTRA, OPTIONS, Target};

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("default-server", default_server), ("server", server)];

/// What the options of `server` and `default-server` lines set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSettings {
    pub weight: u16,
    pub backup: bool,
    /// Starts in maintenance.
    pub disabled: bool,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            weight: 1,
            backup: false,
            disabled: false,
        }
    }
}

/// A `server` line.
#[derive(Debug, Clone)]
pub struct Server {
    pub name: Vec<u8>,
    /// The number within its backend (`puid`).
    pub id: u32,
    pub file: Vec<u8>,
    pub line: u32,
    /// `address` and `port` as parsed; a host name is in `fqdn`.
    pub address: ParsedAddr,
    /// The port of the client's connection, plus `address.port`, is used.
    pub map_ports: bool,
    pub settings: ServerSettings,
    /// What the host name of the address resolved to.
    pub resolved: Option<IpAddr>,
    /// Its host name did not resolve, which `-dr` lets pass.
    pub unresolved: bool,
}

/// What goes in front of the next message about the line: the file and line,
/// and the server once it exists. It is used up by the first message.
struct Prefix(Option<Vec<u8>>);

impl Prefix {
    fn alert(&mut self, diag: &mut Diagnostics, message: &[u8]) {
        let mut all = self.0.take().unwrap_or_default();
        all.extend_from_slice(message);
        diag.alert(all);
    }
}

/// `server <name> <address>[:<port>] [option ...]`
pub(super) fn server(line: &mut Line) -> Outcome {
    parse(line, false)
}

/// `default-server [option ...]`
pub(super) fn default_server(line: &mut Line) -> Outcome {
    parse(line, true)
}

fn parse(line: &mut Line, is_default: bool) -> Outcome {
    let statement = line.statement;
    let keyword = statement.arg(0);
    let file = String::from_utf8_lossy(line.context.file).into_owned();
    let at = format!("[{file}:{}] : ", line.context.line);
    let mut prefix = Prefix(Some(at.clone().into_bytes()));

    if !is_default && line.proxy.caps.contains(Caps::DEF) {
        let message = [b"'", keyword, b"' not allowed in 'defaults' section."].concat();
        prefix.alert(line.context.diag, &message);
        return Err(Failure::Reported);
    }
    if !line.proxy.caps.contains(Caps::BE) {
        let kind = line.proxy.type_name().as_bytes();
        let message = [
            b"parsing ",
            format!("[{file}:{}]", line.context.line).as_bytes(),
            b" : '",
            keyword,
            b"' not allowed because ",
            kind,
            b" '",
            &line.proxy.name,
            b"' has no backend capability.",
        ]
        .concat();
        prefix.alert(line.context.diag, &message);
        return Err(Failure::Reported);
    }

    let mut server = None;
    let mut settings = line.proxy.server_defaults;
    let mut next = 1;
    if !is_default {
        let (name, address) = (statement.arg(1), statement.arg(2));
        if address.is_empty() {
            let message = [
                b"'",
                keyword,
                b"' expects <name> and <addr>[:<port>] as arguments.",
            ]
            .concat();
            prefix.alert(line.context.diag, &message);
            return Err(Failure::Reported);
        }
        if let Some(bad) = invalid_name_char(name) {
            let message = [
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in ",
                keyword,
                b" name '",
                name,
                b"'.",
            ]
            .concat();
            prefix.alert(line.context.diag, &message);
            return Err(Failure::Reported);
        }
        let label = [
            at.as_bytes(),
            b"'server ",
            &line.proxy.name,
            b"/",
            name,
            b"' : ",
        ]
        .concat();
        prefix = Prefix(Some(label));
        if let Some(other) = line.proxy.servers.iter().find(|s| s.name == name) {
            let found = format!(
                "' was already defined at line {}, please use a distinct name.",
                other.line
            );
            let message = [b"another server named '", name, found.as_bytes()].concat();
            prefix.alert(line.context.diag, &message);
            return Err(Failure::Reported);
        }
        let parsed = {
            let context = &*line.context;
            let request = AddrRequest {
                opts: AddrOpts::PORT_OK
                    | AddrOpts::PORT_OFS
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
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(message) => {
                prefix.alert(line.context.diag, &message);
                return Err(Failure::Reported);
            }
        };
        // Datagrams carrying a stream are QUIC.
        if parsed.sock_type == SockType::Dgram && parsed.transport == SockType::Stream {
            let why: &[u8] = if line.context.global.experimental_allowed {
                b"' : servers over QUIC are not implemented yet"
            } else {
                b"', must be allowed via a global 'expose-experimental-directives'"
            };
            let message = [b"QUIC is experimental for server '", name, why].concat();
            prefix.alert(line.context.diag, &message);
            return Err(Failure::Reported);
        }
        line.context.global.experimental_used |= parsed.used_experimental;
        server = Some(Server {
            name: name.to_vec(),
            id: 0,
            file: line.context.file.to_vec(),
            line: line.context.line,
            map_ports: parsed.port_low == 0 || parsed.port_high == 0,
            address: parsed,
            settings,
            resolved: None,
            unresolved: false,
        });
        next = 3;
    }

    let mut id = 0;
    let name = server.as_ref().map_or(&b""[..], |s| s.name.as_slice());
    while !statement.arg(next).is_empty() {
        let word = statement.arg(next);
        let found = OPTIONS.iter().find(|k| k.name.as_bytes() == word);
        let Some((keyword, apply)) = found.and_then(|k| Some((k, k.apply?))) else {
            let known = OPTIONS
                .iter()
                .map(|k| k.name)
                .chain(EXTRA.iter().copied())
                .map(str::as_bytes)
                .filter(|&k| k != word);
            let mut message = [b"unknown keyword '", word, b"'"].concat();
            match best_match(word, known) {
                Some(best) => {
                    message.extend([b"; did you mean '", best, b"' maybe ?"].concat());
                }
                None => message.push(b'.'),
            }
            if is_default {
                message.extend_from_slice(b" Hint: no address was expected for this server.");
            }
            prefix.alert(line.context.diag, &message);
            return Err(Failure::Reported);
        };
        if is_default && !keyword.default_server {
            // Reported, and the line goes on as if nothing had happened.
            let message = [
                b"'",
                word,
                b"' option is not accepted in default-server sections",
            ];
            prefix.alert(line.context.diag, &message.concat());
        } else {
            let mut target = Target {
                name,
                settings: &mut settings,
                id: &mut id,
                others: &line.proxy.servers,
            };
            if let Err(mut message) = apply(&mut target, statement.arg(next + 1)) {
                message.push(b'.');
                prefix.alert(line.context.diag, &message);
                return Err(Failure::Reported);
            }
        }
        next += 1 + keyword.values;
    }

    match server {
        Some(mut server) => {
            server.settings = settings;
            server.id = id;
            if settings.weight == 0 && line.context.diag.diag {
                let mut message = prefix.0.take().unwrap_or_default();
                message.extend_from_slice(
                    b"configured with weight of 0 will never be selected by load balancing \
                      algorithms",
                );
                line.context.diag.diag_warning(message);
            }
            line.proxy.servers.push(server);
        }
        None => line.proxy.server_defaults = settings,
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
                let Some(name) = &server.address.fqdn else {
                    continue;
                };
                let family = match server.address.address {
                    Address::Unresolved(family) => family,
                    _ => None,
                };
                server.resolved = system.resolve(name, family, gai);
                if server.resolved.is_none() {
                    let why: &[u8] = if dontfail {
                        b"', disabling server."
                    } else {
                        b"'."
                    };
                    let message = [
                        b"[",
                        &server.file[..],
                        format!(":{}] : 'server ", server.line).as_bytes(),
                        &proxy.name,
                        b"/",
                        &server.name,
                        b"' : could not resolve address '",
                        name,
                        why,
                    ]
                    .concat();
                    if dontfail {
                        server.unresolved = true;
                        diag.notice(message);
                    } else {
                        diag.alert(message);
                        resolved_all = false;
                    }
                }
            }
        }
        if !resolved_all {
            diag.alert("Failed to initialize server(s) addr.");
        }
        resolved_all
    }
}
