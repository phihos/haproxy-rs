//! What a server's checks connect to and run, which is settled once the whole
//! configuration has been read.
//! C: check.c: init_srv_check(), init_srv_agent_check()

use hap_core::msg;
use std::net::IpAddr;
use std::sync::Arc;

use hap_core::addr::{Address, ParsedAddr, SockType};
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat};
use hap_sample::place::val;

use super::finalize::finalize;
use super::steps::{Action, Custom, Expect, Matcher, Send, Step};
use super::{Method, PresetValue, PresetVar, Protocol, Ruleset, RulesetId, Rulesets};
use crate::diag::Diagnostics;
use crate::proxy::Mode;
use crate::proxy::sample::{SampleState, Surroundings};
use crate::proxy::server::{Mux, MuxMode, Observe, OnError, Server};
use crate::proxy::{Caps, Proxies, Proxy};

/// What a health check does.
#[derive(Debug, Clone)]
pub enum CheckTarget {
    /// Run the steps.
    Rules(Arc<Ruleset>),
    /// `option external-check`: run a command.
    External {
        command: Option<Vec<u8>>,
        path: Option<Vec<u8>>,
    },
}

/// The health check of one server.
#[derive(Debug, Clone)]
pub struct ServerCheck {
    pub target: CheckTarget,
    /// The variables each run starts with.
    pub vars: Vec<PresetVar>,
    /// `addr`; without it the checks go where the traffic goes.
    pub address: Option<ParsedAddr>,
    /// `port`, else that of `addr`, else the server's. 0 means that only
    /// `connect` steps name ports.
    pub port: u16,
    /// A `connect` that names nothing uses TLS.
    pub tls: bool,
    pub send_proxy: bool,
    pub via_socks4: bool,
    /// `check-proto`, else the server's `proto` where it fits.
    pub mux: Option<&'static Mux>,
    /// `check-sni`
    pub sni: Option<Vec<u8>>,
    /// `check-alpn`, in wire form.
    pub alpn: Option<Vec<u8>>,
    pub reuse_pool: bool,
    pub pool_conn_name: Option<Vec<u8>>,
    /// Milliseconds between runs.
    pub inter: u32,
    /// 0 is `inter`.
    pub fast_inter: u32,
    /// 0 is `inter`.
    pub down_inter: u32,
    pub rise: i32,
    pub fall: i32,
    pub observe: Observe,
    pub on_error: OnError,
    pub error_limit: i32,
}

/// The agent check of one server.
#[derive(Debug, Clone)]
pub struct AgentCheck {
    pub rules: Arc<Ruleset>,
    /// Holds `agent-send`'s string.
    pub vars: Vec<PresetVar>,
    /// `agent-addr`, else that of `addr`; the server's if `None`.
    pub address: Option<IpAddr>,
    pub port: u16,
    pub inter: u32,
}

/// `get_host_port()` of an address that may be absent.
fn port_of(address: Option<&ParsedAddr>) -> i32 {
    address
        .filter(|a| a.address.ip().is_some())
        .map_or(0, |a| a.port)
}

/// `is_addr()`: something that can be connected to without a port.
fn is_address(address: Option<&ParsedAddr>) -> bool {
    address.is_some_and(|a| match a.address {
        Address::Unresolved(_) => false,
        _ => a.address.ip().is_none_or(|ip| !ip.is_unspecified()),
    })
}

/// `is_inet_addr()`
fn is_inet(ip: Option<IpAddr>) -> bool {
    ip.is_some_and(|ip| !ip.is_unspecified())
}

/// `srv_check_healthcheck_port()`
fn check_port(server: &Server) -> i32 {
    let settings = &server.settings;
    let address = settings.check.address.as_ref();
    if settings.check.port > 0 {
        settings.check.port
    } else if port_of(address) > 0 {
        port_of(address)
    } else if server.map_ports {
        0
    } else {
        server.address.port
    }
}

/// Whether the checks take nothing of how the traffic goes: C gives it to
/// neither a server added at run time, which has no file, nor one whose
/// checks go somewhere of their own.
fn overridden_or_added(server: &Server) -> bool {
    server.file.is_empty() || overridden(server)
}

/// The checks go somewhere of their own.
fn overridden(server: &Server) -> bool {
    server.settings.check.port != 0 || is_address(server.settings.check.address.as_ref())
}

fn is_quic(address: Option<&ParsedAddr>) -> bool {
    address.is_some_and(|a| a.sock_type == SockType::Dgram && a.transport == SockType::Stream)
}

/// The ruleset the server's health check runs; `None` for an external check.
fn rules_of(proxy: &Proxy, server: &Server) -> Option<RulesetId> {
    server.healthcheck.or_else(|| {
        (proxy.checks.method == Some(Method::Rules))
            .then_some(proxy.checks.rules)
            .flatten()
    })
}

/// Whether the check goes over QUIC: it follows the address `addr` gave, else
/// the server's, unless only a port was given. Log backends have their
/// checks over TCP.
/// Whether the checks of `server` go over QUIC, unless a `connect` step says
/// otherwise.
pub fn over_quic(server: &Server) -> bool {
    let check = &server.settings.check;
    if is_address(check.address.as_ref()) {
        is_quic(check.address.as_ref())
    } else {
        check.port == 0 && is_quic(Some(&server.address))
    }
}

/// The mux of the check: `check-proto`, else the server's where it serves the
/// protocol of the check.
fn mux_of(server: &Server, protocol: Protocol) -> Option<&'static Mux> {
    let settings = &server.settings;
    if settings.check.mux.is_some() {
        return settings.check.mux;
    }
    let same_transport = over_quic(server) == is_quic(Some(&server.address));
    settings.mux.filter(|m| {
        same_transport
            && match m.mode {
                MuxMode::Http => protocol == Protocol::Http,
                MuxMode::Spop => protocol == Protocol::Spop,
                MuxMode::Tcp => protocol != Protocol::Http,
            }
    })
}

/// Whether the first step names a port, and all `connect` steps do.
fn has_rules_port(steps: &[Step]) -> Result<(), &'static str> {
    let named = |action: &Action| match action {
        Action::Connect(c) => c.port != 0 || port_of(c.address.as_ref()) != 0,
        _ => false,
    };
    if steps.is_empty() {
        return Err(".");
    }
    let first = steps.iter().find(|s| s.action.talks());
    if !first.is_some_and(|s| named(&s.action)) {
        return Err(" nor tcp_check rule 'connect' with port information.");
    }
    let unnamed = steps
        .iter()
        .any(|s| matches!(s.action, Action::Connect(_)) && !named(&s.action));
    if unnamed {
        return Err(", and a tcp_check rule 'connect' with no port information.");
    }
    Ok(())
}

/// What `init_srv_check()` says about one server with `check`. False ends the
/// start.
pub(crate) fn init_server_check(
    proxy: &Proxy,
    server: &Server,
    rulesets: &Rulesets,
    diag: &mut Diagnostics,
) -> bool {
    // `option external-check` connects nowhere.
    let Some(id) = rules_of(proxy, server) else {
        return true;
    };
    let Some(ruleset) = rulesets.get(id) else {
        return true;
    };
    let protocol = ruleset.protocol;
    let about = msg!("config: {} '{}': ", proxy.type_name(), &proxy.name);
    let name = &server.name;
    let check = &server.settings.check;
    let http = protocol == Protocol::Http;
    let unfit = check.mux.is_some_and(|m| match m.mode {
        MuxMode::Http => !http,
        MuxMode::Spop => protocol != Protocol::Spop,
        MuxMode::Tcp => http,
    });
    if unfit {
        diag.alert(msg!(
            "{}server '{}' uses an incompatible MUX protocol for the selected check type",
            about,
            name
        ));
        return false;
    }
    let mux = mux_of(server, protocol);
    let mut fine = true;
    let inherited = !overridden_or_added(server) && !server.settings.proxy_protocol.is_empty();
    if proxy.mode != Mode::Log && over_quic(server) {
        if mux.is_some_and(|m| m.name != "quic") {
            diag.alert(msg!(
                "{}QUIC server '{}' uses an incompatible MUX protocol for checks.",
                about,
                name
            ));
            return false;
        }
        if check.use_ssl < 0 {
            diag.alert(msg!(
                "{}SSL is mandatory for checks on QUIC server '{}'.",
                about,
                name
            ));
            fine = false;
        }
        if check.send_proxy || inherited {
            diag.alert(msg!(
                "{}cannot use PROXY protocol for checks on QUIC server '{}'.",
                about,
                name
            ));
            fine = false;
        }
    } else if mux.is_some_and(|m| m.name == "quic") {
        diag.alert(msg!(
            "{}QUIC checks on non-QUIC server '{}' is not yet supported.",
            about,
            name
        ));
        return false;
    }

    let address = check.address.as_ref();
    let check_is_inet = is_inet(address.and_then(|a| a.address.ip()));
    let known = check_port(server) != 0
        || (!check_is_inet && (is_address(address) || !is_inet(server.address.address.ip())));
    if !known && let Err(why) = has_rules_port(&ruleset.steps) {
        diag.alert(msg!(
            "{}server '{}' has neither service port nor check port{}",
            about,
            name,
            why
        ));
        return false;
    }
    fine
}

/// The rules of agent checks, made once.
fn agent_rules(
    rulesets: &mut Rulesets,
    format: impl FnOnce(&[u8]) -> Option<LogFormat>,
) -> Option<RulesetId> {
    const NAME: &[u8] = b"*agent-check";
    if let Some(id) = rulesets.find(NAME) {
        return Some(id);
    }
    let format = Arc::new(format(b"%[var(check.agent_string)]")?);
    let id = rulesets.find_or_create(NAME, Protocol::Agent, b"");
    let ruleset = rulesets.get_mut(id)?;
    let send = Action::Send(Send::Format {
        format,
        binary: false,
    });
    let expect = Expect::new(Matcher::Custom(Custom::AgentReply));
    for (index, action) in [send, Action::Expect(Box::new(expect))]
        .into_iter()
        .enumerate()
    {
        ruleset.steps.push(Step {
            index: index as u32,
            comment: None,
            action,
        });
    }
    finalize(ruleset);
    Some(id)
}

fn health_check(proxy: &Proxy, server: &Server, rules: Option<Arc<Ruleset>>) -> ServerCheck {
    let settings = &server.settings;
    let check = &settings.check;
    let ssl = settings.ssl.enabled;
    // C does not give the checks of a server added at run time (it has no
    // file) what its traffic uses.
    let overridden = overridden_or_added(server);
    let tls = if !overridden && ((check.use_ssl == 0 && ssl != -1) || check.use_ssl == ssl) {
        ssl == 1
    } else {
        // QUIC is nothing without TLS, `check-ssl` or not.
        check.use_ssl == 1 || over_quic(server)
    };
    let section = rules.as_ref().and_then(|r| r.section.as_ref());
    let vars = match section {
        Some(section) => section.vars.clone(),
        None => proxy.checks.vars.clone(),
    };
    let protocol = rules.as_ref().map_or(Protocol::None, |r| r.protocol);
    ServerCheck {
        target: match rules {
            Some(rules) => CheckTarget::Rules(rules),
            None => CheckTarget::External {
                command: proxy.checks.command.clone(),
                path: proxy.checks.path.clone(),
            },
        },
        vars,
        address: check.address.clone(),
        port: check_port(server) as u16,
        tls,
        send_proxy: check.send_proxy || (!overridden && !settings.proxy_protocol.is_empty()),
        via_socks4: check.via_socks4,
        mux: mux_of(server, protocol),
        sni: check.sni.clone(),
        alpn: check.alpn.clone(),
        reuse_pool: check.reuse_pool,
        pool_conn_name: check.pool_conn_name.clone(),
        inter: check.inter,
        fast_inter: check.fast_inter,
        down_inter: check.down_inter,
        rise: check.rise,
        fall: check.fall,
        observe: settings.observe,
        on_error: settings.on_error,
        error_limit: settings.error_limit,
    }
}

/// Gives the servers of the proxies that run their checks all that running
/// them takes.
pub(crate) fn resolve(proxies: &mut Proxies, surroundings: &Surroundings, diag: &mut Diagnostics) {
    let state: &mut SampleState = &mut proxies.sample;
    let rulesets = &mut proxies.rulesets;
    let backends = proxies
        .list
        .iter_mut()
        .filter(|p| !p.disabled && p.caps.contains(Caps::BE));
    let mut shared: Vec<Option<Arc<Ruleset>>> = Vec::new();
    for proxy in backends {
        let agents = proxy.servers.iter().any(|s| s.settings.agent.enabled);
        let agent = agents.then(|| {
            agent_rules(rulesets, |text| {
                surroundings.run(state, diag, proxy, ArgContext::Tck, |env| {
                    logformat::compile(text, env, 0, val::BE_CHK_RUL).ok()
                })
            })
        });
        let agent = agent.flatten();
        let mut servers = std::mem::take(&mut proxy.servers);
        for server in &mut servers {
            let mut share = |id: RulesetId| {
                if shared.len() <= id {
                    shared.resize(id + 1, None);
                }
                if shared[id].is_none() {
                    shared[id] = rulesets.get(id).cloned().map(Arc::new);
                }
                shared[id].clone()
            };
            if server.settings.check.enabled {
                let rules = rules_of(proxy, server).and_then(&mut share);
                server.check = Some(Box::new(health_check(proxy, server, rules)));
            }
            if server.settings.agent.enabled
                && let Some(rules) = agent.and_then(&mut share)
            {
                let agent = &server.settings.agent;
                let vars = agent.send.iter().map(|send| PresetVar {
                    name: "check.agent_string",
                    value: PresetValue::Str(send.clone()),
                });
                server.agent = Some(Box::new(AgentCheck {
                    rules,
                    vars: vars.collect(),
                    address: agent.address,
                    port: agent.port as u16,
                    inter: agent.inter,
                }));
            }
        }
        proxy.servers = servers;
    }
}
