//! The proxies and servers as scripts ask about them: from the configuration while the scripts are loaded,
//! from what the threads share once they run.

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use hap_config::global::listener_names;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Proxy, Server};
use hap_config::sections::mailers::MailerSection;
use hap_core::addr::Address;
use hap_core::ip::format_ip;
use hap_lua::api::{
    Forced, MailersInfo, Object, ProxyCommand, ProxyInfo, ServerCommand, ServerInfo, Stat, World,
};

use crate::Owner;
use crate::acme::NotReady;
use crate::checks;
use crate::cli::proxies;
use crate::cli::servers::{self, DRAIN, MAINT, READY};
use crate::cli::stats::columns::PROXY;
use crate::cli::stats::proxy as stats;
use crate::runtime::{Shared, Status};
use crate::server::state::{self, Change, Operational, ServerState};
use crate::stick;

/// What `get_mailers` says of each proxy.
pub type Mailers = Vec<Option<Arc<MailersInfo>>>;

/// `init_email_alert()`: `hostname` is what a proxy without `email-alert myhostname` gives.
pub fn mailers(proxies: &[Proxy], sections: &[MailerSection], hostname: &[u8]) -> Mailers {
    let of = |proxy: &Proxy| {
        let email = &proxy.email_alert;
        let (Some(name), Some(from), Some(to)) = (&email.mailers, &email.from, &email.to) else {
            return None;
        };
        let section = sections.iter().find(|s| &s.name == name)?;
        // The list is built from its head, so it is walked backwards.
        let servers = section.mailers.iter().rev().map(|mailer| {
            let port = mailer.address.port;
            let address = match &mailer.address.address {
                Address::V4(ip) => format!("{ip}:{port}").into_bytes(),
                Address::V6(ip) => format!("{ip}:{port}").into_bytes(),
                Address::Unix(path) => path.clone(),
                Address::Abns(name) | Address::Abnsz(name) => {
                    let name = name.split(|&c| c == 0).next().unwrap_or_default();
                    [b"abns@", name].concat()
                }
                _ => Vec::new(),
            };
            (mailer.name.clone(), address)
        });
        Some(Arc::new(MailersInfo {
            track_server_health: proxy.options.on.contains(Flags::LOG_HEALTH_CHECKS),
            level: email.level,
            servers: servers.collect(),
            timeout: section.timeout,
            hostname: email.myhostname.clone().unwrap_or(hostname.to_vec()),
            from: from.clone(),
            to: to.clone(),
        }))
    };
    proxies.iter().map(of).collect()
}

fn listed(proxy: &Proxy) -> bool {
    !proxy.caps.contains(Caps::DEF)
}

fn info(proxy: &Proxy, active: u32, backups: u32) -> ProxyInfo {
    ProxyInfo {
        name: proxy.name.clone(),
        uuid: proxy.uuid,
        frontend: proxy.caps.contains(Caps::FE),
        backend: proxy.caps.contains(Caps::BE),
        mode: proxy.mode.name(),
        active,
        backups,
    }
}

fn server_info(server: &Server, run: &ServerState, rid: u32) -> ServerInfo {
    let settings = run.settings();
    ServerInfo {
        name: server.name.to_vec(),
        puid: server.id,
        rid,
        backup: server.settings.backup,
        dynamic: run.is_dynamic(),
        draining: settings.weight == 0 || settings.drain,
        sessions: run.current.load(std::sync::atomic::Ordering::Relaxed),
        queued: 0,
        max_conn: settings.max_conn,
        weight: settings.weight.into(),
        tracking: server.tracked,
        present: true,
    }
}

fn address_of(settings: state::Settings) -> Vec<u8> {
    let port = settings.port;
    match settings.address {
        Address::V4(ip) => format!("{ip}:{port}").into_bytes(),
        Address::V6(ip) => format!("{}:{port}", format_ip(IpAddr::V6(ip))).into_bytes(),
        Address::Unix(path) => path,
        Address::Abns(_) | Address::Abnsz(_) => Vec::new(),
        _ => b"<unknown>".to_vec(),
    }
}

/// What `register_init` reads of a proxy.
struct Declared {
    addresses: Vec<Vec<u8>>,
    listeners: Vec<Vec<u8>>,
    table: Option<hap_stick::Settings>,
}

/// The world of `register_init`: the servers as the configuration declares them.
struct Configured {
    proxies: Vec<Option<(ProxyInfo, Vec<ServerInfo>)>>,
    declared: Vec<Declared>,
    mailers: Mailers,
}

pub fn config_world(proxies: &[Proxy], mailers: Mailers) -> Arc<dyn World> {
    let of = |proxy: &Proxy| {
        let states: Vec<ServerState> = proxy
            .servers
            .iter()
            .map(|server| ServerState::new(server, 1))
            .collect();
        let usable = |backup: bool| {
            let pairs = proxy.servers.iter().zip(&states);
            let pairs = pairs.filter(|(server, _)| server.settings.backup == backup);
            pairs.filter(|(_, run)| run.settings().usable()).count() as u32
        };
        let info = info(proxy, usable(false), usable(true));
        let pairs = proxy.servers.iter().zip(&states);
        let servers = pairs.map(|(server, run)| server_info(server, run, 0));
        (info, servers.collect())
    };
    let declared = |proxy: &Proxy| {
        let servers = proxy
            .servers
            .iter()
            .map(|server| ServerState::new(server, 1));
        let table = proxy.table.as_ref();
        Declared {
            addresses: servers.map(|run| address_of(run.settings())).collect(),
            listeners: listener_names(proxy),
            // Nothing has been put into it, so the size of a buffer bounds no key.
            table: table.map(|table| table.settings(u32::MAX)),
        }
    };
    Arc::new(Configured {
        declared: proxies.iter().map(declared).collect(),
        proxies: proxies.iter().map(|p| listed(p).then(|| of(p))).collect(),
        mailers,
    })
}

impl World for Configured {
    // C: a proxy which does not listen yet is not paused or resumed, and has no streams. `stop` is refused.
    fn proxy_command(&self, _: usize, command: ProxyCommand) -> bool {
        command != ProxyCommand::Stop
    }

    fn proxies(&self) -> Vec<usize> {
        let numbered = self.proxies.iter().enumerate();
        numbered
            .filter_map(|(at, p)| p.is_some().then_some(at))
            .collect()
    }

    fn proxy(&self, proxy: usize) -> Option<ProxyInfo> {
        Some(self.proxies.get(proxy)?.as_ref()?.0.clone())
    }

    fn servers(&self, proxy: usize) -> Vec<usize> {
        let found = self.proxies.get(proxy).and_then(Option::as_ref);
        (0..found.map_or(0, |p| p.1.len())).collect()
    }

    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo> {
        self.proxies.get(proxy)?.as_ref()?.1.get(server).cloned()
    }

    fn mailers(&self, proxy: usize) -> Option<Arc<MailersInfo>> {
        self.mailers.get(proxy)?.clone()
    }

    fn server_address(&self, proxy: usize, server: usize) -> Option<Vec<u8>> {
        self.declared.get(proxy)?.addresses.get(server).cloned()
    }

    fn listeners(&self, proxy: usize) -> Vec<(Vec<u8>, usize)> {
        let found = self.declared.get(proxy).into_iter();
        let names = found.flat_map(|p| p.listeners.iter());
        names.cloned().zip(0..).collect()
    }

    fn stick_table(&self, proxy: usize) -> Option<(Arc<hap_stick::Table>, u32)> {
        let settings = self.declared.get(proxy)?.table.clone()?;
        Some((hap_stick::Table::new(settings), 0))
    }
}

thread_local! {
    /// The buffer of the thread into which the statistics of a script are filled, column by column: what
    /// one line does not write is still there for the next (`hlua_fcn.c`: `stats`).
    static BUFFER: RefCell<Vec<Option<stats::Named>>> = const { RefCell::new(Vec::new()) };
}

/// `STATS_LEN`: the columns of `show info` and `show stat` are filled into one array.
fn columns() -> usize {
    use crate::cli::stats::columns::INFO;
    PROXY.len().max(INFO.len())
}

/// The world while the threads run.
pub(super) struct Running {
    pub shared: Weak<Shared>,
    pub mailers: Mailers,
}

impl World for Running {
    fn acme_challenge_ready(&self, certificate: &[u8], domain: &[u8]) -> Result<usize, bool> {
        let shared = self.shared.upgrade().ok_or(false)?;
        let answer = shared.acme.challenge_ready(certificate, domain);
        answer.map_err(|why| why == NotReady::Domain)
    }

    fn proxies(&self) -> Vec<usize> {
        let Some(shared) = self.shared.upgrade() else {
            return Vec::new();
        };
        let live = shared.proxies.live().filter(|(_, p)| listed(p));
        live.map(|(at, _)| at).collect()
    }

    fn proxy(&self, at: usize) -> Option<ProxyInfo> {
        let shared = self.shared.upgrade()?;
        let proxy = shared.proxies.get(at)?;
        let totals = state::totals(proxy, shared.states.get(at)?);
        Some(info(proxy, totals.active, totals.backup))
    }

    fn servers(&self, at: usize) -> Vec<usize> {
        let shared = self.shared.upgrade();
        let proxy = shared.as_ref().and_then(|s| s.proxies.get(at));
        let live = proxy.into_iter().flat_map(|p| p.servers.live());
        live.map(|(number, _)| number).collect()
    }

    fn server(&self, at: usize, number: usize) -> Option<ServerInfo> {
        let shared = self.shared.upgrade()?;
        let proxy = shared.proxies.get(at)?;
        let state = shared.states.get(at)?;
        let server = proxy.servers.get(number)?;
        let rid = shared.lua.events.rid((at, number));
        let mut info = server_info(server, state.servers.get(number)?, rid);
        info.queued = state.balancer.load().queued(number);
        info.present = !proxy.servers.is_removed(number);
        Some(info)
    }

    fn mailers(&self, proxy: usize) -> Option<Arc<MailersInfo>> {
        self.mailers.get(proxy)?.clone()
    }

    fn info(&self) -> Option<Vec<(&'static str, Stat)>> {
        use crate::cli::stats::{Value, columns::INFO, info};
        let shared = self.shared.upgrade()?;
        let all = info::fields(&shared, false);
        // `get_stats` fills the same columns, and finds what is left here.
        BUFFER.with_borrow_mut(|buffer| {
            buffer.clear();
            buffer.resize(columns(), None);
            for (column, field) in buffer.iter_mut().zip(&all) {
                *column = field.as_ref().map(|field| match field.value().clone() {
                    Value::S32(v) => stats::Named::Number(v.into()),
                    Value::U32(v) => stats::Named::Number(v.into()),
                    Value::U64(v) => stats::Named::Number(v.into()),
                    Value::Float(v) => stats::Named::Number(v as i128),
                    Value::Str(text) => stats::Named::Text(text),
                });
            }
        });
        let fields = all.into_iter().zip(INFO);
        let held = fields.filter_map(|(field, (name, _))| {
            let value = match field?.value().clone() {
                Value::S32(v) => Stat::Signed(v.into()),
                Value::U32(v) => Stat::Signed(v.into()),
                Value::U64(v) => Stat::Unsigned(v),
                // Only asked for with `show info float`.
                Value::Float(v) => Stat::Signed(v as i64),
                Value::Str(text) => Stat::Text(text),
            };
            Some((*name, value))
        });
        Some(held.collect())
    }

    fn stats(&self, at: usize, object: Object) -> Option<Vec<(&'static str, Stat)>> {
        let shared = self.shared.upgrade()?;
        shared.proxies.get(at)?;
        let object = match object {
            Object::Proxy => stats::Object::Proxy,
            Object::Server(number) => stats::Object::Server(number),
            Object::Listener(number) => stats::Object::Listener(number),
        };
        // A listener without `option socket-stats` has no counters, and nothing is written for it.
        let counted = shared.proxies[at].options.on.contains(Flags::SOCKET_STATS);
        let line = match object {
            stats::Object::Listener(_) if !counted => None,
            _ => Some(stats::line_of(&shared, at, object)),
        };
        BUFFER.with_borrow_mut(|buffer| {
            buffer.resize(columns(), None);
            for (column, value) in line.iter().flat_map(stats::written) {
                buffer[column] = value;
            }
            let columns = PROXY.iter().zip(buffer.iter());
            let held = columns.filter_map(|(column, value)| {
                let value = match value.clone()? {
                    stats::Named::Number(v) => match i64::try_from(v) {
                        Ok(v) => Stat::Signed(v),
                        Err(_) => Stat::Unsigned(v as u64),
                    },
                    stats::Named::Text(text) => Stat::Text(text),
                };
                Some((column.name, value))
            });
            Some(held.collect())
        })
    }

    fn listeners(&self, at: usize) -> Vec<(Vec<u8>, usize)> {
        let Some(shared) = self.shared.upgrade() else {
            return Vec::new();
        };
        let own = shared
            .listeners
            .iter()
            .enumerate()
            .filter(|(_, l)| matches!(l.owner, Owner::Frontend { proxy, .. } if proxy == at));
        let mut unnamed = 0;
        let named = own.map(|(number, listener)| {
            let bind = match listener.owner {
                Owner::Frontend { bind, .. } => shared.proxies[at].binds.get(bind),
                _ => None,
            };
            // `option socket-stats` names them all, by their numbers.
            let counted = shared.proxies[at].options.on.contains(Flags::SOCKET_STATS);
            let name = match bind.and_then(|b| b.name.clone()) {
                Some(name) => name,
                None if counted => format!("sock-{}", listener.number).into_bytes(),
                None => {
                    unnamed += 1;
                    format!("sock-{unnamed}").into_bytes()
                }
            };
            (name, number)
        });
        named.collect()
    }

    fn stick_table(&self, at: usize) -> Option<(Arc<hap_stick::Table>, u32)> {
        let shared = self.shared.upgrade()?;
        let own = shared.proxies.get(at)?.table.as_ref()?;
        let table = match shared.tables.named(&own.name) {
            Some(table) if !shared.proxies[at].disabled => table.clone(),
            // A disabled proxy has a table without entries.
            _ => hap_stick::Table::new(own.settings(shared.global.tune.bufsize)),
        };
        Some((table, stick::now(shared.clock)))
    }

    fn proxy_command(&self, at: usize, command: ProxyCommand) -> bool {
        let Some(shared) = self.shared.upgrade() else {
            return false;
        };
        let (Some(proxy), Some(state)) = (shared.proxies.get(at), shared.states.get(at)) else {
            return false;
        };
        // A disabled or stopped proxy stays as it is, and only a frontend can be paused. One which does not
        // listen yet has nothing to pause.
        let gone = proxy.disabled || state.status() == Status::Stopped;
        match command {
            ProxyCommand::Pause | ProxyCommand::Resume if shared.lua.booting() => {}
            ProxyCommand::Pause if !gone && proxy.caps.contains(Caps::FE) => {
                proxies::pause(&shared, at);
            }
            ProxyCommand::Resume if !gone && state.status() == Status::Paused => {
                proxies::resume(&shared, at);
            }
            ProxyCommand::Stop if !gone => proxies::stop(&shared, at),
            ProxyCommand::ShutBackupSessions => {
                for (number, server) in proxy.servers.live() {
                    if server.settings.backup {
                        state::shut_down_streams(proxy, state, number);
                    }
                }
            }
            _ => {}
        }
        true
    }

    fn server_address(&self, at: usize, number: usize) -> Option<Vec<u8>> {
        let shared = self.shared.upgrade()?;
        let settings = shared.states.get(at)?.servers.get(number)?.settings();
        Some(address_of(settings))
    }

    fn command(
        &self,
        at: usize,
        number: usize,
        command: ServerCommand<'_>,
    ) -> Option<Option<Vec<u8>>> {
        let shared = self.shared.upgrade()?;
        let server = (at, number);
        let state = &shared.states.get(at)?.servers[number];
        let message = |result: Result<(), &str>| result.err().map(|why| why.as_bytes().to_vec());
        const BY: &[u8] = b", changed from Lua script";
        Some(match command {
            ServerCommand::MaxConn(text) => message(servers::new_max_conn(&shared, server, text)),
            ServerCommand::Weight(text) => message(servers::new_weight(&shared, server, text)),
            ServerCommand::Address(address, port) => Some(servers::update_address(
                &shared,
                server,
                address,
                port,
                "Lua script",
                true,
            )),
            ServerCommand::ShutSessions => {
                let proxy = &shared.proxies[at];
                state::shut_down_streams(proxy, &shared.states[at], number);
                None
            }
            ServerCommand::Drain => {
                servers::change(&shared, server, &DRAIN);
                None
            }
            ServerCommand::Maintenance => {
                servers::change(&shared, server, &MAINT);
                None
            }
            ServerCommand::Ready => {
                servers::change(&shared, server, &READY);
                None
            }
            ServerCommand::CheckEnable(on) => {
                let mut check = state.health.lock();
                if check.configured {
                    check.enabled = on;
                }
                None
            }
            ServerCommand::AgentEnable(on) => {
                let mut agent = state.agent.lock();
                if agent.configured {
                    agent.enabled = on;
                }
                None
            }
            ServerCommand::CheckForce(to) => {
                if shared.proxies[at].servers[number].tracked.is_none() {
                    let to = match to {
                        Forced::Up => Operational::Running,
                        Forced::NoLb => Operational::Stopping,
                        Forced::Down => Operational::Stopped,
                    };
                    checks::web_command(&shared, server, &[Change::Health(to)], BY);
                }
                None
            }
            ServerCommand::AgentForce(up) => {
                if state.agent.lock().enabled {
                    checks::force_agent(&shared, server, up, BY);
                }
                None
            }
        })
    }
}
