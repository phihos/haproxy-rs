//! The proxies a script sees while it is loaded: those of the sections before its `lua-load` line, as far as
//! reading them has got. No number has been given out yet, and nothing runs.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hap_core::addr::Address;
use hap_core::ip::format_ip;
use hap_core::version;
use hap_lua::api::{MailersInfo, ProxyCommand, ProxyInfo, ServerCommand, ServerInfo, Stat, World};
use hap_stick::Table;

use crate::global::Global;
use crate::info::{INFO, inf};
use crate::proxy::server::{
    Forced, STATIC_WEIGHTS, address_changes, address_request, max_conn_request, weight_request,
};
use crate::proxy::{Caps, Proxies, Proxy};
use hap_core::msg;

struct ParsedServer {
    info: Mutex<ServerInfo>,
    min_conn: Mutex<u32>,
    address: Vec<u8>,
    /// The same as `set_addr` compares it: the address, the port and whether that is mapped.
    place: (Address, u16, bool),
    /// In maintenance, which the checks' commands leave alone.
    disabled: bool,
    /// What the checks say of it (`next_state`).
    operational: Mutex<Forced>,
}

struct ParsedProxy {
    info: ProxyInfo,
    /// `disabled`
    disabled: bool,
    servers: Vec<ParsedServer>,
    listeners: Vec<Vec<u8>>,
    table: Option<hap_stick::Settings>,
}

/// What a script has changed of a server, by the numbers of the proxy and the server.
type Change = ((usize, usize), Changed);

enum Changed {
    /// `maxconn` and `minconn`
    Limits(u32, u32),
    Drain(bool),
    Forced(Forced),
}

pub(super) struct Parsed {
    proxies: Vec<ParsedProxy>,
    /// What the script has changed of servers, for the configuration to take.
    changed: Arc<Mutex<Vec<Change>>>,
    /// What the last command warns of.
    warning: Mutex<Option<Vec<u8>>>,
    /// The proxies the script has stopped.
    stopped: Arc<Mutex<Vec<usize>>>,
    /// What `get_info` says, and how many warnings the commands of the script have added to it.
    info: Vec<(&'static str, Stat)>,
    warnings: AtomicU32,
}

/// What C has of the process while it reads the configuration (`stats_fill_info`): what the sections read
/// so far say, and nothing of what is computed or counted later.
fn process_info(
    proxies: &[Proxy],
    global: &Global,
    worker_id: &[u8],
    warnings: u32,
    made: MadeTasks,
) -> Vec<(&'static str, Stat)> {
    let binds = proxies.iter().flat_map(|proxy| &proxy.binds);
    let binds = binds.chain(&global.stats.sockets);
    let listeners = binds.flat_map(|bind| &bind.listen);
    let listeners: u64 = listeners.map(|listen| u64::from(listen.count())).sum();
    // And one for each `agent-check` line.
    let servers = proxies.iter().flat_map(|proxy| &proxy.servers);
    let agents = servers
        .filter(|server| server.settings.agent.enabled)
        .count() as u64;
    let tasks = parsed_tasks(proxies, global, made.others);
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let text = |bytes: &[u8]| Some(Stat::Text(bytes.to_vec()));
    let number = |value: i32| Some(Stat::Signed(value.into()));
    let count = |value: u64| Some(Stat::Unsigned(value));
    let given = |value: Option<u32>| count(value.unwrap_or(0).into());
    let fields = INFO.iter().enumerate();
    fields
        .filter_map(|(at, (name, _))| {
            let value = match at {
                inf::NAME => text(b"HAProxy"),
                inf::VERSION | inf::BUILD_INFO => text(version::version().as_bytes()),
                inf::RELEASE_DATE => text(version::date().as_bytes()),
                inf::NBTHREAD => given(global.threads.count),
                inf::NBTGROUPS => given(global.threads.groups),
                inf::NBPROC | inf::PROCESS_NUM => count(1),
                inf::PID => count(std::process::id().into()),
                inf::UPTIME => text(b"0d 0h00m00s"),
                inf::START_TIME_SEC => count(now.as_ref().map_or(0, Duration::as_secs)),
                inf::ULIMIT_N => number(global.ulimit_n),
                // C counts a descriptor for each listener on top of ten.
                inf::MAXSOCK => count(listeners + agents + 10),
                inf::MAXCONN => number(global.max_conn),
                inf::MAXPIPES => number(global.max_pipes),
                inf::MAX_SSL_CONNS => count(global.ssl.max_connections.into()),
                inf::CONN_RATE_LIMIT => number(global.max_conn_rate),
                inf::SESS_RATE_LIMIT => number(global.max_sess_rate),
                inf::SSL_RATE_LIMIT => number(global.max_ssl_rate),
                inf::COMPRESS_BPS_RATE_LIM => number(global.max_comp_rate),
                inf::JOBS | inf::LISTENERS => count(listeners),
                inf::TAINTED => text(b"0"),
                inf::WARNINGS => count(warnings.into()),
                inf::TASKS => count(tasks),
                // None runs yet on a thread there is none of.
                inf::RUN_QUEUE => count(global.threads.count.map_or(0, |_| made.woken as u64)),
                inf::NODE => global.node.as_deref().and_then(text),
                inf::DESCRIPTION => global.description.as_deref().and_then(text),
                inf::WORKER_ID => text(global.worker_id.as_deref().unwrap_or(worker_id)),
                // Not of this build, or only of a worker of a master.
                inf::ZLIB_MEM_USAGE | inf::MAX_ZLIB_MEM_USAGE | inf::MASTER_ID => None,
                _ => count(0),
            };
            Some((*name, value?))
        })
        .collect()
}

/// Tasks made for what is no proxy.
#[derive(Clone, Copy)]
pub(super) struct MadeTasks {
    pub others: usize,
    /// Those of them which wait to run.
    pub woken: usize,
}

/// The tasks C has made while reading (`total_allocated_tasks()`): one for
/// each proxy with a backend side and `others` for the rest. It counts those of
/// the threads `nbthread` names, so none without that line.
fn parsed_tasks(proxies: &[Proxy], global: &Global, others: usize) -> u64 {
    if global.threads.count.is_none() {
        return 0;
    }
    let backends = proxies.iter().filter(|p| p.caps.contains(Caps::BE));
    (backends.count() + others) as u64
}

fn server(server: &crate::proxy::server::Server) -> ParsedServer {
    let settings = &server.settings;
    let port = server.address.port;
    let address = match &server.address.address {
        Address::V4(ip) => format!("{ip}:{port}").into_bytes(),
        Address::V6(ip) => format!("{}:{port}", format_ip(IpAddr::V6(*ip))).into_bytes(),
        Address::Unix(path) => path.clone(),
        Address::Abns(_) | Address::Abnsz(_) => Vec::new(),
        _ => b"<unknown>".to_vec(),
    };
    let info = ServerInfo {
        name: server.name.to_vec(),
        puid: if server.forced_id { server.id } else { 0 },
        backup: settings.backup,
        draining: settings.weight == 0,
        max_conn: settings.max_conn,
        weight: settings.weight.into(),
        tracking: server.tracked,
        present: true,
        ..ServerInfo::default()
    };
    ParsedServer {
        info: Mutex::new(info),
        min_conn: Mutex::new(settings.min_conn),
        address,
        // Where the server is for good: `set_addr` would change it once the threads run, and C never does.
        place: (
            match server.resolved {
                Some(IpAddr::V4(ip)) => Address::V4(ip),
                Some(IpAddr::V6(ip)) => Address::V6(ip),
                None => server.address.address.clone(),
            },
            port as u16,
            server.map_ports,
        ),
        disabled: settings.disabled,
        operational: Mutex::new(Forced::Up),
    }
}

/// The names of the listeners of a proxy before the threads run: only `name` has named one by now,
/// the others are counted.
pub fn listener_names(proxy: &Proxy) -> Vec<Vec<u8>> {
    let mut unnamed = 0;
    let mut names = Vec::new();
    for bind in &proxy.binds {
        for _ in 0..bind.listen.iter().map(|listen| listen.count()).sum() {
            names.push(bind.name.clone().unwrap_or_else(|| {
                unnamed += 1;
                format!("sock-{unnamed}").into_bytes()
            }));
        }
    }
    names
}

fn proxy(proxy: &Proxy, bufsize: u32) -> ParsedProxy {
    let servers: Vec<ParsedServer> = proxy.servers.iter().map(server).collect();
    let backups = servers
        .iter()
        .filter(|s| s.info.lock().unwrap_or_else(PoisonError::into_inner).backup)
        .count() as u32;
    let info = ProxyInfo {
        name: proxy.name.clone(),
        uuid: if proxy.forced_uuid {
            proxy.uuid
        } else {
            u32::MAX
        },
        frontend: proxy.caps.contains(Caps::FE),
        backend: proxy.caps.contains(Caps::BE),
        mode: proxy.mode.name(),
        active: servers.len() as u32 - backups,
        backups,
    };
    ParsedProxy {
        info,
        disabled: proxy.disabled,
        servers,
        listeners: listener_names(proxy),
        table: proxy.table.as_ref().map(|table| table.settings(bufsize)),
    }
}

impl Parsed {
    /// The world, and what [`Parsed::apply`] takes after the script has run.
    pub(super) fn of(
        proxies: &[Proxy],
        global: &Global,
        worker_id: &[u8],
        warnings: u32,
        made: MadeTasks,
    ) -> (Arc<dyn World>, Changes) {
        let bufsize = global.tune.bufsize;
        let changed = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let world = Arc::new(Parsed {
            proxies: proxies.iter().map(|p| proxy(p, bufsize)).collect(),
            changed: changed.clone(),
            warning: Mutex::new(None),
            stopped: stopped.clone(),
            info: process_info(proxies, global, worker_id, warnings, made),
            warnings: AtomicU32::new(0),
        });
        (world, Changes(changed, stopped))
    }
}

/// What a script has changed of the sections read so far.
pub(super) struct Changes(Arc<Mutex<Vec<Change>>>, Arc<Mutex<Vec<usize>>>);

impl Changes {
    pub(super) fn apply(&self, sections: &mut Proxies) {
        let proxies = &mut sections.list;
        for &at in lock(&self.1).iter() {
            if !sections.stopped.contains(&at) {
                sections.stopped.push(at);
            }
        }
        for ((proxy, server), changed) in lock(&self.0).drain(..) {
            let server = &mut proxies[proxy].servers[server];
            match changed {
                Changed::Limits(max_conn, min_conn) => {
                    server.settings.max_conn = max_conn;
                    server.settings.min_conn = min_conn;
                }
                Changed::Drain(drain) => server.scripted.drain = drain,
                Changed::Forced(forced) => server.scripted.forced = Some(forced),
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Parsed {
    /// `check_force_*` (`srv_set_running` and its siblings) before anything counts the servers in use: the
    /// numbers said are those of the servers there are.
    fn force(&self, proxy: usize, server: usize, to: Forced) -> Option<()> {
        let of = self.proxies.get(proxy)?;
        let found = of.servers.get(server)?;
        let (tracking, backup) = {
            let info = lock(&found.info);
            (info.tracking.is_some(), info.backup)
        };
        if tracking {
            return Some(());
        }
        let mut changed = lock(&self.changed);
        changed.push(((proxy, server), Changed::Forced(to)));
        let mut operational = lock(&found.operational);
        if found.disabled || *operational == to {
            return Some(());
        }
        *operational = to;
        let (active, backups) = (of.info.active, of.info.backups);
        let running_on = if backups != 0 && active == 0 {
            " Running on backup."
        } else {
            ""
        };
        let (what, more) = match to {
            // C ends by a signal when a server comes back before it runs.
            Forced::Up => return Some(()),
            Forced::NoLb => (
                "stopping",
                format!("online.{running_on} 0 sessions requeued, 0 total in queue"),
            ),
            Forced::Down => (
                "DOWN",
                format!("left.{running_on} 0 sessions active, 0 requeued, 0 remaining in queue"),
            ),
        };
        let backup = if backup { "Backup " } else { "" };
        *lock(&self.warning) = Some(msg!(
            "{}Server {}/{} is {}, changed from Lua script. {} active and {} backup servers {}.",
            backup,
            of.info.name,
            lock(&found.info).name,
            what,
            active,
            backups,
            more
        ));
        Some(())
    }
}

impl World for Parsed {
    // C: a proxy which does not listen yet is not paused or resumed, and has no streams.
    fn take_warning(&self) -> Option<Vec<u8>> {
        let warning = lock(&self.warning).take();
        if warning.is_some() {
            self.warnings.fetch_add(1, Ordering::Relaxed);
        }
        warning
    }

    fn info(&self) -> Option<Vec<(&'static str, Stat)>> {
        let said = u64::from(self.warnings.load(Ordering::Relaxed));
        let mut info = self.info.clone();
        for (name, value) in &mut info {
            if *name == INFO[inf::WARNINGS].0
                && let Stat::Unsigned(value) = value
            {
                *value += said;
            }
        }
        Some(info)
    }

    fn proxy_command(&self, at: usize, command: ProxyCommand) -> bool {
        if command == ProxyCommand::Stop
            && let Some(proxy) = self.proxies.get(at)
        {
            let mut stopped = lock(&self.stopped);
            if !proxy.disabled && !stopped.contains(&at) {
                stopped.push(at);
                if proxy.info.frontend {
                    *lock(&self.warning) = Some(msg!(
                        "Proxy {} stopped (cumulated conns: FE: 0, BE: 0).",
                        proxy.info.name
                    ));
                }
            }
        }
        true
    }

    fn proxies(&self) -> Vec<usize> {
        (0..self.proxies.len()).collect()
    }

    fn proxy(&self, proxy: usize) -> Option<ProxyInfo> {
        Some(self.proxies.get(proxy)?.info.clone())
    }

    fn servers(&self, proxy: usize) -> Vec<usize> {
        (0..self.proxies.get(proxy).map_or(0, |p| p.servers.len())).collect()
    }

    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo> {
        Some(
            self.proxies
                .get(proxy)?
                .servers
                .get(server)?
                .info
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn command(
        &self,
        proxy: usize,
        server: usize,
        command: ServerCommand<'_>,
    ) -> Option<Option<Vec<u8>>> {
        let found = self.proxies.get(proxy)?.servers.get(server)?;
        match command {
            ServerCommand::Weight(text) => {
                let initial = found
                    .info
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .weight as u16;
                let why = match weight_request(text, initial) {
                    Ok(weight) if weight != 0 && weight != initial => STATIC_WEIGHTS,
                    // C ends by a signal for these two.
                    Ok(_) => return None,
                    Err(why) => why,
                };
                Some(Some(why.into()))
            }
            ServerCommand::MaxConn(text) => {
                let max_conn = match max_conn_request(text) {
                    Ok(max_conn) => max_conn,
                    Err(why) => return Some(Some(why.into())),
                };
                let mut info = found.info.lock().unwrap_or_else(PoisonError::into_inner);
                let mut min_conn = found
                    .min_conn
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                // A limit which was not dynamic stays so.
                if info.max_conn == *min_conn {
                    *min_conn = max_conn;
                }
                info.max_conn = max_conn;
                lock(&self.changed).push(((proxy, server), Changed::Limits(max_conn, *min_conn)));
                Some(None)
            }
            // C makes a change of address once the threads run, and one asked for now is lost.
            ServerCommand::Address(address, port) => {
                let (current, old_port, mapped) = &found.place;
                let current = (current, *old_port, *mapped);
                Some(Some(match address_request(current, address, port) {
                    Err(answer) => answer,
                    Ok(new) => match address_changes(current, new) {
                        None => b"nothing changed".to_vec(),
                        Some(changes) => format!("{changes} by 'Lua script'").into_bytes(),
                    },
                }))
            }
            ServerCommand::Drain | ServerCommand::Ready => {
                let drain = command == ServerCommand::Drain;
                // A server in maintenance from its line stays there.
                if drain && found.disabled {
                    return None;
                }
                lock(&found.info).draining = drain;
                lock(&self.changed).push(((proxy, server), Changed::Drain(drain)));
                Some(None)
            }
            ServerCommand::CheckForce(to) => {
                let to = match to {
                    hap_lua::api::Forced::Up => Forced::Up,
                    hap_lua::api::Forced::NoLb => Forced::NoLb,
                    hap_lua::api::Forced::Down => Forced::Down,
                };
                self.force(proxy, server, to)?;
                Some(None)
            }
            // Nothing has been set up which these could switch, and what the checks are is set afterwards. C
            // ends by a signal for `shut_sess`: there is no stream to end.
            ServerCommand::CheckEnable(_)
            | ServerCommand::AgentEnable(_)
            | ServerCommand::AgentForce(_)
            | ServerCommand::ShutSessions => Some(None),
            ServerCommand::Maintenance => None,
        }
    }

    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        None
    }

    fn server_address(&self, proxy: usize, server: usize) -> Option<Vec<u8>> {
        Some(
            self.proxies
                .get(proxy)?
                .servers
                .get(server)?
                .address
                .clone(),
        )
    }

    fn listeners(&self, proxy: usize) -> Vec<(Vec<u8>, usize)> {
        let found = self.proxies.get(proxy).into_iter();
        let names = found.flat_map(|p| p.listeners.iter());
        names.cloned().zip(0..).collect()
    }

    fn stick_table(&self, proxy: usize) -> Option<(Arc<Table>, u32)> {
        let settings = self.proxies.get(proxy)?.table.clone()?;
        Some((Table::new(settings), 0))
    }
}
