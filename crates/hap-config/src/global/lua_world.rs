//! The proxies a script sees while it is loaded: those of the sections before its `lua-load` line, as far as
//! reading them has got. No number has been given out yet, and nothing runs.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use hap_core::addr::Address;
use hap_core::ip::format_ip;
use hap_lua::api::{MailersInfo, ProxyCommand, ProxyInfo, ServerCommand, ServerInfo, World};
use hap_stick::Table;

use crate::diag::Diagnostics;
use crate::proxy::server::{STATIC_WEIGHTS, max_conn_request, weight_request};
use crate::proxy::{Caps, Proxies, Proxy};
use hap_core::msg;

struct ParsedServer {
    info: Mutex<ServerInfo>,
    min_conn: Mutex<u32>,
    address: Vec<u8>,
}

struct ParsedProxy {
    info: ProxyInfo,
    servers: Vec<ParsedServer>,
    listeners: Vec<Vec<u8>>,
    table: Option<hap_stick::Settings>,
}

/// `maxconn` and `minconn` of a server, by the numbers of the proxy and the server.
type Limits = ((usize, usize), (u32, u32));

pub(super) struct Parsed {
    proxies: Vec<ParsedProxy>,
    /// What `set_maxconn` of the script has changed, for the configuration to take.
    changed: Arc<Mutex<Vec<Limits>>>,
    /// The proxies the script has stopped.
    stopped: Arc<Mutex<Vec<usize>>>,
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
        servers,
        listeners: listener_names(proxy),
        table: proxy.table.as_ref().map(|table| table.settings(bufsize)),
    }
}

impl Parsed {
    /// The world, and what [`Parsed::apply`] takes after the script has run.
    pub(super) fn of(proxies: &[Proxy], bufsize: u32) -> (Arc<dyn World>, Changes) {
        let changed = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let world = Arc::new(Parsed {
            proxies: proxies.iter().map(|p| proxy(p, bufsize)).collect(),
            changed: changed.clone(),
            stopped: stopped.clone(),
        });
        (world, Changes(changed, stopped))
    }
}

/// What a script has changed of the sections read so far.
pub(super) struct Changes(Arc<Mutex<Vec<Limits>>>, Arc<Mutex<Vec<usize>>>);

impl Changes {
    pub(super) fn apply(&self, sections: &mut Proxies, diag: &mut Diagnostics) {
        let proxies = &mut sections.list;
        // A proxy stopped before it listens is never checked; C says it for a frontend.
        for &at in self.1.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            let proxy = &mut proxies[at];
            if proxy.disabled || sections.stopped.contains(&at) {
                continue;
            }
            sections.stopped.push(at);
            if proxy.caps.contains(Caps::FE) {
                diag.warning(msg!(
                    "Proxy {} stopped (cumulated conns: FE: 0, BE: 0).",
                    proxy.name
                ));
            }
            for server in &mut proxy.servers {
                server.settings.check.enabled = false;
                server.settings.agent.enabled = false;
            }
        }
        for &((proxy, server), (max_conn, min_conn)) in
            self.0.lock().unwrap_or_else(PoisonError::into_inner).iter()
        {
            let settings = &mut proxies[proxy].servers[server].settings;
            settings.max_conn = max_conn;
            settings.min_conn = min_conn;
        }
    }
}

impl World for Parsed {
    // C: a proxy which does not listen yet is not paused or resumed, and has no streams.
    fn proxy_command(&self, at: usize, command: ProxyCommand) -> bool {
        if command == ProxyCommand::Stop {
            self.stopped
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(at);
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
                let limits = (max_conn, *min_conn);
                self.changed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(((proxy, server), limits));
                Some(None)
            }
            _ => None,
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
