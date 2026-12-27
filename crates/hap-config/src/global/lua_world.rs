//! The proxies a script sees while it is loaded: those of the sections before its `lua-load` line, as far as
//! reading them has got. No number has been given out yet, and nothing runs.

use std::net::IpAddr;
use std::sync::Arc;

use hap_core::addr::Address;
use hap_core::ip::format_ip;
use hap_lua::api::{MailersInfo, ProxyCommand, ProxyInfo, ServerInfo, World};
use hap_stick::Table;

use crate::proxy::{Caps, Proxy};

struct ParsedServer {
    info: ServerInfo,
    address: Vec<u8>,
}

struct ParsedProxy {
    info: ProxyInfo,
    servers: Vec<ParsedServer>,
    listeners: Vec<Vec<u8>>,
    table: Option<hap_stick::Settings>,
}

pub(super) struct Parsed(Vec<ParsedProxy>);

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
    ParsedServer { info, address }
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
    let backups = servers.iter().filter(|s| s.info.backup).count() as u32;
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
    pub(super) fn of(proxies: &[Proxy], bufsize: u32) -> Arc<dyn World> {
        Arc::new(Parsed(proxies.iter().map(|p| proxy(p, bufsize)).collect()))
    }
}

impl World for Parsed {
    // C: a proxy which does not listen yet is not paused or resumed, and has no streams. `stop` is refused.
    fn proxy_command(&self, _: usize, command: ProxyCommand) -> bool {
        command != ProxyCommand::Stop
    }

    fn proxies(&self) -> Vec<usize> {
        (0..self.0.len()).collect()
    }

    fn proxy(&self, proxy: usize) -> Option<ProxyInfo> {
        Some(self.0.get(proxy)?.info.clone())
    }

    fn servers(&self, proxy: usize) -> Vec<usize> {
        (0..self.0.get(proxy).map_or(0, |p| p.servers.len())).collect()
    }

    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo> {
        Some(self.0.get(proxy)?.servers.get(server)?.info.clone())
    }

    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        None
    }

    fn server_address(&self, proxy: usize, server: usize) -> Option<Vec<u8>> {
        Some(self.0.get(proxy)?.servers.get(server)?.address.clone())
    }

    fn listeners(&self, proxy: usize) -> Vec<(Vec<u8>, usize)> {
        let found = self.0.get(proxy).into_iter();
        let names = found.flat_map(|p| p.listeners.iter());
        names.cloned().zip(0..).collect()
    }

    fn stick_table(&self, proxy: usize) -> Option<(Arc<Table>, u32)> {
        let settings = self.0.get(proxy)?.table.clone()?;
        Some((Table::new(settings), 0))
    }
}
