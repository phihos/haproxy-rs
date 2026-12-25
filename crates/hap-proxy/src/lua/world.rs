//! The proxies and servers as scripts ask about them: from the configuration while the scripts are loaded,
//! from what the threads share once they run.

use std::sync::{Arc, Weak};

use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Proxy, Server};
use hap_config::sections::mailers::MailerSection;
use hap_core::addr::Address;
use hap_lua::api::{MailersInfo, ProxyInfo, ServerInfo, World};

use crate::runtime::Shared;
use crate::server::state::{self, ServerState};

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

/// The world of `register_init`: the servers as the configuration declares them.
struct Configured {
    proxies: Vec<Option<(ProxyInfo, Vec<ServerInfo>)>>,
    mailers: Mailers,
}

pub fn config_world(proxies: &[Proxy], mailers: Mailers) -> Arc<dyn World> {
    let of = |proxy: &Proxy| {
        let states: Vec<ServerState> = proxy.servers.iter().map(ServerState::new).collect();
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
    let proxies = proxies.iter().map(|p| listed(p).then(|| of(p))).collect();
    Arc::new(Configured { proxies, mailers })
}

impl World for Configured {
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
}

/// The world while the threads run.
pub(super) struct Running {
    pub shared: Weak<Shared>,
    pub mailers: Mailers,
}

impl World for Running {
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
        info.present = proxy.servers.live().any(|(n, _)| n == number);
        Some(info)
    }

    fn mailers(&self, proxy: usize) -> Option<Arc<MailersInfo>> {
        self.mailers.get(proxy)?.clone()
    }
}
