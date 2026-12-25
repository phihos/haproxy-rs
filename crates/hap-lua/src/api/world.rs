//! What a script can ask about the proxies and their servers. A proxy is known by its number among the
//! proxies, a server by that of its proxy and its own, neither of which is used again.

use std::sync::Arc;

/// The proxies of the process.
pub trait World: Send + Sync {
    /// Those a script can list, in the order of their declaration.
    fn proxies(&self) -> Vec<usize>;
    fn proxy(&self, proxy: usize) -> Option<ProxyInfo>;
    /// The servers of a proxy, in their order.
    fn servers(&self, proxy: usize) -> Vec<usize>;
    /// Also of a server which has been removed.
    fn server(&self, proxy: usize, server: usize) -> Option<ServerInfo>;
    /// What `email-alert` says of a proxy, if it names a `mailers` section.
    fn mailers(&self, proxy: usize) -> Option<Arc<MailersInfo>>;
}

#[derive(Debug, Clone, Default)]
pub struct ProxyInfo {
    pub name: Vec<u8>,
    pub uuid: u32,
    pub frontend: bool,
    pub backend: bool,
    /// `proxy_mode_str`
    pub mode: &'static str,
    /// Servers in use and backup servers (`srv_act`, `srv_bck`).
    pub active: u32,
    pub backups: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub name: Vec<u8>,
    pub puid: u32,
    pub rid: u32,
    pub backup: bool,
    pub dynamic: bool,
    pub draining: bool,
    pub sessions: u32,
    pub queued: u32,
    pub max_conn: u32,
    pub weight: u32,
    pub tracking: Option<(usize, usize)>,
    /// It has not been removed.
    pub present: bool,
}

/// What `Proxy:get_mailers()` gives.
#[derive(Debug, Clone, Default)]
pub struct MailersInfo {
    /// `option log-health-checks`
    pub track_server_health: bool,
    pub level: u8,
    /// Name and address, the last declared first.
    pub servers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `timeout mail`
    pub timeout: u32,
    pub hostname: Vec<u8>,
    pub from: Vec<u8>,
    pub to: Vec<u8>,
}
