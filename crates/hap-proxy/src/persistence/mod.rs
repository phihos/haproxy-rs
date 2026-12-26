//! Keeping the requests of a user on one server: cookies, `use-server`,
//! `persist rdp-cookie` and the rules which force or ignore them.
//!
//! What a request says ([`request`]) and what a response gets ([`response`])
//! are pure functions of header values; [`stream`] applies them to a stream.

mod parse;
mod request;
mod response;
pub(crate) mod stream;
#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hap_config::proxy::persistence::{CookieFlags, dynamic_cookie, ip_of};
use hap_config::proxy::{Proxy, Server};
use parking_lot::{Mutex, RwLock};

/// What became of the client's cookie (`TX_CK_*`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientCookie {
    #[default]
    None,
    Invalid,
    Down,
    Valid,
    Expired,
    Old,
    Unused,
}

impl ClientCookie {
    /// As logs show it.
    fn letter(self) -> u8 {
        b"NIDVEOU"[self as usize]
    }
}

/// What the response does with the cookie (`TX_SCK_*`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerCookie {
    #[default]
    None,
    Found,
    Deleted,
    Inserted,
    Replaced,
    Updated,
}

impl ServerCookie {
    fn letter(self) -> u8 {
        b"NPDIRU"[self as usize]
    }
}

/// What persistence knows of one stream.
#[derive(Debug, Default)]
pub(crate) struct Transaction {
    /// `force-persist` (`SF_FORCE_PRST`).
    pub force: bool,
    /// `ignore-persist` (`SF_IGNORE_PRST`).
    pub ignore: bool,
    /// The stream's server is the one its request names (`SF_DIRECT`).
    pub direct: bool,
    /// The server is decided and no choice has been made (`SF_ASSIGNED`).
    pub assigned: bool,
    pub client: ClientCookie,
    pub server: ServerCookie,
    /// The method the request came with was `POST`.
    pub post: bool,
    last_date: i32,
    first_date: i32,
}

impl Transaction {
    /// The two cookie characters of `%tsc`.
    pub fn log_letters(&self) -> [u8; 2] {
        [self.client.letter(), self.server.letter()]
    }
}

/// The cookies of a backend's servers as they are now: commands change the
/// dynamic ones.
pub(crate) struct Cookies {
    values: RwLock<Vec<Option<Arc<[u8]>>>>,
    /// `cookie ... dynamic`
    dynamic: AtomicBool,
    secret: Mutex<Option<Vec<u8>>>,
}

impl Cookies {
    pub fn new(proxy: &Proxy) -> Cookies {
        let persistence = &proxy.persistence;
        let values = proxy
            .servers
            .iter()
            .map(|server| server.settings.cookie.as_deref().map(Arc::from))
            .collect();
        let cookies = Cookies {
            values: RwLock::new(values),
            dynamic: AtomicBool::new(persistence.cookie.flags.contains(CookieFlags::DYNAMIC)),
            secret: Mutex::new(persistence.dynamic_cookie_key.clone()),
        };
        for (at, server) in proxy.servers.iter().enumerate() {
            if let Some(address) = ip_of(server) {
                cookies.generate(
                    at,
                    proxy.servers[at].settings.cookie.is_some(),
                    address,
                    server.address.port as u32,
                );
            }
        }
        cookies
    }

    /// `enable dynamic-cookie backend`, or `set dynamic-cookie-key` with
    /// `key`. The servers get their cookies anew, one after the other, and
    /// `made` hears of each before the next one changes.
    pub fn enable(
        &self,
        proxy: &Proxy,
        servers: &[(usize, IpAddr, u32)],
        key: Option<&[u8]>,
        mut made: impl FnMut(usize),
    ) {
        match key {
            Some(key) => *self.secret.lock() = Some(key.to_vec()),
            None => self.dynamic.store(true, Ordering::Relaxed),
        }
        for &(at, address, port) in servers {
            let configured = proxy.servers[at].settings.cookie.is_some();
            if self.generate(at, configured, address, port) {
                made(at);
            }
        }
    }

    /// The server has another address or port, which a dynamic cookie
    /// follows.
    pub fn moved(&self, proxy: &Proxy, server: usize, address: IpAddr, port: u32) {
        self.generate(
            server,
            proxy.servers[server].settings.cookie.is_some(),
            address,
            port,
        );
    }

    /// The cookie of a server added at run time, at `at`.
    pub fn add(&self, proxy: &Proxy, server: &Server, at: usize) {
        let cookie = server.settings.cookie.as_deref().map(Arc::from);
        self.values.write().push(cookie);
        if let Some(address) = ip_of(server) {
            let configured = server.settings.cookie.is_some();
            self.generate(at, configured, address, server.address.port as u32);
        }
        debug_assert_eq!(proxy.servers.len(), at);
    }

    /// `disable dynamic-cookie backend`: only the configured cookies stay.
    pub fn disable(&self, proxy: &Proxy) {
        self.dynamic.store(false, Ordering::Relaxed);
        let mut values = self.values.write();
        for (value, server) in values.iter_mut().zip(&proxy.servers) {
            if server.settings.cookie.is_none() {
                *value = None;
            }
        }
    }

    /// The cookie of `server`.
    pub fn of(&self, server: usize) -> Option<Arc<[u8]>> {
        self.values.read().get(server).cloned().flatten()
    }

    /// Makes the dynamic cookie of a server which has none of its own.
    /// C: server.c: srv_set_dyncookie()
    fn generate(&self, at: usize, configured: bool, address: IpAddr, port: u32) -> bool {
        if configured || !self.dynamic.load(Ordering::Relaxed) {
            return false;
        }
        let secret = self.secret.lock();
        let Some(secret) = secret.as_deref() else {
            return false;
        };
        let cookie = dynamic_cookie(secret, address, port);
        self.values.write()[at] = Some(Arc::from(&cookie[..]));
        true
    }

    /// Whether the server's cookie is one made from its address.
    pub fn is_dynamic(&self, proxy: &Proxy, server: usize) -> bool {
        self.dynamic.load(Ordering::Relaxed) && proxy.servers[server].settings.cookie.is_none()
    }
}
