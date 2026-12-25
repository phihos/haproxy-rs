//! TLS of the `bind` lines: what each serves, made before the start, the
//! process's counters and session cache, and the handshake of a connection.
//! The rustls side is `hap_tls::server`, the records are `hap_net`'s.
//! C: ssl_sock.c: ssl_sock_prepare_bind_conf(), ssl_sock_init(),
//! ssl_sock_handshake()

mod build;
mod handshake;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hap_tls::server::{Server, Sessions};

use crate::Owner;
use crate::runtime::Shared;
use crate::session::Session;

pub use handshake::Failure;
pub(crate) use handshake::{accept, error_of};

/// The TLS connections of the process (`global.sslconns`).
#[derive(Debug, Default)]
pub struct Connections {
    pub current: AtomicU32,
    pub total: AtomicU64,
    /// `maxsslconn`; 0 is no limit.
    pub limit: AtomicU32,
}

/// One connection in [`Connections`].
pub struct Permit(Arc<Connections>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.current.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Connections {
    /// `increment_sslconn()`
    pub fn take(self: &Arc<Self>) -> Option<Permit> {
        let limit = self.limit.load(Ordering::Relaxed);
        self.current
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (limit == 0 || n < limit).then(|| n + 1)
            })
            .ok()?;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(Permit(self.clone()))
    }
}

/// What all `bind` lines with TLS serve.
#[derive(Debug)]
pub struct Tls {
    /// By frontend and line.
    lines: HashMap<(usize, usize), Server>,
    /// Those of the `server` lines.
    pub(crate) servers: crate::server::tls::Clients,
    pub sessions: Arc<Sessions>,
    pub connections: Arc<Connections>,
}

impl Default for Tls {
    fn default() -> Self {
        Tls {
            lines: HashMap::new(),
            servers: Default::default(),
            sessions: Arc::new(Sessions::new(0, 0)),
            connections: Arc::default(),
        }
    }
}

impl Tls {
    pub fn line(&self, frontend: usize, bind: usize) -> Option<&Server> {
        self.lines.get(&(frontend, bind))
    }
}

/// Whether the `bind` line of the session has TLS (`conn_is_ssl()` of its
/// listener), which `%ft` marks.
pub(crate) fn on_line(shared: &Shared, session: &Session) -> bool {
    match shared.listeners.get(session.socket).map(|l| l.owner) {
        Some(Owner::Frontend { proxy, bind }) => shared.proxies[proxy]
            .binds
            .get(bind)
            .is_some_and(|line| line.tls.enabled),
        _ => false,
    }
}
