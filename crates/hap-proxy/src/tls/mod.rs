//! TLS of the `bind` lines: what each serves, made before the start and
//! replaced as a whole when the command line changes a file, the process's
//! counters and session cache, and the handshake of a connection.
//! The rustls side is `hap_tls::server`, the records are `hap_net`'s.
//! C: ssl_sock.c: ssl_sock_prepare_bind_conf(), ssl_sock_init(),
//! ssl_sock_handshake()

mod build;
mod handshake;
mod hello_trace;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hap_config::global::Global;
use hap_config::sections::resolvers::ResolversSections;
use hap_tls::server::{Generated, Server, Sessions, TicketKeys};
use parking_lot::RwLock;

use crate::Owner;
use crate::runtime::Shared;
use crate::session::Session;

pub(crate) use build::served_line;
pub use handshake::Failure;
pub(crate) use handshake::{
    accept, count, count_staple, data, error_of, quic_hello, session_of, subject, too_many,
};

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
    lines: HashMap<(usize, usize), RwLock<Arc<Server>>>,
    /// The files of `tls-ticket-keys` with their keys, the one of number 0
    /// first.
    pub(crate) ticket_files: Vec<(Vec<u8>, Arc<TicketKeys>)>,
    /// What the command line knows and changes of all this.
    pub(crate) certificates: crate::cli::ssl::Certificates,
    /// Those of the `server` lines.
    pub(crate) servers: crate::server::tls::Clients,
    /// Those of the servers of `resolvers` sections, by section and name
    /// server.
    pub(crate) resolvers: crate::server::tls::Clients,
    pub sessions: Arc<Sessions>,
    /// The certificates of `generate-certificates`, of all lines.
    generated: Arc<Generated>,
    pub connections: Arc<Connections>,
}

impl Default for Tls {
    fn default() -> Self {
        Tls {
            lines: HashMap::new(),
            ticket_files: Vec::new(),
            certificates: Default::default(),
            servers: Default::default(),
            resolvers: Default::default(),
            sessions: Arc::new(Sessions::new(0, 0)),
            generated: Arc::new(Generated::new(0)),
            connections: Arc::default(),
        }
    }
}

impl Tls {
    /// Makes what the `tcp@` name servers with `ssl` are connected to with.
    pub fn add_resolvers(
        &mut self,
        global: &Global,
        sections: &ResolversSections,
    ) -> Result<(), String> {
        for (at, section) in sections.list.iter().enumerate() {
            for (number, nameserver) in section.nameservers.iter().enumerate() {
                let Some(server) = nameserver.stream.as_deref() else {
                    continue;
                };
                if server.settings.ssl.enabled != 1 {
                    continue;
                }
                let (proxy, files) = (&section.proxy, &global.tls.store);
                self.resolvers
                    .add(global, proxy, (at, number), server, files)?;
            }
        }
        Ok(())
    }

    /// What a handshake on the line is made with now. It stays as it is
    /// however long the handshake takes.
    pub fn line(&self, frontend: usize, bind: usize) -> Option<Arc<Server>> {
        Some(self.lines.get(&(frontend, bind))?.read().clone())
    }

    /// [`Tls::line`] of a `log-forward` section.
    pub(crate) fn forward_line(&self, section: usize, bind: usize) -> Option<Arc<Server>> {
        self.line(forward_key(section), bind)
    }

    /// Puts `server` where the line is read from: handshakes that begin now
    /// see all of it.
    pub(crate) fn replace(&self, frontend: usize, bind: usize, server: Arc<Server>) {
        if let Some(line) = self.lines.get(&(frontend, bind)) {
            *line.write() = server;
        }
    }
}

/// Where the lines of a `log-forward` section are among those of the
/// frontends, which it is none of. `usize::MAX` stands for the command line's
/// frontend.
fn forward_key(section: usize) -> usize {
    usize::MAX - 1 - section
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
