//! TLS to servers: what each `server` line with `ssl` is connected to with,
//! made before the start, and the handshake of a new connection, ahead of
//! which nothing of a request is sent. The rustls side is `hap_tls::client`,
//! the records are `hap_net`'s.
//! C: ssl_sock.c: ssl_sock_prepare_srv_ctx(), ssl_sock_init(),
//! ssl_sock_handshake(); backend.c: connect_server()

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use hap_config::global::{Global, ServerVerify};
use hap_config::proxy::checks::{Action, CheckTarget, Connect};
use hap_config::proxy::server::{SslSettings, Verify};
use hap_config::proxy::{Mode, Proxy, Server};
use hap_net::{ErrorCode, HandshakeError, Transcript, Transport};
use hap_sample::{SmpType, opt};
use hap_tls::client::{Client, Connect as Prepared, Handshake, Reason, ServerSpec};
use hap_tls::connection::ConnectionData;
use hap_tls::server::Keys;
use rustls::HandshakeKind;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::Failure;
use crate::runtime::Shared;
use crate::stream::Stream;

/// The clients of the `server` lines with `ssl`, by backend and server.
#[derive(Debug, Default)]
pub struct Clients {
    traffic: HashMap<(usize, usize), Arc<Client>>,
    /// Those of health checks, which offer protocols of their own.
    checks: HashMap<(usize, usize, Vec<u8>), Arc<Client>>,
}

/// The names of a protocol list in its wire form.
fn protocols(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = wire;
    let mut names = Vec::new();
    while let Some((&length, tail)) = rest.split_first() {
        let Some((name, tail)) = tail.split_at_checked(length.into()) else {
            break;
        };
        names.push(name.to_vec());
        rest = tail;
    }
    names
}

/// What the server is offered with ALPN. HTTP/2 to servers is not there yet:
/// in `mode http` it is left out, and a list of nothing else is refused.
fn alpn(mode: Mode, wire: Option<&[u8]>) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut names = wire.map(protocols).unwrap_or_default();
    if mode == Mode::Http && names.iter().any(|n| n == b"h2") {
        names.retain(|n| n != b"h2");
        if names.is_empty() {
            return Err("'alpn h2' without http/1.1 (HTTP/2 is not served yet)");
        }
    }
    Ok(names)
}

fn client(
    global: &Global,
    proxy: &Proxy,
    server: &Server,
    offered: Option<&[u8]>,
) -> Result<Client, String> {
    let ssl: &SslSettings = &server.settings.ssl;
    // It selects among OpenSSL's providers, which are not there.
    if global.ssl.property_query.is_some() {
        return Err("'ssl-propquery'".to_string());
    }
    if ssl.npn.is_some() {
        return Err("'npn' (rustls has ALPN only)".to_string());
    }
    if ssl.post_handshake_auth {
        return Err("'pha' (rustls does not offer it)".to_string());
    }
    let store = &global.tls.store;
    // What a line names has to be there: verification must not go on without
    // it.
    let file = |path: &Option<Vec<u8>>| match path.as_deref() {
        Some(path) => store
            .ca_file(path)
            .map(Some)
            .ok_or("a CA or CRL file which could not be loaded"),
        None => Ok(None),
    };
    let certificate = match &ssl.client_crt {
        Some(path) => Some(
            store
                .certificate(path)
                .ok_or("a certificate which could not be loaded")?,
        ),
        None => None,
    };
    let verify = match ssl.verify {
        Verify::Required => true,
        Verify::None => false,
        Verify::Unset => global.ssl_server_verify == ServerVerify::Required,
    };
    let (tls12, tls13) = ssl.versions.served();
    let alpn = alpn(proxy.mode, offered)?;
    let max_record = [global.ssl.hard_max_record, global.ssl.max_record]
        .into_iter()
        .filter(|&n| n > 0)
        .min()
        .unwrap_or(0);
    Client::new(ServerSpec {
        tls12,
        tls13,
        ciphers: ssl.ciphers.as_deref(),
        ciphersuites: ssl.ciphersuites.as_deref(),
        groups: ssl.curves.as_deref(),
        sigalgs: ssl.sigalgs.as_deref(),
        client_sigalgs: ssl.client_sigalgs.as_deref(),
        alpn: &alpn,
        verify,
        verify_host: ssl.verify_host.as_deref(),
        ca_file: file(&ssl.ca_file)?.map(Arc::as_ref),
        crl_file: file(&ssl.crl_file)?.map(Arc::as_ref),
        certificate: certificate.map(Arc::as_ref),
        security_level: store.options.security_level,
        skip_self_issued_ca: global.ssl.skip_self_issued_ca,
        max_record,
        reuse: !ssl.no_reuse,
        tickets: !ssl.no_tickets,
    })
    .map_err(|why| why.to_string())
}

/// The protocols a `connect` step of the server's check offers: its own, else
/// for a default one `check-alpn`, else the server's. `None` without TLS.
pub fn check_alpn<'a>(server: &'a Server, connect: &'a Connect) -> Option<&'a [u8]> {
    let check = server.check.as_ref()?;
    if !(connect.tls || connect.default && check.tls) {
        return None;
    }
    let own = connect.alpn.as_deref();
    let check = check.alpn.as_deref().filter(|_| connect.default);
    Some(
        own.or(check)
            .or(server.settings.ssl.alpn.as_deref())
            .unwrap_or_default(),
    )
}

/// The `connect` steps of a server's check.
fn connects(server: &Server) -> impl Iterator<Item = &Connect> {
    let target = server.check.as_ref().map(|check| &check.target);
    let steps = match target {
        Some(CheckTarget::Rules(rules)) => rules.steps.as_slice(),
        _ => &[],
    };
    steps.iter().filter_map(|step| match &step.action {
        Action::Connect(connect) => Some(&**connect),
        _ => None,
    })
}

/// Whether a server is connected to with TLS.
fn used(server: &Server) -> bool {
    server.settings.ssl.enabled == 1
}

impl Clients {
    /// The error is what the start says.
    pub fn new(global: &Global, proxies: &[Proxy]) -> Result<Clients, String> {
        let mut clients = Clients::default();
        for (at, proxy) in proxies.iter().enumerate() {
            if proxy.disabled {
                continue;
            }
            for (number, server) in proxy.servers.iter().enumerate() {
                let refused = |why: String| {
                    format!(
                        "Proxy '{}': cannot serve server '{}' at [{}:{}]: {why}.",
                        String::from_utf8_lossy(&proxy.name),
                        String::from_utf8_lossy(&server.name),
                        String::from_utf8_lossy(&server.file),
                        server.line
                    )
                };
                if used(server) {
                    let offered = server.settings.ssl.alpn.as_deref();
                    let made = client(global, proxy, server, offered).map_err(refused)?;
                    clients.traffic.insert((at, number), Arc::new(made));
                }
                for offered in connects(server).filter_map(|c| check_alpn(server, c)) {
                    let key = (at, number, offered.to_vec());
                    if let Entry::Vacant(entry) = clients.checks.entry(key) {
                        let offered = (!offered.is_empty()).then_some(offered);
                        let made = client(global, proxy, server, offered).map_err(refused)?;
                        entry.insert(Arc::new(made));
                    }
                }
            }
        }
        Ok(clients)
    }
}

impl Clients {
    /// What a check of the server offering `alpn` connects with.
    pub fn of_check(&self, backend: usize, server: usize, alpn: &[u8]) -> Option<Arc<Client>> {
        self.checks.get(&(backend, server, alpn.to_vec())).cloned()
    }
}

/// What a stream's connection to a server is made with, and what is seen of
/// the handshake.
pub struct Attempt {
    shared: Arc<Shared>,
    backend: usize,
    server: usize,
    connect: Prepared,
    /// The PROXY protocol header, which goes first.
    header: Vec<u8>,
    transcript: Transcript,
    /// With `tune.ssl.keylog`.
    keys: Option<Arc<Keys>>,
    /// Why it failed: for `bc_err`, and for `ssl_bc_err` if OpenSSL would
    /// say something.
    error: ErrorCode,
    reason: Option<Reason>,
    /// `maxsslconn` let it have no TLS.
    refused: bool,
}

/// What `stream` needs for a connection to `server`, if that has TLS.
pub fn attempt(
    shared: &Arc<Shared>,
    stream: &mut Stream<'_>,
    server: usize,
    header: &[u8],
) -> Option<Attempt> {
    let backend = stream.backend;
    let client = shared.tls.servers.traffic.get(&(backend, server))?.clone();
    let name = shared.proxies[backend].servers[server]
        .sni
        .as_ref()
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec());
    Some(Attempt {
        shared: shared.clone(),
        backend,
        server,
        connect: client.connect(name.as_deref()),
        header: header.to_vec(),
        transcript: Transcript::default(),
        keys: shared.global.ssl.keylog.then(Arc::default),
        error: ErrorCode::None,
        reason: None,
        refused: false,
    })
}

impl Attempt {
    /// Sends the PROXY header and does the handshake. Once it has succeeded
    /// the transport carries the data inside.
    pub async fn run(
        &mut self,
        transport: &mut Transport,
        header_limit: Option<Duration>,
    ) -> Result<(), Failure> {
        if !self.header.is_empty() {
            let write = transport.write_all(&self.header);
            let written = match header_limit {
                Some(limit) => timeout(limit, write)
                    .await
                    .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
                None => write.await,
            };
            if let Err(error) = written {
                self.error = ErrorCode::from_errno(error.raw_os_error().unwrap_or_default());
                return Err(Failure::Refused);
            }
        }
        // `maxsslconn` counts the connections of both sides.
        let Some(permit) = self.shared.tls.connections.take() else {
            self.refused = true;
            self.error = ErrorCode::SslTooMany;
            return Err(Failure::Refused);
        };
        let config = match &self.keys {
            Some(keys) => self.connect.logging(keys.clone()),
            None => self.connect.config.clone(),
        };
        let name = self.connect.name.clone();
        self.connect.offer();
        let result = transport
            .connect_tls(config, name, &mut self.transcript)
            .await;
        if let Err(error) = result {
            self.connect.failed();
            self.count(None);
            self.error = ErrorCode::SslHandshake;
            let HandshakeError::Tls { error, .. } = &error else {
                return Err(Failure::Refused);
            };
            self.reason = Reason::of(error, &self.transcript.received);
            return Err(match hap_tls::client::name_mismatch(error) {
                Some(true) => {
                    self.error = ErrorCode::SslMismatchSni;
                    Failure::WrongName
                }
                Some(false) => {
                    self.error = ErrorCode::SslMismatch;
                    Failure::Refused
                }
                None => Failure::Refused,
            });
        }
        transport.set_tls_guard(Box::new(permit));
        let resumed = transport
            .tls()
            .is_some_and(|c| c.handshake_kind() == Some(HandshakeKind::Resumed));
        self.count(Some(resumed));
        Ok(())
    }

    /// `conn->err_code` after [`Attempt::run`] has failed.
    pub fn error(&self) -> ErrorCode {
        self.error
    }

    /// What `ssl_bc_*` and `ssl_s_*` are told of the connection, `transport`
    /// if the handshake has completed. `None` if it never had TLS.
    pub fn data(&self, transport: Option<&Transport>, pending: bool) -> Option<ConnectionData> {
        if self.refused {
            return None;
        }
        let mut data = self.connect.data(Handshake {
            sent: &self.transcript.sent,
            received: &self.transcript.received,
            connection: transport.and_then(Transport::tls),
            keys: self.keys.as_deref(),
        });
        data.pending = pending && !data.established;
        if let Some(reason) = self.reason {
            let (code, text) = crate::tls::error_of(reason);
            data.error = code;
            data.error_text = Some(text);
        }
        Some(data)
    }

    /// The handshakes of the backend and the server, and the keys made
    /// (`ssl_sock_update_counters()`).
    fn count(&self, resumed: Option<bool>) {
        let state = &self.shared.states[self.backend];
        for counters in [&state.back, &state.servers[self.server].counters] {
            let mut counters = counters.lock();
            match resumed {
                None => counters.ssl_failed_handshakes += 1,
                Some(true) => counters.ssl_reused_sessions += 1,
                Some(false) => counters.ssl_sessions += 1,
            }
        }
        if resumed == Some(false) {
            let now = self.shared.clock.now();
            self.shared.totals.lock().ssl_be_key_rate.count(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http2_is_not_offered_in_http_mode() {
        let both = b"\x02h2\x08http/1.1";
        let http1 = vec![b"http/1.1".to_vec()];
        assert_eq!(alpn(Mode::Http, Some(both)), Ok(http1));
        assert!(alpn(Mode::Http, Some(b"\x02h2")).is_err());
        let tcp = alpn(Mode::Tcp, Some(both)).map(|names| names.len());
        assert_eq!(tcp, Ok(2));
        assert_eq!(alpn(Mode::Http, None), Ok(Vec::new()));
    }
}
