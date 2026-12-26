//! TLS to servers: what each `server` line with `ssl` is connected to with,
//! made before the start, and the handshake of a new connection, ahead of
//! which nothing of a request is sent. The rustls side is `hap_tls::client`,
//! the records are `hap_net`'s.
//! C: ssl_sock.c: ssl_sock_prepare_srv_ctx(), ssl_sock_init(),
//! ssl_sock_handshake(); backend.c: connect_server()

use hap_core::slots::Slots;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use hap_config::global::{Global, ServerVerify};
use hap_config::proxy::checks::{Action, CheckTarget, Connect};
use hap_config::proxy::server::{SslSettings, Verify, Websocket};
use hap_config::proxy::{Mode, Proxy, Server};
use hap_net::{ErrorCode, HandshakeError, Transcript, Transport};
use hap_sample::{SmpType, opt};
use hap_tls::client::{Client, Connect as Prepared, Handshake, Reason, ServerSpec};
use hap_tls::connection::ConnectionData;
use hap_tls::server::Keys;
use hap_tls::store::{CaFile, CertificateData, Store};
use parking_lot::RwLock;
use rustls::{CommonState, HandshakeKind};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::Failure;
use crate::runtime::Shared;
use crate::stream::Stream;

/// The clients of the `server` lines with `ssl`, by backend and server.
#[derive(Debug, Default)]
pub struct Clients {
    traffic: Made<(usize, usize)>,
    /// Those of WebSockets which offer another protocol.
    websockets: Made<(usize, usize)>,
    /// Those of health checks, which offer protocols of their own.
    checks: Made<(usize, usize, Vec<u8>)>,
}

/// `default_quic_ciphersuites` and `default_quic_curves`.
const QUIC_SUITES: &[u8] = b"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:\
TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256";
const QUIC_CURVES: &[u8] = b"X25519:P-256:P-384:P-521:X25519MLKEM768";

/// Clients by whom they are for: a commit makes them anew and a server added
/// at run time has its own put in.
type Made<K> = RwLock<HashMap<K, Arc<Client>>>;

/// The files a client is made of: those of the configuration, or what the
/// command line has put in their place.
pub(crate) trait Material {
    fn ca_file(&self, path: &[u8]) -> Option<&CaFile>;
    fn certificate(&self, path: &[u8]) -> Option<&CertificateData>;
}

impl Material for Store {
    fn ca_file(&self, path: &[u8]) -> Option<&CaFile> {
        Store::ca_file(self, path).map(Arc::as_ref)
    }

    fn certificate(&self, path: &[u8]) -> Option<&CertificateData> {
        Store::certificate(self, path).map(Arc::as_ref)
    }
}

/// The clients of one server, made anew: of its traffic and of its checks by
/// what they offer.
pub(crate) struct Remade {
    traffic: Option<Client>,
    websocket: Option<Client>,
    checks: Vec<(Vec<u8>, Client)>,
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

/// What a connection for a WebSocket offers in place of the server's list, if
/// that differs (`conn_update_alpn`): HTTP/1.1 where the list has it, or what
/// `ws` forces.
fn websocket_alpn(ws: Websocket, wire: Option<&[u8]>) -> Option<&'static [u8]> {
    let listed = protocols(wire?);
    let forced: &[u8] = match ws {
        Websocket::Auto => {
            if listed.len() < 2 || !listed.iter().any(|n| n == b"http/1.1") {
                return None;
            }
            b"\x08http/1.1"
        }
        Websocket::H1 => b"\x08http/1.1",
        Websocket::H2 => b"\x02h2",
    };
    Some(forced)
}

fn client(
    global: &Global,
    server: &Server,
    offered: Option<&[u8]>,
    files: &dyn Material,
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
        Some(path) => files
            .ca_file(path)
            .map(Some)
            .ok_or("a CA or CRL file which could not be loaded"),
        None => Ok(None),
    };
    let certificate = match &ssl.client_crt {
        Some(path) => Some(
            files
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
    let alpn = offered.map(protocols).unwrap_or_default();
    // `ssl_sock_init_srv()`: what a QUIC server has without a list of its
    // own or of the global section.
    let quic = server.settings.quic;
    let ciphersuites = ssl.ciphersuites.as_deref();
    let curves = ssl.curves.as_deref();
    let max_record = [global.ssl.hard_max_record, global.ssl.max_record]
        .into_iter()
        .filter(|&n| n > 0)
        .min()
        .unwrap_or(0);
    Client::new(ServerSpec {
        tls12,
        tls13,
        ciphers: ssl.ciphers.as_deref(),
        ciphersuites: ciphersuites.or(quic.then_some(QUIC_SUITES)),
        groups: curves.or(quic.then_some(QUIC_CURVES)),
        sigalgs: ssl.sigalgs.as_deref(),
        client_sigalgs: ssl.client_sigalgs.as_deref(),
        alpn: &alpn,
        verify,
        verify_host: ssl.verify_host.as_deref(),
        ca_file: file(&ssl.ca_file)?,
        crl_file: file(&ssl.crl_file)?,
        certificate,
        security_level: store.options.security_level,
        skip_self_issued_ca: global.ssl.skip_self_issued_ca,
        max_record,
        reuse: !ssl.no_reuse,
        tickets: !ssl.no_tickets,
        quic,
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
        let clients = Clients::default();
        for (at, proxy) in proxies.iter().enumerate() {
            if proxy.disabled {
                continue;
            }
            for (number, server) in proxy.servers.iter().enumerate() {
                clients.add(global, proxy, (at, number), server, &global.tls.store)?;
            }
        }
        Ok(clients)
    }

    /// Makes the clients of the server `at` of `proxy`. One which does not use
    /// TLS but took `ssl` from a `default-server` gets one too, for
    /// `set server ... ssl on`.
    pub(crate) fn add(
        &self,
        global: &Global,
        proxy: &Proxy,
        at: (usize, usize),
        server: &Server,
        files: &dyn Material,
    ) -> Result<(), String> {
        let refused = |why: String| {
            format!(
                "Proxy '{}': cannot serve server '{}' at [{}:{}]: {why}.",
                String::from_utf8_lossy(&proxy.name),
                String::from_utf8_lossy(&server.name),
                String::from_utf8_lossy(&server.file),
                server.line
            )
        };
        if used(server) || server.settings.ssl.inherited {
            let offered = server.settings.ssl.alpn.as_deref();
            let made = client(global, server, offered, files).map_err(refused)?;
            self.traffic.write().insert(at, Arc::new(made));
            let ws = server.settings.websocket;
            if proxy.mode == Mode::Http
                && let Some(offered) = websocket_alpn(ws, offered)
            {
                let made = client(global, server, Some(offered), files).map_err(refused)?;
                self.websockets.write().insert(at, Arc::new(made));
            }
        }
        for offered in connects(server).filter_map(|c| check_alpn(server, c)) {
            let key = (at.0, at.1, offered.to_vec());
            if let Entry::Vacant(entry) = self.checks.write().entry(key) {
                let offered = (!offered.is_empty()).then_some(offered);
                let made = client(global, server, offered, files).map_err(refused)?;
                entry.insert(Arc::new(made));
            }
        }
        Ok(())
    }
}

impl Clients {
    /// What connections to the server for its traffic are made with.
    pub(crate) fn of_traffic(&self, backend: usize, server: usize) -> Option<Arc<Client>> {
        self.traffic.read().get(&(backend, server)).cloned()
    }

    /// What a check of the server offering `alpn` connects with.
    pub fn of_check(&self, backend: usize, server: usize, alpn: &[u8]) -> Option<Arc<Client>> {
        let checks = self.checks.read();
        checks.get(&(backend, server, alpn.to_vec())).cloned()
    }

    /// What connections to the server are made with from now on, nothing
    /// being replaced yet. The error says why it cannot be made.
    pub(crate) fn remake(
        &self,
        global: &Global,
        proxies: &Slots<Proxy>,
        backend: usize,
        number: usize,
        files: &dyn Material,
    ) -> Result<Remade, String> {
        let server = &proxies[backend].servers[number];
        let traffic = self
            .traffic
            .read()
            .contains_key(&(backend, number))
            .then(|| {
                let offered = server.settings.ssl.alpn.as_deref();
                client(global, server, offered, files)
            })
            .transpose()?;
        let websocket = self
            .websockets
            .read()
            .contains_key(&(backend, number))
            .then(|| {
                let offered = server.settings.ssl.alpn.as_deref();
                let offered = websocket_alpn(server.settings.websocket, offered);
                client(global, server, offered, files)
            })
            .transpose()?;
        let offered: Vec<_> = self
            .checks
            .read()
            .keys()
            .filter(|(b, s, _)| (*b, *s) == (backend, number))
            .map(|(_, _, alpn)| alpn.clone())
            .collect();
        let checks = offered
            .into_iter()
            .map(|alpn| {
                let offered = (!alpn.is_empty()).then_some(alpn.as_slice());
                let made = client(global, server, offered, files)?;
                Ok((alpn, made))
            })
            .collect::<Result<_, String>>()?;
        Ok(Remade {
            traffic,
            websocket,
            checks,
        })
    }

    /// Puts what [`Clients::remake`] has made in place. Sessions made with
    /// the clients before are not offered again.
    pub(crate) fn replace(&self, backend: usize, server: usize, remade: Remade) {
        let at = (backend, server);
        if let (Some(client), Some(made)) = (self.traffic.write().get_mut(&at), remade.traffic) {
            *client = Arc::new(made);
        }
        if let (Some(client), Some(made)) = (self.websockets.write().get_mut(&at), remade.websocket)
        {
            *client = Arc::new(made);
        }
        for (alpn, made) in remade.checks {
            if let Some(client) = self.checks.write().get_mut(&(backend, server, alpn)) {
                *client = Arc::new(made);
            }
        }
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
    let clients = &shared.tls.servers;
    let at = (backend, server);
    // `set server ... ssl off`
    if shared.states[backend].servers[server].use_ssl() != 1 {
        return None;
    }
    let client = stream
        .websocket
        .then(|| clients.websockets.read().get(&at).cloned())
        .flatten()
        .or_else(|| clients.traffic.read().get(&at).cloned())?;
    let name = shared.proxies[backend].servers[server]
        .sni
        .as_ref()
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec());
    Some(Attempt::new(
        shared,
        (backend, server),
        &client,
        name.as_deref(),
        header,
    ))
}

/// The same for a connection no stream asks for, with TLS as configured and
/// `name` for the server's.
pub fn attempt_alone(
    shared: &Arc<Shared>,
    at: (usize, usize),
    name: Option<&[u8]>,
    header: &[u8],
) -> Option<Attempt> {
    if shared.states[at.0].servers[at.1].use_ssl() != 1 {
        return None;
    }
    let client = shared.tls.servers.of_traffic(at.0, at.1)?;
    Some(Attempt::new(shared, at, &client, name, header))
}

impl Attempt {
    fn new(
        shared: &Arc<Shared>,
        (backend, server): (usize, usize),
        client: &Client,
        name: Option<&[u8]>,
        header: &[u8],
    ) -> Attempt {
        Attempt {
            shared: shared.clone(),
            backend,
            server,
            connect: client.connect(name),
            header: header.to_vec(),
            transcript: Transcript::default(),
            keys: Some(Arc::default()),
            error: ErrorCode::None,
            reason: None,
            refused: false,
        }
    }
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
            return Err(self.refusal(error));
        }
        transport.set_tls_guard(Box::new(permit));
        let resumed = transport
            .tls()
            .is_some_and(|c| c.handshake_kind() == Some(HandshakeKind::Resumed));
        self.count(Some(resumed));
        Ok(())
    }

    /// The TLS side of a QUIC connection, which its transport drives, with
    /// our transport parameters `params`.
    pub(crate) fn quic(
        &mut self,
        version: rustls::quic::Version,
        params: Vec<u8>,
    ) -> Result<rustls::quic::ClientConnection, rustls::Error> {
        let config = match &self.keys {
            Some(keys) => self.connect.logging(keys.clone()),
            None => self.connect.config.clone(),
        };
        let name = self.connect.name.clone();
        self.connect.offer();
        rustls::quic::ClientConnection::new(config, version, name, params)
    }

    /// What became of the handshake of [`Attempt::quic`]: what it saw, and
    /// its connection once it has completed, else why it failed if TLS was
    /// the reason.
    pub(crate) fn quic_done(
        &mut self,
        transcript: Transcript,
        completed: Option<&CommonState>,
        failed: Option<&rustls::Error>,
    ) -> Option<Failure> {
        self.transcript = transcript;
        let unwanted = |tls: &&CommonState| {
            let suite = tls.negotiated_cipher_suite().map(|s| s.suite());
            self.connect.unwanted.is_none() || suite != self.connect.unwanted
        };
        if let Some(tls) = completed.filter(unwanted) {
            self.count(Some(tls.handshake_kind() == Some(HandshakeKind::Resumed)));
            return None;
        }
        self.connect.failed();
        self.count(None);
        self.error = ErrorCode::SslHandshake;
        Some(match failed {
            Some(error) => self.refusal(error),
            None => Failure::Refused,
        })
    }

    /// The failure a handshake which TLS refused comes to.
    fn refusal(&mut self, error: &rustls::Error) -> Failure {
        self.reason = Reason::of(error, &self.transcript.received);
        match hap_tls::client::name_mismatch(error) {
            Some(true) => {
                self.error = ErrorCode::SslMismatchSni;
                Failure::WrongName
            }
            Some(false) => {
                self.error = ErrorCode::SslMismatch;
                Failure::Refused
            }
            None => Failure::Refused,
        }
    }

    /// `conn->err_code` after [`Attempt::run`] has failed.
    pub fn error(&self) -> ErrorCode {
        self.error
    }

    /// What `ssl_bc_*` and `ssl_s_*` are told of the connection, `transport`
    /// if the handshake has completed. `None` if it never had TLS.
    pub fn data(&self, transport: Option<&Transport>, pending: bool) -> Option<ConnectionData> {
        self.data_of(transport.and_then(Transport::tls).map(|c| &**c), pending)
    }

    /// [`Attempt::data`] for a connection which is not on a transport.
    pub(crate) fn data_of(
        &self,
        connection: Option<&CommonState>,
        pending: bool,
    ) -> Option<ConnectionData> {
        if self.refused {
            return None;
        }
        let mut data = self.connect.data(Handshake {
            sent: &self.transcript.sent,
            received: &self.transcript.received,
            connection,
            keys: self.keys.as_deref(),
            keylog: self.shared.global.ssl.keylog,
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
    fn websockets_offer_what_the_server_line_allows() {
        let both = b"\x02h2\x08http/1.1";
        let h1: &[u8] = b"\x08http/1.1";
        assert_eq!(websocket_alpn(Websocket::Auto, Some(both)), Some(h1));
        assert_eq!(websocket_alpn(Websocket::Auto, Some(b"\x02h2")), None);
        assert_eq!(
            websocket_alpn(Websocket::H2, Some(h1)),
            Some(&b"\x02h2"[..])
        );
        assert_eq!(websocket_alpn(Websocket::H1, None), None);
    }
}
