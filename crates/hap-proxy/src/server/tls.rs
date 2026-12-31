//! TLS to servers: what each `server` line with `ssl` is connected to with,
//! made before the start, and the handshake of a new connection. Nothing of a
//! request is sent ahead of it, but with early data (`allow-0rtt`), when the
//! handshake goes on while the stream has the connection. The rustls side is
//! `hap_tls::client`, the records are `hap_net`'s.
//! C: ssl_sock.c: ssl_sock_prepare_srv_ctx(), ssl_sock_init(),
//! ssl_sock_handshake(); backend.c: connect_server()

use crate::trace::ssl::{self, event, level};
use hap_core::slots::Slots;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hap_config::global::{Global, ServerVerify};
use hap_config::proxy::checks::{Action, CheckTarget, Connect};
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::server::{SslSettings, Verify, Websocket};
use hap_config::proxy::{Mode, Proxy, Server};
use hap_net::{Ended, ErrorCode, HandshakeError, Outcome, Transcript, Transport, Without};
use hap_quic::connection::early_parameters;
use hap_quic::transport_params::TransportParameters;
use hap_sample::{SmpType, opt};
use hap_tls::client::{Client, Connect as Prepared, Handshake, Reason, ServerSpec};
use hap_tls::connection::ConnectionData;
use hap_tls::server::Keys;
use hap_tls::store::{CaFile, CertificateData, Store};
use parking_lot::{Mutex, RwLock};
use rustls::{CommonState, HandshakeKind};
use tokio::io::AsyncWriteExt;
use crate::runtime::timer::timeout;

use super::Failure;
use crate::h2::backend::Setup;
use crate::runtime::Shared;
use crate::server::idle::Key;
use crate::stream::Stream;

/// The clients of the `server` lines with `ssl`, by backend and server.
#[derive(Debug, Default)]
pub struct Clients {
    traffic: Made<(usize, usize)>,
    /// Those of WebSockets which offer another protocol.
    websockets: Made<(usize, usize)>,
    /// Those of health checks, which offer protocols of their own.
    checks: Made<(usize, usize, Vec<u8>)>,
    /// What a server with `allow-0rtt` has agreed to by ALPN, and for which
    /// connections: the multiplexer of the next one which is alike is chosen
    /// by it before its handshake (`path_params`).
    negotiated: RwLock<Negotiated>,
    /// The servers removed whose clients are still there, oldest first.
    removed: Mutex<VecDeque<Removed>>,
}

/// A server, and the protocol lists of its checks.
type Removed = ((usize, usize), Vec<Vec<u8>>);

/// How many removed servers keep their clients.
const KEPT_REMOVED: usize = 64;

/// By backend and server.
type Negotiated = HashMap<(usize, usize), (Key, Kept)>;

/// What a server has said of itself (`path_params`).
#[derive(Debug, Clone)]
pub(crate) struct Kept {
    pub protocol: Vec<u8>,
    /// Over QUIC, what may be sent ahead of its next handshake.
    pub parameters: Option<TransportParameters>,
    /// The server's state when it said so ([`standing`]).
    since: (u64, u64),
}

/// What tells whether a server has gone down or come back since: C forgets
/// what it has said then (`srv_reset_path_parameters()`).
fn standing(shared: &Shared, at: (usize, usize)) -> (u64, u64) {
    let counters = shared.states[at.0].servers[at.1].counters.lock();
    (counters.down_transitions, counters.last_change)
}

/// What a handshake which began with early data has come to, there once it
/// has ended.
pub(crate) type Late = Arc<Overtaken>;

#[derive(Debug, Default)]
pub(crate) struct Overtaken {
    pub end: OnceLock<LateOutcome>,
    /// Early data has gone ahead, which was not yet known when the
    /// connection was handed to its stream.
    pub ahead: AtomicBool,
}

/// The end of such a handshake.
#[derive(Debug)]
pub(crate) struct LateOutcome {
    pub data: Arc<ConnectionData>,
    /// `conn->err_code`; [`ErrorCode::SslEarlyFailed`] if the server has not
    /// taken the early data.
    pub error: ErrorCode,
}

/// `default_quic_ciphersuites` and `default_quic_curves`.
const QUIC_SUITES: &[u8] = b"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:\
TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256";
pub(crate) const QUIC_CURVES: &[u8] = b"X25519:P-256:P-384:P-521:X25519MLKEM768";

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
    check: bool,
) -> Result<Client, String> {
    let ssl: &SslSettings = &server.settings.ssl;
    // It selects among OpenSSL's providers, which are not there.
    if global.ssl.property_query.is_some() {
        return Err("'ssl-propquery'".to_string());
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
    hap_net::limit_key_updates(global.ssl.keyupdate_rate_limit);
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
        check,
        tickets: !ssl.no_tickets,
        quic,
    })
    .map(|client| match ssl.ktls && global.tune.ktls && !quic {
        true => client.hand_to_kernel(),
        false => client,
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
            let made = client(global, server, offered, files, false).map_err(refused)?;
            let traffic = Arc::new(made);
            self.traffic.write().insert(at, traffic.clone());
            let ws = server.settings.websocket;
            if proxy.mode == Mode::Http
                && let Some(offered) = websocket_alpn(ws, offered)
            {
                let made = client(global, server, Some(offered), files, false).map_err(refused)?;
                let made = made.sharing(&traffic);
                self.websockets.write().insert(at, Arc::new(made));
            }
        }
        for offered in connects(server).filter_map(|c| check_alpn(server, c)) {
            let key = (at.0, at.1, offered.to_vec());
            if let Entry::Vacant(entry) = self.checks.write().entry(key) {
                let offered = (!offered.is_empty()).then_some(offered);
                let mut made = client(global, server, offered, files, true).map_err(refused)?;
                if let Some(traffic) = self.traffic.read().get(&at) {
                    made = made.sharing(traffic);
                }
                entry.insert(Arc::new(made));
            }
        }
        Ok(())
    }
}

impl Clients {
    /// Takes note that a server has been removed at run time. Its clients,
    /// each of which keeps room for sessions, are dropped once
    /// [`KEPT_REMOVED`] others have been removed after it: a stream which
    /// chose it just before it went still finds what it takes TLS with.
    pub(crate) fn remove(&self, at: (usize, usize), server: &Server) {
        let offered = connects(server).filter_map(|c| check_alpn(server, c));
        let offered = offered.map(<[u8]>::to_vec).collect();
        let mut removed = self.removed.lock();
        removed.push_back((at, offered));
        while removed.len() > KEPT_REMOVED {
            let Some((at, offered)) = removed.pop_front() else {
                break;
            };
            self.traffic.write().remove(&at);
            self.websockets.write().remove(&at);
            self.negotiated.write().remove(&at);
            let mut checks = self.checks.write();
            for offered in offered {
                checks.remove(&(at.0, at.1, offered));
            }
        }
    }

    /// Writes down what the server has said, unless it is known to agree to
    /// `protocol` already: what came with it the first time stays.
    fn keep(
        &self,
        at: (usize, usize),
        key: &Key,
        protocol: &[u8],
        parameters: Option<TransportParameters>,
        since: (u64, u64),
    ) {
        let kept =
            self.negotiated.read().get(&at).is_some_and(|(k, kept)| {
                k == key && kept.protocol == protocol && kept.since == since
            });
        if !kept {
            let said = Kept {
                protocol: protocol.to_vec(),
                parameters,
                since,
            };
            self.negotiated.write().insert(at, (key.clone(), said));
        }
    }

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
                client(global, server, offered, files, false)
            })
            .transpose()?;
        let websocket = self
            .websockets
            .read()
            .contains_key(&(backend, number))
            .then(|| {
                let offered = server.settings.ssl.alpn.as_deref();
                let offered = websocket_alpn(server.settings.websocket, offered);
                client(global, server, offered, files, false)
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
                let made = client(global, server, offered, files, true)?;
                Ok((alpn, made))
            })
            .collect::<Result<_, String>>()?;
        let shared = |made: Client| match &traffic {
            Some(traffic) => made.sharing(traffic),
            None => made,
        };
        let websocket = websocket.map(shared);
        let checks: Vec<(Vec<u8>, Client)> = checks;
        let checks = checks
            .into_iter()
            .map(|(alpn, made)| (alpn, shared(made)))
            .collect();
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
    /// The first data goes as early data, and the handshake ends with the
    /// stream's reads and writes.
    pub(crate) early: Option<Late>,
    /// The session of this attempt takes early data.
    offered: bool,
    /// And what that is with a session which takes none.
    without: Without,
    /// Keeps the protocol the server agrees to for connections like this.
    learn: Option<Key>,
    /// Over QUIC, the protocol and the parameters to start with before the
    /// handshake ends.
    ahead: Option<(Vec<u8>, TransportParameters)>,
}

/// What `stream` needs for a connection to `server`, if that has TLS.
pub fn attempt(
    shared: &Arc<Shared>,
    stream: &mut Stream<'_>,
    server: usize,
    header: &[u8],
) -> Option<Box<Attempt>> {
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
    // Boxed: the future of a new connection holds it, TLS or not.
    Some(Box::new(Attempt::new(
        shared,
        (backend, server),
        &client,
        name.as_deref(),
        header,
    )))
}

/// Has the first data of `attempt` go as early data if C would
/// (`connect_server`): the line has `allow-0rtt`, and the client has sent
/// early data itself or `retry-on 0rtt-rejected` can make up for a refusal on
/// the first attempt. `key` says which connections are alike. Returns the
/// protocol of an ALPN list which this one is to speak, as far as it matters.
pub(crate) fn allow_early(
    stream: &Stream<'_>,
    server: usize,
    key: &Key,
    attempt: &mut Attempt,
) -> Option<Vec<u8>> {
    let backend = &stream.shared.proxies[stream.backend];
    let settings = &backend.servers[server].settings;
    if !settings.ssl.early_data {
        return None;
    }
    let http = backend.mode == Mode::Http;
    let at = (stream.backend, server);
    let clients = &stream.shared.tls.servers;
    // What a WebSocket offers in place of the list says nothing of others.
    if stream.websocket && clients.websockets.read().contains_key(&at) {
        return None;
    }
    let listed = http && settings.ssl.negotiates();
    if listed {
        attempt.learn = Some(key.clone());
    }
    // A client's connection which has had early data keeps saying so in HTTP
    // mode, and in TCP mode until the handshake has ended.
    let early = stream.session.early.as_ref();
    let client_early = early.is_some_and(|e| http || !e.is_complete());
    let first_and_retried = stream.record.retries == 0
        && backend
            .connections
            .retry_on
            .contains(RetryOn::EARLY_DATA_REJECTED);
    if !client_early && !first_and_retried {
        return None;
    }
    let mut protocol = None;
    if listed {
        // Without knowing what the server speaks nothing can be written yet.
        let negotiated = clients.negotiated.read();
        let since = standing(&stream.shared, at);
        let kept = negotiated
            .get(&at)
            .filter(|(k, kept)| k == key && kept.since == since)?;
        protocol = Some(kept.1.protocol.clone());
    }
    attempt.early = Some(Late::default());
    // What the multiplexer makes of a failure which it has written nothing
    // ahead of: that of HTTP/1 does not hear of it.
    let h2 = settings.mux.map_or_else(
        || protocol.as_deref() == Some(b"h2"),
        |mux| mux.name == "h2",
    );
    attempt.without = match (http, h2) {
        (false, _) => Without::Wait,
        (true, true) => Without::Go,
        (true, false) => Without::Unheard,
    };
    protocol
}

/// Says whether the streams of a new QUIC connection of `stream` are had
/// before its handshake ends: the server line has `allow-0rtt` and a server
/// like this one has been spoken to (`connect_server`, `qc_new_conn()`).
/// `attempt` then has what that connection starts with, and learns it for
/// the next one.
pub(crate) fn quic_ahead(stream: &Stream<'_>, server: usize, key: &Key, attempt: &mut Attempt) {
    let backend = &stream.shared.proxies[stream.backend];
    let settings = &backend.servers[server].settings;
    if !settings.ssl.early_data {
        return;
    }
    let at = (stream.backend, server);
    let clients = &stream.shared.tls.servers;
    attempt.learn = Some(key.clone());
    let negotiated = clients.negotiated.read();
    let since = standing(&stream.shared, at);
    let found = negotiated
        .get(&at)
        .filter(|(k, kept)| k == key && kept.since == since);
    let Some((_, kept)) = found else {
        return;
    };
    let Some(parameters) = kept.parameters.clone() else {
        return;
    };
    attempt.early = Some(Late::default());
    attempt.ahead = Some((kept.protocol.clone(), parameters));
    // C then counts the connection as made, at once.
    let client_early = stream.session.early.is_some();
    attempt.offered = client_early
        || stream.record.retries == 0
            && backend
                .connections
                .retry_on
                .contains(RetryOn::EARLY_DATA_REJECTED);
}

/// Whether `at` is to be reached with TLS and what for is gone, the server
/// having been removed after it was chosen ([`Clients::remove`]). It must not
/// be connected to then: [`attempt`] gives nothing, as for a line without TLS.
pub(crate) fn lacking(shared: &Shared, at: (usize, usize)) -> bool {
    shared.states[at.0].servers[at.1].use_ssl() == 1
        && shared.proxies[at.0].servers.is_removed(at.1)
        && shared.tls.servers.of_traffic(at.0, at.1).is_none()
}

/// [`attempt`] for a connection no stream asks for, with TLS as configured and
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
            connect: client.connect(crate::runtime::current_thread().index, name),
            header: header.to_vec(),
            transcript: Transcript::default(),
            keys: Some(Arc::default()),
            error: ErrorCode::None,
            reason: None,
            refused: false,
            early: None,
            offered: false,
            without: Without::Wait,
            learn: None,
            ahead: None,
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
            if self.shared.logs.trace.on(ssl::SOURCE) {
                self.trace_too_many(transport);
            }
            return Err(Failure::Refused);
        };
        let mut config = match &self.keys {
            Some(keys) => self.connect.logging(keys.clone()),
            None => self.connect.config.clone(),
        };
        let name = self.connect.name.clone();
        self.connect.offer();
        let traced = self.shared.logs.trace.on(ssl::SOURCE);
        if traced {
            self.trace_began(transport);
        }
        let result = match &self.early {
            Some(late) => {
                Arc::make_mut(&mut config).enable_early_data = true;
                let (mut ending, late) = (self.fork(), late.clone());
                let done = Box::new(move |ended: Ended<'_>| ending.ended(ended, &late));
                let started = transport.connect_tls_early(
                    config,
                    name,
                    &mut self.transcript,
                    self.without,
                    done,
                );
                match started.await {
                    Ok(Some(offered)) => {
                        self.offered = offered;
                        transport.set_tls_guard(Box::new(permit));
                        self.watch(transport);
                        return Ok(());
                    }
                    // The session takes no early data, and it has been made.
                    Ok(None) => {
                        self.early = None;
                        Ok(())
                    }
                    // It was waited for, as any other.
                    Err(error) => {
                        self.early = None;
                        Err(error)
                    }
                }
            }
            None => {
                transport
                    .connect_tls(config, name, &mut self.transcript)
                    .await
            }
        };
        if let Err(error) = result {
            self.connect.failed();
            self.count(None);
            self.error = ErrorCode::SslHandshake;
            let io = matches!(
                &error,
                HandshakeError::Io { .. } | HandshakeError::Closed { .. }
            );
            // What the socket said stands before what TLS would
            // (`conn_set_errno()`).
            if let HandshakeError::Io { error, .. } = &error
                && let Some(errno) = error.raw_os_error()
            {
                self.error = ErrorCode::from_errno(errno);
            }
            let failure = match &error {
                HandshakeError::Tls { error, .. } => self.refusal(error),
                _ => Failure::Refused,
            };
            if traced {
                self.trace_failed(transport, io);
            }
            return Err(failure);
        }
        transport.set_tls_guard(Box::new(permit));
        if traced {
            self.trace_done(transport);
        }
        self.watch(transport);
        let resumed = transport
            .tls()
            .is_some_and(|c| c.handshake_kind() == Some(HandshakeKind::Resumed));
        self.count(Some(resumed));
        self.agreed(transport.tls().and_then(|c| c.alpn_protocol()));
        Ok(())
    }

    /// Has what the connection does from now on traced, once the source has
    /// been in use.
    fn watch(&self, transport: &mut Transport) {
        if crate::trace::armed(ssl::SOURCE) {
            let name = self.shared.proxies[self.backend].name.clone();
            let id = std::ptr::from_ref(transport).addr();
            let watch = ssl::watch(self.shared.clone(), true, name, id, ssl::READY, false);
            transport.watch_tls(watch);
        }
    }

    /// What the lines of the source `ssl` say of the connection on
    /// `transport`.
    fn traced<'a>(&'a self, transport: &Transport, flags: u32) -> ssl::Conn<'a> {
        ssl::Conn {
            back: true,
            frontend: &self.shared.proxies[self.backend].name,
            id: std::ptr::from_ref(transport).addr(),
            flags,
            error: None,
            detail: ssl::Detail::None,
        }
    }

    /// `ssl_sock_init()` with no connection left.
    fn trace_too_many(&self, transport: &Transport) {
        let function = Some("ssl_sock_init");
        let conn = self.traced(transport, 0);
        let at = (event::NEW, "src/ssl_sock.c:6443");
        ssl::step(&self.shared, conn, at, function, "entering");
        let events = event::NEW | event::ERR | event::END;
        let failed = (level::ERROR, events, "src/ssl_sock.c:6486", None);
        ssl::line(&self.shared, failed, conn, "Too many SSL connections");
        let at = (events, "src/ssl_sock.c:6587");
        ssl::step(&self.shared, conn, at, function, "leaving in error");
    }

    /// `ssl_sock_init()` and the first turn of the handshake.
    fn trace_began(&self, transport: &Transport) {
        let function = Some("ssl_sock_init");
        for (at, flags, message) in [
            ("src/ssl_sock.c:6443", 0, "entering"),
            ("src/ssl_sock.c:6531", 0x0880_0000, "leaving"),
        ] {
            let conn = self.traced(transport, flags);
            ssl::step(&self.shared, conn, (event::NEW, at), function, message);
        }
        let conn = self.traced(transport, ssl::HANDSHAKING);
        ssl::turn(&self.shared, conn, false);
        let at = (event::HANDSHAKE, "src/ssl_sock.c:6678");
        ssl::step(
            &self.shared,
            conn,
            at,
            Some("ssl_sock_handshake"),
            "entering",
        );
    }

    /// The handshake has waited for the server's answer, after which C
    /// enters it again.
    fn trace_waited(&self, transport: &Transport, unanswered: bool) {
        if self.transcript.received.is_empty() && !unanswered {
            return;
        }
        let Some(mut data) = self.data_of(None, true) else {
            return;
        };
        (data.alpn, data.suite) = (None, None);
        let session = crate::tls::session_of(&data, None);
        let conn = ssl::Conn {
            detail: ssl::Detail::Session(&session),
            ..self.traced(transport, ssl::HANDSHAKING)
        };
        let function = Some("ssl_sock_handshake");
        let at = (event::HANDSHAKE, "src/ssl_sock.c:6888");
        let message = "Want read (post SSL_do_handshake)";
        ssl::step(&self.shared, conn, at, function, message);
        let conn = self.traced(transport, ssl::HANDSHAKING);
        ssl::turn(&self.shared, conn, true);
        ssl::turn(&self.shared, conn, false);
        let at = (event::HANDSHAKE, "src/ssl_sock.c:6678");
        ssl::step(&self.shared, conn, at, function, "entering");
    }

    /// Writes `steps` with what OpenSSL would answer about the handshake.
    fn trace_said(
        &self,
        connection: Option<&CommonState>,
        mut said: impl FnMut(ssl::Detail<'_>, &ConnectionData),
    ) {
        let Some(data) = self.data_of(connection, false) else {
            return;
        };
        // `SSL_get_certificate()` has that of the line whether the server
        // has asked for one or not.
        let subject = crate::tls::subject(data.own.as_ref()).or_else(|| {
            let line = &self.shared.proxies[self.backend].servers[self.server];
            let path = line.settings.ssl.client_crt.as_deref()?;
            let own = self.shared.global.tls.store.certificate(path)?;
            let mut subject = Vec::new();
            hap_tls::x509::oneline(&mut subject, &own.certificate.subject);
            Some(subject)
        });
        let session = crate::tls::session_of(&data, subject.as_deref());
        said(ssl::Detail::Session(&session), &data);
    }

    fn trace_done(&self, transport: &Transport) {
        self.trace_waited(transport, false);
        let tls = transport.tls().map(|c| &**c);
        self.trace_said(tls, |detail, _| {
            let conn = ssl::Conn {
                detail,
                ..self.traced(transport, ssl::HANDSHAKING)
            };
            let at = (event::HANDSHAKE, "src/ssl_sock.c:6972");
            ssl::step(&self.shared, conn, at, None, "Successful SSL_do_handshake");
            let at = (event::HANDSHAKE, "src/ssl_sock.c:7007");
            let function = Some("ssl_sock_handshake");
            ssl::step(&self.shared, conn, at, function, "leaving");
            let conn = self.traced(transport, ssl::READY);
            ssl::turn(&self.shared, conn, true);
        });
    }

    fn trace_failed(&self, transport: &Transport, io: bool) {
        // A server which has reset the connection without a word is found to
        // be gone before the handshake runs again.
        let gone =
            io && self.error != ErrorCode::SslHandshake && self.transcript.received.is_empty();
        self.trace_waited(transport, io);
        // C does not look at what the socket said.
        let code = if io {
            ErrorCode::SslHandshake
        } else {
            self.error
        };
        self.trace_said(None, |detail, data| {
            let text = data.error_text.as_deref();
            let number = data.error;
            let text = text.unwrap_or("error:00000000:lib(0)::reason(0)");
            let flags = if io && !gone {
                ssl::BROKEN
            } else {
                ssl::HANDSHAKING
            };
            let conn = ssl::Conn {
                detail,
                error: Some((code, Some((number, text)))),
                ..self.traced(transport, flags)
            };
            let (at, message) = if io {
                ("src/ssl_sock.c:6938", "Syscall error")
            } else {
                ("src/ssl_sock.c:6967", "Other error")
            };
            let events = event::HANDSHAKE | event::ERR;
            if !gone {
                ssl::step(&self.shared, conn, (events, at), None, message);
            }
            let conn = ssl::Conn {
                flags: conn.flags | ssl::ERRED,
                ..conn
            };
            let at = (events, "src/ssl_sock.c:7019");
            ssl::step(&self.shared, conn, at, None, "handshake error");
            ssl::turn(&self.shared, conn, true);
        });
    }

    /// The attempt as what follows a connection which a multiplexer has not
    /// waited for: with early data, what becomes of either is learnt as of the
    /// response.
    pub(crate) fn behind_connect(mut self, limit: Option<Duration>) -> Setup {
        Box::new(move |made| {
            Box::pin(async move {
                match made {
                    Ok(mut transport) => {
                        let run = self.run(&mut transport, limit).await;
                        if let Some(late) = &self.early
                            && self.offered
                        {
                            late.ahead.store(true, Ordering::Relaxed);
                        }
                        run.ok().map(|()| transport)
                    }
                    Err(error) => {
                        if let Some(late) = &self.early
                            && let Some(data) = self.data_of(None, false)
                        {
                            let data = Arc::new(data);
                            // Told once.
                            let _ = late.end.set(LateOutcome { data, error });
                        }
                        None
                    }
                }
            })
        })
    }

    /// The same attempt, to be told how its handshake ends.
    fn fork(&self) -> Attempt {
        Attempt {
            shared: self.shared.clone(),
            backend: self.backend,
            server: self.server,
            connect: self.connect.clone(),
            header: Vec::new(),
            transcript: Transcript::default(),
            keys: self.keys.clone(),
            error: ErrorCode::None,
            reason: None,
            refused: false,
            early: None,
            offered: self.offered,
            without: self.without,
            learn: self.learn.clone(),
            ahead: None,
        }
    }

    /// What a QUIC connection starts with if its streams do not wait for the
    /// handshake ([`quic_ahead`]).
    pub(crate) fn ahead(&self) -> Option<&(Vec<u8>, TransportParameters)> {
        self.ahead.as_ref()
    }

    /// Whether C counts such a connection as made before its handshake ends.
    pub(crate) fn counts_as_made(&self) -> bool {
        self.offered
    }

    /// The attempt as what goes with a QUIC connection once it is made: it
    /// is told how the handshake ends, if that is still to come, and keeps
    /// what the server says for the next connection.
    pub(crate) fn follow(&self) -> Attempt {
        let mut following = self.fork();
        following.early = self.early.clone();
        following.connect = self.connect.clone();
        following
    }

    /// The handshake of a QUIC connection which its streams have not waited
    /// for has ended.
    pub(crate) fn quic_ended(
        &mut self,
        transcript: Transcript,
        completed: Option<&CommonState>,
        failed: Option<&rustls::Error>,
    ) {
        let failure = self.quic_done(transcript, completed, failed);
        let connection = completed.filter(|_| failure.is_none());
        if let Some(late) = &self.early
            && let Some(data) = self.data_of(connection, false)
        {
            // Told once.
            let _ = late.end.set(LateOutcome {
                data: Arc::new(data),
                error: self.error,
            });
        }
    }

    /// Keeps the server's transport parameters `peer` once it has given a
    /// session (`ssl_sess_new_srv_cb()`). `true` if nothing is left to do.
    pub(crate) fn learnt(&self, protocol: Option<&[u8]>, peer: &TransportParameters) -> bool {
        let (Some(key), Some(protocol)) = (&self.learn, protocol) else {
            return true;
        };
        if !self.connect.has_new_ticket() {
            return false;
        }
        let at = (self.backend, self.server);
        let parameters = Some(early_parameters(peer));
        let clients = &self.shared.tls.servers;
        let since = standing(&self.shared, at);
        clients.keep(at, key, protocol, parameters, since);
        true
    }

    /// The handshake which early data has overtaken has ended
    /// (`ssl_sock_handshake()`).
    fn ended(&mut self, ended: Ended<'_>, late: &Late) {
        self.transcript.sent.clone_from(&ended.transcript.sent);
        self.transcript
            .received
            .clone_from(&ended.transcript.received);
        let mut connection = Some(ended.connection);
        match ended.outcome {
            Outcome::Completed => {
                let resumed = ended.connection.handshake_kind() == Some(HandshakeKind::Resumed);
                self.count(Some(resumed));
                self.agreed(ended.connection.alpn_protocol());
            }
            // What was agreed stays to be told of it.
            Outcome::Rejected => {
                self.connect.failed();
                self.count(None);
                self.error = ErrorCode::SslEarlyFailed;
            }
            Outcome::Failed(error) => {
                connection = None;
                self.connect.failed();
                self.count(None);
                self.error = ErrorCode::SslHandshake;
                if let Some(error) = error {
                    self.refusal(error);
                }
            }
        }
        if let Some(data) = self.data_of(connection, false) {
            // Told once.
            let _ = late.end.set(LateOutcome {
                data: Arc::new(data),
                error: self.error,
            });
        }
    }

    /// Keeps what the server has agreed to by ALPN.
    fn agreed(&self, protocol: Option<&[u8]>) {
        let (Some(key), Some(protocol)) = (&self.learn, protocol) else {
            return;
        };
        let at = (self.backend, self.server);
        let since = standing(&self.shared, at);
        self.shared.tls.servers.keep(at, key, protocol, None, since);
    }

    /// The TLS side of a QUIC connection, which its transport drives, with
    /// our transport parameters `params`.
    pub(crate) fn quic(
        &mut self,
        version: rustls::quic::Version,
        params: Vec<u8>,
    ) -> Result<rustls::quic::ClientConnection, rustls::Error> {
        let mut config = match &self.keys {
            Some(keys) => self.connect.logging(keys.clone()),
            None => self.connect.config.clone(),
        };
        if self.ahead.is_some() {
            Arc::make_mut(&mut config).enable_early_data = true;
        }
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
        self.reason = self
            .connect
            .stillborn
            .or_else(|| Reason::of(error, &self.transcript.received, self.connect.level));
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
        let tls = transport.and_then(Transport::tls).map(|c| &**c);
        let tls = tls.filter(|c| !c.is_handshaking());
        // With early data gone out C counts the connection as made.
        let waits = self.early.is_some() && !self.offered && transport.is_some();
        self.data_of(tls, pending || waits)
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

    fn count(&self, resumed: Option<bool>) {
        count_handshake(&self.shared, self.backend, self.server, resumed);
    }
}

/// The handshakes of the backend and the server, and the keys made
/// (`ssl_sock_update_counters()`): `resumed` is `None` for one which failed.
pub(crate) fn count_handshake(
    shared: &Shared,
    backend: usize,
    server: usize,
    resumed: Option<bool>,
) {
    let state = &shared.states[backend];
    for counters in [&state.back, &state.servers[server].counters] {
        let mut counters = counters.lock();
        match resumed {
            None => counters.ssl_failed_handshakes += 1,
            Some(true) => counters.ssl_reused_sessions += 1,
            Some(false) => counters.ssl_sessions += 1,
        }
    }
    if resumed == Some(false) {
        let now = shared.clock.now();
        shared.totals.lock().ssl_be_key_rate.count(now);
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
