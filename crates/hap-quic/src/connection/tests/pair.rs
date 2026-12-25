//! The two ends and what is between them.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use hap_core::freq::FreqCtr;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::quic::{ClientConnection, ServerConnection};

use super::super::accept::{Decision, Listener, Load, Verdict, accept};
use super::super::*;
use crate::frame::{Frame, Stream};
use crate::recovery::{Algorithm, Settings, Time};
use crate::transport_params::LocalSettings;

const CA: &str = include_str!("../../../../hap-tls/src/client/testdata/ca.crt");
const CERTIFICATE: &str = include_str!("../../../../hap-tls/src/client/testdata/server.crt");
const KEY: &str = include_str!("../../../../hap-tls/src/client/testdata/server.key");

/// One stream of bytes each way, on stream 0.
#[derive(Default)]
pub(super) struct TestStreams {
    out: Vec<u8>,
    sent: usize,
    /// Offsets to send again.
    again: Vec<(usize, usize)>,
    acked: BTreeMap<usize, usize>,
    received: BTreeMap<u64, u8>,
    pub peer_seen: bool,
    pub garbled: bool,
    pub refuse: Option<Refused>,
}

impl TestStreams {
    pub fn write(&mut self, data: &[u8]) {
        self.out.extend_from_slice(data);
    }

    pub fn received_len(&self) -> usize {
        self.received.len()
    }

    fn put(&self, offset: usize, length: usize, room: usize, out: &mut Vec<u8>) -> Option<usize> {
        let data = self.out.get(offset..offset + length)?;
        let whole = Frame::Stream(Stream {
            id: 0,
            offset: offset as u64,
            fin: false,
            with_length: true,
            data,
        });
        let (_, take) = whole.fit(room)?;
        if take < length {
            whole.split(take)?.0.write(out);
        } else {
            whole.write(out);
        }
        Some(take)
    }
}

impl Streams for TestStreams {
    type Record = (usize, usize);

    fn peer_parameters(&mut self, _: &TransportParameters) {
        self.peer_seen = true;
    }

    fn receive(&mut self, frame: &Frame<'_>) -> Result<(), Refused> {
        if let Some(refused) = self.refuse {
            return Err(refused);
        }
        if let Frame::Stream(s) = frame {
            for (i, &b) in s.data.iter().enumerate() {
                // A retransmission says the same.
                let old = *self.received.entry(s.offset + i as u64).or_insert(b);
                self.garbled |= old != b;
            }
        }
        Ok(())
    }

    fn has_lost(&self) -> bool {
        !self.again.is_empty()
    }

    fn fill_lost(&mut self, mut room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>) {
        while let Some((offset, length)) = self.again.pop() {
            let start = out.len();
            match self.put(offset, length, room, out) {
                Some(take) => {
                    records.push((offset, take));
                    if take < length {
                        self.again.push((offset + take, length - take));
                        return;
                    }
                }
                None => {
                    self.again.push((offset, length));
                    return;
                }
            }
            room -= out.len() - start;
        }
    }

    fn wants_to_send(&self) -> bool {
        self.peer_seen && self.sent < self.out.len()
    }

    fn fill(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>) {
        let left = self.out.len() - self.sent;
        if left > 0
            && let Some(take) = self.put(self.sent, left, room, out)
            && take > 0
        {
            records.push((self.sent, take));
            self.sent += take;
        }
    }

    fn resend(
        &mut self,
        &(offset, length): &Self::Record,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Self::Record>,
    ) {
        if let Some(take) = self.put(offset, length, room, out) {
            records.push((offset, take));
        }
    }

    fn is_acked(&self, &(offset, length): &Self::Record) -> bool {
        self.acked
            .range(..=offset)
            .next_back()
            .is_some_and(|(&o, &l)| o + l >= offset + length)
    }

    fn acked(&mut self, (offset, length): Self::Record) {
        // Records are never cut differently, only shorter.
        let entry = self.acked.entry(offset).or_insert(0);
        *entry = (*entry).max(length);
    }

    fn lost(&mut self, record: Self::Record) -> bool {
        if !self.is_acked(&record) {
            self.again.push(record);
        }
        true
    }
}

/// The IDs of both ends and what the server is asked.
#[derive(Default)]
pub(super) struct Table {
    pub issued: Vec<Cid>,
    pub retired: Vec<Cid>,
}

pub(super) struct TestHost {
    seed: u64,
    pub table: Rc<RefCell<Table>>,
    tls: Arc<rustls::ServerConfig>,
    refuse_aes128: bool,
}

/// A repeatable stream of bytes.
pub(super) fn random(seed: &mut u64, out: &mut [u8]) {
    for byte in out {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *byte = (*seed >> 24) as u8;
    }
}

impl TestHost {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            table: Rc::default(),
            tls: server_tls(b"hq"),
            refuse_aes128: false,
        }
    }

    pub fn alpn(mut self, alpn: &[u8]) -> Self {
        self.tls = server_tls(alpn);
        self
    }
}

impl Host for TestHost {
    fn random(&mut self, out: &mut [u8]) {
        random(&mut self.seed, out);
    }

    fn wall_seconds(&self) -> u32 {
        1_000_000
    }

    fn issue_cid(&mut self) -> Option<Cid> {
        let mut bytes = [0; 8];
        random(&mut self.seed, &mut bytes);
        let cid = Cid::random(bytes);
        self.table.borrow_mut().issued.push(cid);
        Some(cid)
    }

    fn retire_cid(&mut self, cid: Cid) {
        self.table.borrow_mut().retired.push(cid);
    }

    fn accept_tls(
        &mut self,
        _hello: &[u8],
        version: Version,
        params: Vec<u8>,
    ) -> Result<ServerTls, u8> {
        let connection =
            ServerConnection::new(self.tls.clone(), version.tls(), params).map_err(|_| 80)?;
        Ok(ServerTls {
            connection,
            refuse_aes128: self.refuse_aes128,
        })
    }
}

pub(super) fn provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls_graviola::default_provider();
    provider.cipher_suites = hap_tls::quic::suites(&provider.cipher_suites);
    provider
}

pub(super) fn server_tls(alpn: &[u8]) -> Arc<rustls::ServerConfig> {
    let chain = vec![CertificateDer::from_pem_slice(CERTIFICATE.as_bytes()).expect("chain")];
    let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).expect("key");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("certificate");
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

pub(super) fn client_tls(alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA.as_bytes()).expect("ca"))
        .expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

/// Whether to the server, the datagram's number and bytes: the delays of the
/// copies which arrive.
pub(super) type Network = Box<dyn FnMut(bool, usize, &mut Vec<u8>) -> Vec<u32>>;

/// What differs between the runs.
pub(super) struct Setup {
    pub version: Version,
    pub server_alpn: &'static [u8],
    pub force_retry: bool,
    pub refuse_aes128: bool,
    pub client_token: Vec<u8>,
    /// Shared between connections for resumption.
    pub server_config: Option<Arc<rustls::ServerConfig>>,
    pub client_config: Option<Arc<rustls::ClientConfig>>,
    /// The fate of each datagram, by its number: copies delivered and their
    /// delays in milliseconds.
    pub network: Network,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            version: Version::V1,
            server_alpn: b"hq",
            force_retry: false,
            refuse_aes128: false,
            client_token: Vec::new(),
            server_config: None,
            client_config: None,
            network: Box::new(|_, _, _| vec![5]),
        }
    }
}

pub(super) const CLIENT: &str = "192.0.2.1:4000";

pub(super) struct Pair {
    pub client: Connection<TestStreams, TestHost>,
    pub server: Option<Connection<TestStreams, TestHost>>,
    pub now: u32,
    /// Arrival, sequence, to the server, bytes.
    wire: BTreeMap<(u32, usize), (bool, Vec<u8>)>,
    count: usize,
    pub setup: Setup,
    secret: ClusterSecret,
    memory: Rc<TxMemory>,
    table: Rc<RefCell<Table>>,
    resets: FreqCtr,
    pub events: Vec<Event>,
    pub tokens: Vec<Vec<u8>>,
    pub server_streams_after_accept: Vec<u8>,
    /// The pacer's budget of both ends.
    pub limit: usize,
    /// What has been sent, to the server or not.
    pub log: Vec<(bool, Vec<u8>)>,
}

pub(super) fn settings() -> Settings {
    Settings {
        algorithm: Algorithm::Cubic,
        max_window: 480 << 10,
        initial_rtt: 333,
        reorder_ratio: 50,
        cubic_min_losses: 0,
        hystart: false,
        pacing: false,
        random: || 4,
    }
}

pub(super) fn local_parameters(side: Side) -> TransportParameters {
    TransportParameters::local(
        &LocalSettings {
            bufsize: 16384,
            max_idle_timeout: 30_000,
            max_concurrent_streams: 100,
            max_total_streams: 0,
            stream_rxbuf: 0,
            data_ratio: 90,
        },
        side,
    )
}

fn time(ms: u32) -> Time {
    Time {
        ms,
        ns: u64::from(ms) * 1_000_000,
    }
}

impl Pair {
    pub fn new(setup: Setup) -> Self {
        let secret = ClusterSecret::from_configured(b"test");
        let memory = Rc::new(TxMemory::new(Arc::new(AtomicU64::new(0)), 0));
        let table = Rc::new(RefCell::new(Table::default()));
        let now = 1000;
        let config = Config {
            recovery: settings(),
            secret: &secret,
            max_frame_loss: 10,
            bufsize: 16384,
            handshake_timeout: 10_000,
            memory: &memory,
        };
        let local = local_parameters(Side::Client);
        let cid = Cid::random([9; 8]);
        let params =
            Connection::<TestStreams, TestHost>::client_parameters(&local, cid, setup.version)
                .expect("parameters");
        let tls = ClientConnection::new(
            setup
                .client_config
                .clone()
                .unwrap_or_else(|| client_tls(b"hq")),
            setup.version.tls(),
            ServerName::try_from("a.example").expect("name"),
            params,
        )
        .expect("client");
        let host = TestHost::new(1);
        let client = Connection::connect(
            &config,
            &local,
            Connect {
                version: setup.version,
                cid,
                peer: "192.0.2.2:443".parse().expect("address"),
                token: setup.client_token.clone(),
                tls,
            },
            host,
            TestStreams::default(),
            time(now),
        );
        Self {
            client,
            server: None,
            now,
            wire: BTreeMap::new(),
            count: 0,
            setup,
            secret,
            memory,
            table,
            resets: FreqCtr::default(),
            events: Vec::new(),
            tokens: Vec::new(),
            server_streams_after_accept: Vec::new(),
            limit: 64,
            log: Vec::new(),
        }
    }

    pub fn server_issued(&self) -> usize {
        self.table.borrow().issued.len()
    }

    pub fn table(&self) -> Rc<RefCell<Table>> {
        self.table.clone()
    }

    fn put(&mut self, to_server: bool, mut datagram: Vec<u8>) {
        self.count += 1;
        assert!(datagram.len() <= 1252, "{} {}", datagram.len(), to_server);
        self.log.push((to_server, datagram.clone()));
        for (copy, delay) in (self.setup.network)(to_server, self.count, &mut datagram)
            .into_iter()
            .enumerate()
        {
            self.wire.insert(
                (self.now + delay.max(1), self.count * 4 + copy),
                (to_server, datagram.clone()),
            );
        }
    }

    /// Sends what both ends have to send.
    fn flush(&mut self) {
        for datagram in self.client.transmit(time(self.now), self.limit) {
            self.put(true, datagram);
        }
        let out = match &mut self.server {
            Some(server) => server.transmit(time(self.now), self.limit),
            None => Vec::new(),
        };
        for datagram in out {
            self.put(false, datagram);
        }
        while let Some(event) = self.client.poll_event() {
            if let Event::NewToken(token) = &event {
                self.tokens.push(token.clone());
            }
            self.events.push(event);
        }
        while let Some(event) = self.server.as_mut().and_then(Connection::poll_event) {
            if event == Event::Complete {
                let data = self.server_streams_after_accept.clone();
                if let Some(server) = &mut self.server {
                    server.streams().write(&data);
                }
            }
            self.events.push(event);
        }
    }

    /// A datagram which reaches the server's socket.
    pub fn deliver_to_server(&mut self, datagram: &[u8], from: SocketAddr) {
        if let Some(server) = &mut self.server {
            server.receive(datagram, from, time(self.now));
            return;
        }
        let listener = Listener {
            force_retry: self.setup.force_retry,
            retry_threshold: 100,
            max_queued: 100,
            reset_rate: 1000,
        };
        let mut seed = 5 + self.count as u64;
        let decision = accept(
            datagram,
            from,
            &listener,
            Load::default(),
            &self.secret,
            |_| Verdict::Accept,
            &mut self.resets,
            self.now,
            1_000_000,
            &mut |out| random(&mut seed, out),
        );
        match decision {
            Decision::Drop => {}
            Decision::Send(datagram) => self.put(false, datagram),
            Decision::Connect(initial) => {
                let cid = Cid::derive(&initial.dcid, from, &[3; 20]).expect("cid");
                let config = Config {
                    recovery: settings(),
                    secret: &self.secret,
                    max_frame_loss: 10,
                    bufsize: 16384,
                    handshake_timeout: 10_000,
                    memory: &self.memory,
                };
                let mut host = TestHost::new(77).alpn(self.setup.server_alpn);
                host.table = self.table.clone();
                host.refuse_aes128 = self.setup.refuse_aes128;
                if let Some(config) = &self.setup.server_config {
                    host.tls = config.clone();
                }
                let mut server = Connection::accept(
                    &config,
                    &local_parameters(Side::Server),
                    Accept {
                        version: initial.version,
                        dcid: initial.dcid,
                        scid: initial.scid,
                        cid,
                        retry_original: initial.retry_original,
                        validated: initial.validated,
                        peer: from,
                    },
                    host,
                    TestStreams::default(),
                    time(self.now),
                );
                server.receive(datagram, from, time(self.now));
                self.server = Some(server);
            }
        }
    }

    /// Runs until `until` milliseconds have passed or nothing is left to do.
    pub fn run(&mut self, until: u32) {
        let end = self.now + until;
        let client_address: SocketAddr = CLIENT.parse().expect("address");
        let mut steps = 0;
        loop {
            self.flush();
            steps += 1;
            assert!(steps < 100_000, "no progress at {}", self.now);
            let arrival = self.wire.keys().next().map(|k| k.0);
            let timers = [Some(&self.client), self.server.as_ref()]
                .into_iter()
                .flatten()
                .filter_map(Connection::timeout)
                .min();
            let next = match (arrival, timers) {
                (Some(a), Some(t)) => a.min(t),
                (Some(a), None) => a,
                (None, Some(t)) => t,
                (None, None) => return,
            };
            if next > end {
                self.now = end;
                return;
            }
            self.now = self.now.max(next);
            while let Some(entry) = self.wire.first_entry() {
                if entry.key().0 > self.now {
                    break;
                }
                let (to_server, datagram) = entry.remove();
                if to_server {
                    self.deliver_to_server(&datagram, client_address);
                } else {
                    self.client.receive(
                        &datagram,
                        "192.0.2.2:443".parse().expect("address"),
                        time(self.now),
                    );
                }
            }
            self.client.on_timeout(time(self.now));
            if let Some(server) = &mut self.server {
                server.on_timeout(time(self.now));
            }
        }
    }
}
