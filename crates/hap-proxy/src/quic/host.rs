//! What a connection asks of the runtime ([`hap_quic::connection::Host`]):
//! randomness, connection IDs and the TLS of its `bind` line.

use std::collections::hash_map::Entry;
use std::sync::Arc;

use hap_quic::connection::{Host as Needs, ServerTls};
use hap_quic::{Cid, Version};
use hap_tls::server::Chosen;
use rustls::server::Acceptor;
use tokio::sync::mpsc;

use super::{Datagram, wall_seconds};
use crate::runtime::Shared;

/// The TLS alerts of the handshake which the runtime decides on.
const DECODE_ERROR: u8 = 50;
const INTERNAL_ERROR: u8 = 80;
const NO_APPLICATION_PROTOCOL: u8 = 120;
/// The longest payload of a TLS record.
const RECORD: usize = 1 << 14;

/// The runtime's side of one connection.
pub(super) struct Host {
    pub(super) shared: Arc<Shared>,
    /// What the table of IDs leads to.
    pub(super) inbox: mpsc::Sender<Datagram>,
    pub(super) proxy: usize,
    pub(super) bind: usize,
    /// What the ClientHello chose, for the fetches and the logs.
    pub(super) chosen: Option<Chosen>,
    /// The same once the session has what it wants of it.
    pub(super) served: Option<Chosen>,
    /// The ClientHello as records of TLS over TCP carry it, which is what the
    /// fetches read.
    pub(super) hello: Vec<u8>,
    /// The ServerHello in records, likewise.
    pub(super) answer: Vec<u8>,
}

/// `message`, a handshake message, in records.
pub(super) fn records(message: &[u8]) -> Vec<u8> {
    let mut records = Vec::with_capacity(message.len() + 5);
    for payload in message.chunks(RECORD) {
        let [high, low] = (payload.len() as u16).to_be_bytes();
        records.extend_from_slice(&[22, 3, 1, high, low]);
        records.extend_from_slice(payload);
    }
    records
}

impl Needs for Host {
    fn random(&mut self, out: &mut [u8]) {
        hap_tls::connection::random_bytes(out);
    }

    fn wall_seconds(&self) -> u32 {
        wall_seconds()
    }

    fn issue_cid(&mut self) -> Option<Cid> {
        let mut table = self.shared.quic.table.lock();
        // 64 random bits are taken only once, all but certainly.
        for _ in 0..4 {
            let mut bytes = [0; 8];
            if !hap_tls::connection::random_bytes(&mut bytes) {
                return None;
            }
            let cid = Cid::random(bytes);
            if let Entry::Vacant(free) = table.entry(cid) {
                free.insert(self.inbox.clone());
                return Some(cid);
            }
        }
        None
    }

    fn retire_cid(&mut self, cid: Cid) {
        self.shared.quic.table.lock().remove(&cid);
    }

    fn server_hello(&mut self, message: &[u8]) {
        self.answer.extend(records(message));
    }

    fn accept_tls(
        &mut self,
        hello: &[u8],
        version: Version,
        params: Vec<u8>,
    ) -> Result<ServerTls, u8> {
        self.hello = records(hello);
        let mut acceptor = Acceptor::default();
        let mut left = &self.hello[..];
        while !left.is_empty() {
            if !matches!(acceptor.read_tls(&mut left), Ok(n) if n > 0) {
                return Err(DECODE_ERROR);
            }
        }
        let Ok(Some(accepted)) = acceptor.accept() else {
            return Err(DECODE_ERROR);
        };
        let line = self.shared.tls.line(self.proxy, self.bind);
        let server = line.ok_or(INTERNAL_ERROR)?;
        let hello = accepted.client_hello();
        let name = hello.server_name().map(str::as_bytes);
        let chosen = server.choose_quic(&hello, name, &self.hello);
        let traced = chosen.as_ref().map(|(chosen, _)| chosen).map_err(|r| *r);
        let at = (self.proxy, self.bind);
        let received = (&hello, &self.hello[..]);
        crate::tls::quic_hello(&self.shared, at, &server, received, traced);
        let (chosen, without_aes128) = chosen.map_err(|refusal| refusal.alert())?;
        // `qc_register_alpn()`: the only protocol there is for QUIC here.
        let alpn = chosen.config.alpn_protocols.first().map(Vec::as_slice);
        // "hq-interop" passes the configuration only with `tune.quic.interop`.
        if !alpn.is_some_and(|a| a.starts_with(b"h3") || super::hq::is_alpn(a)) {
            return Err(NO_APPLICATION_PROTOCOL);
        }
        let connection =
            rustls::quic::ServerConnection::new(chosen.config.clone(), version.tls(), params)
                .map_err(|_| INTERNAL_ERROR)?;
        self.chosen = Some(chosen);
        Ok(ServerTls {
            connection,
            refuse_aes128: without_aes128,
        })
    }
}
