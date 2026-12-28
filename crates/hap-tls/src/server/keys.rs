//! The secrets of one connection, which rustls gives to its key log.
//! C: ssl_sock.c: SSL_CTX_keylog(), ssl_sock_keylog

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::connection::Secrets;
use crate::finished::{self, Handshake, Secret};

#[derive(Debug, Default)]
struct Found {
    master: Option<Vec<u8>>,
    /// The handshake traffic secrets of TLS 1.3, of the client and the server.
    handshake: [Vec<u8>; 2],
    /// The secrets of TLS 1.3 by their place in [`LABELS`], which are written
    /// out in hex only where they are asked for.
    traffic: [Option<Vec<u8>>; 7],
}

const LABELS: [&str; 7] = [
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
    "EARLY_EXPORTER_SECRET",
];

#[derive(Debug, Default)]
pub struct Keys(Mutex<Found>);

impl Keys {
    fn lock(&self) -> MutexGuard<'_, Found> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The master secret of TLS 1.2.
    pub fn master(&self) -> Option<Vec<u8>> {
        self.lock().master.clone()
    }

    pub fn secrets(&self) -> Secrets {
        let found = self.lock();
        let [
            client_early_traffic,
            client_handshake_traffic,
            server_handshake_traffic,
            client_traffic,
            server_traffic,
            exporter,
            early_exporter,
        ] = found.traffic.each_ref().map(|secret| {
            let secret = secret.as_ref()?;
            Some(secret.iter().map(|b| format!("{b:02x}")).collect())
        });
        Secrets {
            client_early_traffic,
            client_handshake_traffic,
            server_handshake_traffic,
            client_traffic,
            server_traffic,
            exporter,
            early_exporter,
        }
    }

    /// The Finished which `ssl_fc_unique_id` and `ssl_bc_unique_id` answer
    /// with, on the side of the server or the client: the first one of the
    /// handshake for a server (`tls-unique`), and for a client the other one.
    pub fn unique_id(&self, handshake: &Handshake, server_side: bool) -> Option<Vec<u8>> {
        let found = self.lock();
        let [client, server] = &found.handshake;
        let secret = if client.is_empty() {
            Secret::Tls12 {
                master: found.master.as_deref()?,
            }
        } else {
            Secret::Tls13 { client, server }
        };
        finished::finished(handshake, &secret, server_side == handshake.resumed)
    }
}

impl rustls::KeyLog for Keys {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        let mut found = self.lock();
        if label == "CLIENT_RANDOM" {
            found.master = Some(secret.to_vec());
            return;
        }
        match label {
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => found.handshake[0] = secret.to_vec(),
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => found.handshake[1] = secret.to_vec(),
            _ => {}
        }
        if let Some(at) = LABELS.iter().position(|&known| known == label) {
            found.traffic[at] = Some(secret.to_vec());
        }
    }
}

#[cfg(test)]
#[test]
fn each_secret_has_its_place() {
    let keys = Keys::default();
    for (at, label) in (0u8..).zip(LABELS) {
        rustls::KeyLog::log(&keys, label, &[], &[at, 0xab]);
    }
    let found = keys.secrets();
    let all = [
        found.client_early_traffic,
        found.client_handshake_traffic,
        found.server_handshake_traffic,
        found.client_traffic,
        found.server_traffic,
        found.exporter,
        found.early_exporter,
    ];
    for (at, secret) in all.into_iter().enumerate() {
        assert_eq!(secret, Some(format!("{at:02x}ab")));
    }
}
