//! The secrets of one connection, which rustls gives to its key log.
//! C: ssl_sock.c: SSL_CTX_keylog(), ssl_sock_keylog

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::connection::Secrets;

#[derive(Debug, Default)]
struct Found {
    master: Option<Vec<u8>>,
    secrets: Secrets,
}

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
        self.lock().secrets.clone()
    }
}

impl rustls::KeyLog for Keys {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        let mut found = self.lock();
        if label == "CLIENT_RANDOM" {
            found.master = Some(secret.to_vec());
            return;
        }
        let secrets = &mut found.secrets;
        let into = match label {
            "CLIENT_EARLY_TRAFFIC_SECRET" => &mut secrets.client_early_traffic,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => &mut secrets.client_handshake_traffic,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => &mut secrets.server_handshake_traffic,
            "CLIENT_TRAFFIC_SECRET_0" => &mut secrets.client_traffic,
            "SERVER_TRAFFIC_SECRET_0" => &mut secrets.server_traffic,
            "EXPORTER_SECRET" => &mut secrets.exporter,
            "EARLY_EXPORTER_SECRET" => &mut secrets.early_exporter,
            _ => return,
        };
        *into = Some(secret.iter().map(|b| format!("{b:02x}")).collect());
    }
}
