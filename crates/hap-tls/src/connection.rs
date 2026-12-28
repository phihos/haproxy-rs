//! What is known of one TLS connection, which the fetches, the logs and the
//! PROXY protocol header are answered from.
//! C: ssl_sample.c, which asks OpenSSL's `SSL` object.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::hello::Capture;
use crate::server::Outcome;
use crate::x509::Certificate;

/// The secrets of TLS 1.3 as `tune.ssl.keylog` keeps them, in hexadecimal.
#[derive(Clone, Debug, Default)]
pub struct Secrets {
    pub client_early_traffic: Option<String>,
    pub client_handshake_traffic: Option<String>,
    pub server_handshake_traffic: Option<String>,
    pub client_traffic: Option<String>,
    pub server_traffic: Option<String>,
    pub exporter: Option<String>,
    pub early_exporter: Option<String>,
}

/// That early data arrived on a connection.
#[derive(Clone, Debug)]
pub struct Early {
    /// Set once the handshake has completed.
    pub complete: Arc<AtomicBool>,
    /// What says that early data came stays after the handshake: not in
    /// `mode tcp`, where C takes `CO_FL_EARLY_DATA` back.
    pub stays: bool,
}

impl Early {
    /// The handshake still goes on (`ssl_fc_has_early`).
    pub fn pending(&self) -> bool {
        !self.complete.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionData {
    pub early: Option<Early>,
    /// The handshake has completed; else it failed with what is here.
    pub established: bool,
    /// It has neither completed nor failed: it was given up while it went on
    /// (`CO_FL_WAIT_XPRT` without `err_code`). Only of a server's.
    pub pending: bool,
    /// `TLSv1.3`
    pub version: &'static str,
    /// The number of the suite, if one was agreed.
    pub suite: Option<u16>,
    /// The group of the key exchange, also that of a resumed session.
    pub group: Option<u16>,
    pub alpn: Option<Vec<u8>>,
    /// The server name as the client wrote it.
    pub server_name: Option<Vec<u8>>,
    /// The path of the certificate that was chosen (`ssl_fc_crtname`).
    pub certificate_name: Option<Arc<[u8]>>,
    pub resumed: bool,
    /// OpenSSL's number for why the handshake failed, 0 for no error.
    pub error: u32,
    /// And `ERR_error_string()` of it.
    pub error_text: Option<String>,
    pub client_random: Option<[u8; 32]>,
    pub server_random: Option<[u8; 32]>,
    /// The ClientHello, with `tune.ssl.capture-buffer-size`.
    pub capture: Option<Box<Capture>>,
    /// Empty for none.
    pub session_id: Vec<u8>,
    /// The master secret of TLS 1.2.
    pub master_secret: Option<Vec<u8>>,
    /// A Finished message of the handshake, once it can be had.
    pub unique_id: Option<Vec<u8>>,
    pub secrets: Secrets,
    /// The certificate served.
    pub own: Option<Arc<Certificate>>,
    /// The client's certificate: of this handshake, or of the session.
    pub peer: Option<Arc<Certificate>>,
    /// What the client sent with it in this handshake.
    pub peer_chain: Vec<Vec<u8>>,
    /// The end of the chain built by this handshake (`ssl_c_r_dn`).
    pub root: Option<Arc<Certificate>>,
    pub verification: Outcome,
}

impl ConnectionData {
    /// `SSL_get_cipher_name()`
    pub fn cipher_name(&self) -> &'static str {
        self.suite
            .and_then(crate::x509::cipher_name)
            .unwrap_or("(NONE)")
    }

    /// The size of the cipher's key, the second result of
    /// `SSL_get_cipher_bits()`.
    pub fn algorithm_bits(&self) -> Option<u32> {
        Some(match self.suite? {
            0x1301 | 0x1304 | 0x1305 | 0xc02b | 0xc02f | 0xc09e | 0xc0a2 | 0xc0ac | 0xc0ae => 128,
            _ => 256,
        })
    }

    /// The bits the cipher counts for, `SSL_get_cipher_bits()`.
    pub fn cipher_bits(&self) -> Option<u32> {
        Some(match self.suite? {
            // The strength of CCM with a tag of 8 bytes is counted as 64.
            0x1305 | 0xc0a2 | 0xc0a3 | 0xc0ae | 0xc0af => 64,
            0x1301 | 0x1304 | 0xc02b | 0xc02f | 0xc09e | 0xc0ac => 128,
            _ => 256,
        })
    }

    /// `SSL_get0_group_name()`
    pub fn group_name(&self) -> Option<&'static str> {
        Some(match self.group? {
            0x0017 => "secp256r1",
            0x0018 => "secp384r1",
            0x0019 => "secp521r1",
            0x0016 => "secp256k1",
            0x001a => "brainpoolP256r1",
            0x001b => "brainpoolP384r1",
            0x001f => "brainpoolP256r1tls13",
            0x0020 => "brainpoolP384r1tls13",
            0x001d => "x25519",
            0x11ec => "X25519MLKEM768",
            0x0100 => "ffdhe2048",
            0x0101 => "ffdhe3072",
            0x0102 => "ffdhe4096",
            0x0103 => "ffdhe6144",
            0x0104 => "ffdhe8192",
            0x0200 => "MLKEM512",
            0x0201 => "MLKEM768",
            0x0202 => "MLKEM1024",
            0x11eb => "SecP256r1MLKEM768",
            0x11ed => "SecP384r1MLKEM1024",
            _ => return None,
        })
    }
}

/// Fills `out` with random bytes fit for secrets. False if the system gives
/// none.
pub fn random_bytes(out: &mut [u8]) -> bool {
    graviola::random::fill(out).is_ok()
}

/// A session identifier of no meaning beyond telling connections apart.
pub fn random_id() -> Vec<u8> {
    let mut id = [0; 32];
    match graviola::random::fill(&mut id) {
        Ok(()) => id.to_vec(),
        Err(_) => Vec::new(),
    }
}
