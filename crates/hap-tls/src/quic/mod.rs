//! QUIC packet protection (RFC 9001, RFC 9369) on `rustls::quic`: what C has in
//! `quic_tls.c`. rustls-graviola gives its suites no QUIC keys, so the AEAD and
//! the header protection are here; the key schedule is rustls'. Bytes in, bytes
//! out: no sockets, no clocks.
//!
//! - [`suites`] turns the TLS 1.3 suites of a selection into ones that
//!   `rustls::quic` connections can use. TLS over TCP does not use them.
//! - [`initial_keys`] gives the keys of the Initial packets; handshake, 0-RTT
//!   and 1-RTT keys come from the rustls connection (`write_hs()`,
//!   `zero_rtt_keys()`).
//! - [`OneRtt`] holds the keys of 1-RTT packets across key updates.
//! - [`retry_tag`], [`hkdf_sha256`] for Retry packets and tokens.
//!
//! A rustls connection derives its keys with the labels of the version it was
//! created with, so a server which negotiates another one (RFC 9368) has to
//! know it before it creates the connection.
//!
//! What C shows of a connection comes from rustls: the secrets for the keylog
//! through `ServerConfig::key_log`, the cipher of the logs through
//! `negotiated_cipher_suite()`; the key phase is [`OneRtt::phase`].

mod keyphase;
mod protection;
mod retry;
#[cfg(test)]
mod tests;

pub use keyphase::{LimitReached, OneRtt, OpenError};
pub use retry::{retry_tag, retry_tag_is_valid};
pub use rustls::Side;
pub use rustls::quic::{
    DirectionalKeys, HeaderProtectionKey, KeyChange, Keys, PacketKey, Secrets, Version,
};

use std::sync::LazyLock;

use rustls::crypto::CipherSuiteCommon;
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};
use rustls_graviola::suites as graviola;

use protection::Protection;

/// The version of a long header's version field, if C knows it (`quic_versions`).
pub fn version(wire: u32) -> Option<Version> {
    match wire {
        0xff00_001d => Some(Version::V1Draft),
        0x0000_0001 => Some(Version::V1),
        0x6b33_43cf => Some(Version::V2),
        _ => None,
    }
}

fn with_keys(base: SupportedCipherSuite, keys: Protection) -> Option<Tls13CipherSuite> {
    static AES_128: Protection = Protection::Aes128Gcm;
    static AES_256: Protection = Protection::Aes256Gcm;
    static CHACHA20: Protection = Protection::ChaCha20Poly1305;
    let SupportedCipherSuite::Tls13(base) = base else {
        return None;
    };
    Some(Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: base.common.suite,
            hash_provider: base.common.hash_provider,
            confidentiality_limit: base.common.confidentiality_limit,
        },
        hkdf_provider: base.hkdf_provider,
        aead_alg: base.aead_alg,
        quic: Some(match keys {
            Protection::Aes128Gcm => &AES_128,
            Protection::Aes256Gcm => &AES_256,
            Protection::ChaCha20Poly1305 => &CHACHA20,
        }),
    })
}

/// The suites with QUIC keys, AES-128-GCM first.
static SUITES: LazyLock<Vec<Tls13CipherSuite>> = LazyLock::new(|| {
    [
        (graviola::TLS13_AES_128_GCM_SHA256, Protection::Aes128Gcm),
        (graviola::TLS13_AES_256_GCM_SHA384, Protection::Aes256Gcm),
        (
            graviola::TLS13_CHACHA20_POLY1305_SHA256,
            Protection::ChaCha20Poly1305,
        ),
    ]
    .into_iter()
    .filter_map(|(base, keys)| with_keys(base, keys))
    .collect()
});

fn suite(id: CipherSuite) -> Option<&'static Tls13CipherSuite> {
    SUITES.iter().find(|s| s.common.suite == id)
}

/// The suite of the Initial packets, `TLS_AES_128_GCM_SHA256`.
#[allow(clippy::expect_used)]
fn initial_suite() -> &'static Tls13CipherSuite {
    // It is the first entry of `SUITES`, made from a TLS 1.3 suite.
    suite(CipherSuite::TLS13_AES_128_GCM_SHA256).expect("a suite of the list above")
}

/// The TLS 1.3 suites of `selected` with QUIC keys, in its order. TLS 1.2 ones
/// are left out, as QUIC has none.
///
/// rustls makes no QUIC connection without `TLS_AES_128_GCM_SHA256` among the
/// suites, because it takes the Initial keys from there. A selection without it
/// has to be handled by the caller.
pub fn suites(selected: &[SupportedCipherSuite]) -> Vec<SupportedCipherSuite> {
    selected
        .iter()
        .filter_map(|s| suite(s.suite()))
        .map(SupportedCipherSuite::Tls13)
        .collect()
}

/// The keys of the Initial packets for the Destination Connection ID of the
/// client's first one (or of its first one after a Retry).
pub fn initial_keys(version: Version, client_dcid: &[u8], side: Side) -> Keys {
    static AES_128: Protection = Protection::Aes128Gcm;
    Keys::initial(version, initial_suite(), &AES_128, client_dcid, side)
}

/// HKDF-SHA256, extract with `salt` and expand with `label` as the whole info:
/// `quic_hkdf_extract_and_expand()`. C derives the stateless reset token with
/// it, and the key and IV of Retry and NEW_TOKEN tokens (labels `retry token
/// key`, `retry token iv`, `token key`, `token iv`). `out` is at most 8160
/// bytes, else the result is false.
#[must_use]
pub fn hkdf_sha256(secret: &[u8], salt: &[u8], label: &[u8], out: &mut [u8]) -> bool {
    initial_suite()
        .hkdf_provider
        .extract_from_secret(Some(salt), secret)
        .expand_slice(&[label], out)
        .is_ok()
}
