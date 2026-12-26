//! What OpenSSL does and rustls-graviola has nothing for, given to rustls from
//! outside: the provider all connections are made with.

mod ecdsa;
mod p521;
mod sha1;
#[cfg(test)]
mod testing;

use std::sync::{Arc, LazyLock};

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::sign::SigningKey;
use rustls::{Error, SignatureScheme};

use crate::store::key::PrivateKey;
use crate::x509::{Algorithm, Curve};

pub use sha1::sha1_signed;

/// rustls-graviola with what is added to it.
pub(crate) fn provider() -> CryptoProvider {
    let mut provider = rustls_graviola::default_provider();
    provider.kx_groups.push(p521::GROUP);
    provider.signature_verification_algorithms = *ALGORITHMS;
    provider
}

/// What certificates and handshakes are verified with.
pub(crate) fn algorithms() -> WebPkiSupportedAlgorithms {
    *ALGORITHMS
}

static ALGORITHMS: LazyLock<WebPkiSupportedAlgorithms> = LazyLock::new(|| {
    let base = rustls_graviola::default_provider().signature_verification_algorithms;
    // Each set is made once, for as long as the process runs.
    let mut all = base.all.to_vec();
    all.extend_from_slice(&p521::ALL);
    let mut mapping: Vec<(
        SignatureScheme,
        Vec<&'static dyn SignatureVerificationAlgorithm>,
    )> = base
        .mapping
        .iter()
        .map(|&(scheme, list)| (scheme, list.to_vec()))
        .collect();
    for (scheme, list) in &mut mapping {
        // In TLS 1.2 a scheme names a hash for a key on any curve.
        match *scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => list.push(p521::VERIFY_SHA256),
            SignatureScheme::ECDSA_NISTP384_SHA384 => list.push(p521::VERIFY_SHA384),
            _ => {}
        }
    }
    mapping.push((
        SignatureScheme::ECDSA_NISTP521_SHA512,
        p521::SCHEME_SHA512.to_vec(),
    ));
    let mapping: Vec<_> = mapping
        .into_iter()
        .map(|(scheme, list)| (scheme, &*list.leak()))
        .collect();
    WebPkiSupportedAlgorithms {
        all: all.leak(),
        mapping: mapping.leak(),
    }
});

/// The number of a curve as a group.
pub(crate) fn curve_group(curve: Curve) -> Option<u16> {
    Some(match curve {
        Curve::P256 => 23,
        Curve::P384 => 24,
        Curve::P521 => 25,
        Curve::Secp256k1 => 22,
        Curve::P224 => 21,
        Curve::Other => return None,
    })
}

/// The one scheme of TLS 1.3 for a key on `curve`.
pub(crate) fn curve_scheme(curve: Curve) -> Option<SignatureScheme> {
    Some(match curve {
        Curve::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
        Curve::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
        Curve::P521 => SignatureScheme::ECDSA_NISTP521_SHA512,
        _ => return None,
    })
}

/// What signs with `key` in TLS 1.3, or in what came before it, if something
/// can.
pub(crate) fn signing_key(key: &PrivateKey, tls13: bool) -> Result<Arc<dyn SigningKey>, Error> {
    let unusable = || Error::General("a key which cannot sign".to_string());
    if let Algorithm::Ec(curve) = key.algorithm {
        return ecdsa::signing_key(key, curve, tls13).ok_or_else(unusable);
    }
    rustls_graviola::default_provider()
        .key_provider
        .load_private_key(key.der().ok_or_else(unusable)?)
}
