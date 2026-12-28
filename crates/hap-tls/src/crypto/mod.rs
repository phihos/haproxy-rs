//! What OpenSSL does and rustls-graviola has nothing for, given to rustls from
//! outside: the provider all connections are made with.

pub(crate) mod ccm;
mod compressed;
mod curves;
pub(crate) mod dhe;
mod dsa;
pub(crate) mod ecdsa;
mod koblitz;
mod legacy;
pub(crate) mod mldsa;
mod mlkem;
mod p521;
mod pss;
mod rsapublic;
mod rsasize;
mod sha1;
#[cfg(test)]
mod testing;

use std::sync::{Arc, LazyLock};

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::sign::SigningKey;
use rustls::{Error, SignatureScheme};

use crate::store::key::PrivateKey;
use crate::x509::{Algorithm, Curve, PublicKey};

/// rustls-graviola with what is added to it.
pub(crate) fn provider() -> CryptoProvider {
    let mut provider = rustls_graviola::default_provider();
    provider.kx_groups.push(p521::GROUP);
    provider.kx_groups.extend(curves::GROUPS);
    provider.kx_groups.extend(mlkem::GROUPS);
    provider.kx_groups.extend(dhe::named());
    static ADDED: LazyLock<Vec<rustls::SupportedCipherSuite>> = LazyLock::new(|| {
        let known = rustls_graviola::default_provider().cipher_suites;
        [dhe::suites(&known), ccm::suites(&known)].concat()
    });
    provider.cipher_suites.extend(ADDED.iter().copied());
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
    // Those of RSA take keys of every size OpenSSL does.
    let sized: Vec<(
        &'static dyn SignatureVerificationAlgorithm,
        &'static dyn SignatureVerificationAlgorithm,
    )> = base
        .all
        .iter()
        .filter_map(|&a| Some((a, rsasize::AnySize::of(a)?)))
        .collect();
    let widened = |a: &'static dyn SignatureVerificationAlgorithm| {
        let found = sized.iter().find(|(known, _)| {
            known.public_key_alg_id() == a.public_key_alg_id()
                && known.signature_alg_id() == a.signature_alg_id()
        });
        found.map_or(a, |(_, sized)| *sized)
    };
    let mut all: Vec<_> = base.all.iter().map(|&a| widened(a)).collect();
    all.extend_from_slice(&p521::ALL);
    let others = [koblitz::SHA256, koblitz::SHA384, koblitz::SHA512];
    all.extend(others.concat());
    all.extend(mldsa::VERIFY);
    let mut mapping: Vec<(
        SignatureScheme,
        Vec<&'static dyn SignatureVerificationAlgorithm>,
    )> = base
        .mapping
        .iter()
        .map(|&(scheme, list)| (scheme, list.iter().map(|&a| widened(a)).collect()))
        .collect();
    for (scheme, list) in &mut mapping {
        // In TLS 1.2 a scheme names a hash for a key on any curve.
        match *scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                list.push(p521::VERIFY_SHA256);
                list.extend(koblitz::SHA256);
            }
            SignatureScheme::ECDSA_NISTP384_SHA384 => {
                list.push(p521::VERIFY_SHA384);
                list.extend(koblitz::SHA384);
            }
            _ => {}
        }
    }
    let mut sha512 = p521::SCHEME_SHA512.to_vec();
    sha512.extend(koblitz::SHA512);
    mapping.push((SignatureScheme::ECDSA_NISTP521_SHA512, sha512));
    let brainpool = [&koblitz::SCHEME_256, &koblitz::SCHEME_384];
    for ((scheme, _), verify) in koblitz::BRAINPOOL_SCHEMES.into_iter().zip(brainpool) {
        mapping.push((SignatureScheme::from(scheme), verify.to_vec()));
    }
    for ((scheme, _), verify) in pss::SCHEMES.into_iter().zip(&pss::VERIFY) {
        mapping.push((SignatureScheme::from(scheme), verify.to_vec()));
    }
    for (set, verify) in [44, 65, 87].into_iter().zip(mldsa::VERIFY) {
        mapping.push((mldsa::scheme(set), vec![verify]));
    }
    let legacy = legacy::mapping();
    mapping.retain(|(scheme, _)| !legacy.iter().any(|(own, _)| own == scheme));
    mapping.extend(legacy::mapping().map(|(scheme, list)| (scheme, list.to_vec())));
    // OpenSSL takes a point however it is written.
    let all: Vec<_> = all.into_iter().map(compressed::any_point).collect();
    let mapping: Vec<_> = mapping
        .into_iter()
        .map(|(scheme, list)| {
            let list: Vec<_> = list.into_iter().map(compressed::any_point).collect();
            (scheme, &*list.leak())
        })
        .collect();
    WebPkiSupportedAlgorithms {
        all: all.leak(),
        mapping: mapping.leak(),
    }
});

/// Whether a handshake scheme is one for the kind of this key, as OpenSSL
/// holds a peer to (`tls12_check_peer_sigalg()`): `rsa_pss_pss_*` for the keys
/// of their own kind and only those, within what the key allows.
pub(crate) fn scheme_fits(scheme: SignatureScheme, public: &PublicKey) -> bool {
    let scheme = u16::from(scheme);
    let own = pss::SCHEMES.iter().any(|&(id, _)| id == scheme);
    if public.algorithm != Algorithm::RsaPss {
        return !own;
    }
    pss::restriction(public.pss.as_deref()).is_ok_and(|r| pss::schemes(r).any(|id| id == scheme))
}

/// Signatures of certificates and revocation lists which the list of
/// algorithms has no entry for. The first two are the content of an
/// `AlgorithmIdentifier`.
pub(crate) fn signed(
    signature_algorithm: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let arguments = (signature_algorithm, key_algorithm, key, message, signature);
    let (a, b, c, d, e) = arguments;
    sha1::signed(a, b, c, d, e)
        || sha1::signed_md5_sha224(a, b, c, d, e)
        || pss::signed(a, b, c, d, e)
        || any_parameters(a, b, c, d, e)
        || dsa::signed(a, b, c, d, e)
}

/// `signed` for the algorithms of the list whose parameters are not those the
/// list names: OpenSSL does not look at them.
fn any_parameters(
    signature_algorithm: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(oid) = sha1::algorithm_of(signature_algorithm) else {
        return false;
    };
    ALGORITHMS.all.iter().any(|a| {
        a.public_key_alg_id().as_ref() == key_algorithm
            && sha1::algorithm_of(a.signature_alg_id().as_ref()) == Ok(oid)
            // Its parameters say how to verify.
            && oid != PSS
            && a.verify_signature(key, message, signature).is_ok()
    })
}

/// `rsassaPss`
const PSS: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";

/// The number of a curve as a group.
pub(crate) fn curve_group(curve: Curve) -> Option<u16> {
    Some(match curve {
        Curve::P256 => 23,
        Curve::P384 => 24,
        Curve::P521 => 25,
        Curve::Secp256k1 => 22,
        Curve::BrainpoolP256 => 26,
        Curve::BrainpoolP384 => 27,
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
        Curve::BrainpoolP256 => SignatureScheme::from(0x081a),
        Curve::BrainpoolP384 => SignatureScheme::from(0x081b),
        _ => return None,
    })
}

/// What signs for a certificate with `public` and its private `key` in TLS 1.3,
/// or in what came before it, if something can.
pub(crate) fn signing_key(
    key: &PrivateKey,
    public: &PublicKey,
    tls13: bool,
) -> Result<Arc<dyn SigningKey>, Error> {
    let unusable = || Error::General("a key which cannot sign".to_string());
    if let Algorithm::Ec(curve) = key.algorithm {
        return ecdsa::signing_key(key, curve, tls13).ok_or_else(unusable);
    }
    if key.algorithm == Algorithm::RsaPss {
        let der = key.der().ok_or_else(unusable)?;
        return pss::signing_key(&der, public.pss.as_deref()).ok_or_else(unusable);
    }
    if let Algorithm::MlDsa(set) = key.algorithm {
        let secret = key.mldsa(set).ok_or_else(unusable)?;
        return Ok(mldsa::signing_key(set, secret));
    }
    let der = key.der().ok_or_else(unusable)?;
    let loaded = rustls_graviola::default_provider()
        .key_provider
        .load_private_key(der.clone_key())?;
    if !tls13 && key.algorithm == Algorithm::Rsa {
        return Ok(legacy::rsa_key(loaded, der));
    }
    Ok(loaded)
}
