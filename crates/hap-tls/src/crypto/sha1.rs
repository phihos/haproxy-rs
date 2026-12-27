//! Signatures with SHA-1, MD5 and SHA-224 on certificates, revocation lists,
//! OCSP responses and, but for MD5, handshakes of TLS 1.2, which OpenSSL
//! verifies and rustls-graviola has nothing for. Whether the security level
//! lets such a certificate be is for the chain to say (`check_sig_level()`); a
//! list is not held to it.
//! C (OpenSSL 3.5): a_verify.c: ASN1_item_verify_ctx(), rsa_sign.c:
//! ossl_rsa_verify(), rsa_ossl.c: rsa_ossl_public_decrypt()

use ::sha1::{Digest, Sha1};
use md5::Md5;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rustls_pki_types::alg_id;
use sha2::Sha224;

use super::koblitz;
use super::legacy;
use super::pss::Hash;
use super::rsapublic;
use crate::x509::der::{self, Der, DerError};

/// `sha1WithRSAEncryption` and the older `sha1WithRSA`.
const RSA: [&[u8]; 2] = [
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05",
    b"\x2b\x0e\x03\x02\x1d",
];
/// `ecdsa-with-SHA1`
const ECDSA: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x01";
/// What stands before the digest in a `DigestInfo` of SHA-1.
const DIGEST_INFO: &[u8] = b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";

/// Signatures with MD5 and SHA-224: the signature algorithm, what stands
/// before the digest in a `DigestInfo`.
const RSA_MD5: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04";
const RSA_SHA224: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0e";
const ECDSA_SHA224: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x01";
const MD5_INFO: &[u8] = b"\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10";
const SHA224_INFO: &[u8] =
    b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c";

/// The algorithm of an `AlgorithmIdentifier`'s content. OpenSSL does not look
/// at the parameters of the ones here, whatever they are.
pub(super) fn algorithm_of(identifier: &[u8]) -> Result<&[u8], DerError> {
    let mut fields = Der::new(identifier);
    let oid = fields.expect(der::OID)?.content;
    if !fields.is_empty() {
        fields.any()?;
        fields.end()?;
    }
    Ok(oid)
}

/// Whether `key`, of the kind `key_algorithm` names, signed `message` with
/// SHA-1 and the algorithm of `identifier`; false for any other algorithm.
pub(super) fn signed(
    identifier: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(oid) = algorithm_of(identifier) else {
        return false;
    };
    if RSA.contains(&oid) {
        key_algorithm == alg_id::RSA_ENCRYPTION.as_ref()
            && rsa(key, DIGEST_INFO, &Sha1::digest(message), signature)
    } else if oid == ECDSA {
        ecdsa(key_algorithm, key, &Sha1::digest(message), signature)
    } else {
        false
    }
}

/// A signature of a handshake with `scheme`, one of those of [`legacy`].
pub(super) fn handshake(
    scheme: u16,
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Some(digest) = legacy::digest(scheme, message) else {
        return false;
    };
    let rsa_key = key_algorithm == alg_id::RSA_ENCRYPTION.as_ref();
    match scheme {
        legacy::RSA_SHA1 => rsa_key && rsa(key, DIGEST_INFO, &digest, signature),
        legacy::RSA_SHA224 => rsa_key && rsa(key, SHA224_INFO, &digest, signature),
        _ => ecdsa(key_algorithm, key, &digest, signature),
    }
}

/// [`signed`] for the other two digests.
pub(super) fn signed_md5_sha224(
    identifier: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(oid) = algorithm_of(identifier) else {
        return false;
    };
    let rsa_key = key_algorithm == alg_id::RSA_ENCRYPTION.as_ref();
    match oid {
        RSA_MD5 => rsa_key && rsa(key, MD5_INFO, &Md5::digest(message), signature),
        RSA_SHA224 => rsa_key && rsa(key, SHA224_INFO, &Sha224::digest(message), signature),
        ECDSA_SHA224 => ecdsa(key_algorithm, key, &Sha224::digest(message), signature),
        _ => false,
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512, whose `DigestInfo`
/// differ in two bytes and a length.
pub(super) fn pkcs1(hash: Hash, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (number, size) = match hash {
        Hash::Sha256 => (1, 32),
        Hash::Sha384 => (2, 48),
        Hash::Sha512 => (3, 64),
        Hash::Sha1 | Hash::Sha224 => return false,
    };
    let mut info = vec![0x30, size + 17, 0x30, 0x0d, 0x06, 0x09];
    info.extend_from_slice(b"\x60\x86\x48\x01\x65\x03\x04\x02");
    info.extend_from_slice(&[number, 0x05, 0x00, 0x04, size]);
    rsa(key, &info, &hash.digest(&[message]), signature)
}

/// The digest as a number of the size of the curve's order.
fn ecdsa(key_algorithm: &[u8], key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    if key_algorithm == alg_id::ECDSA_P256.as_ref() {
        p256(key, &pad::<32>(digest), signature)
    } else if key_algorithm == alg_id::ECDSA_P384.as_ref() {
        p384(key, &pad::<48>(digest), signature)
    } else if key_algorithm == alg_id::ECDSA_P521.as_ref() {
        super::p521::verify_digest(key, digest, signature)
    } else {
        koblitz::curve_of(key_algorithm)
            .is_some_and(|curve| koblitz::verify(curve, key, digest, signature))
    }
}

pub(super) fn pad<const N: usize>(digest: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out[N - digest.len()..].copy_from_slice(digest);
    out
}

/// The points and signatures taken are those of the other digests: an
/// uncompressed point, and `r` and `s` in DER.
fn p256(key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::{Signature, VerifyingKey};
    key.first() == Some(&4)
        && VerifyingKey::from_sec1_bytes(key)
            .ok()
            .zip(Signature::from_der(signature).ok())
            .is_some_and(|(key, signature)| key.verify_prehash(digest, &signature).is_ok())
}

fn p384(key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    use p384::ecdsa::{Signature, VerifyingKey};
    key.first() == Some(&4)
        && VerifyingKey::from_sec1_bytes(key)
            .ok()
            .zip(Signature::from_der(signature).ok())
            .is_some_and(|(key, signature)| key.verify_prehash(digest, &signature).is_ok())
}

/// RSASSA-PKCS1-v1_5 (RFC 8017, 8.2.2).
fn rsa(key: &[u8], info: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let Some((recovered, _)) = rsapublic::open(key, signature) else {
        return false;
    };
    // The whole block is built and compared: nothing of it is parsed.
    let tail = info.len() + digest.len();
    let Some(padding) = recovered.len().checked_sub(tail + 3).filter(|&n| n >= 8) else {
        return false;
    };
    let mut expected = vec![0, 1];
    expected.resize(2 + padding, 0xff);
    expected.push(0);
    expected.extend_from_slice(info);
    expected.extend_from_slice(digest);
    recovered == expected
}

#[cfg(test)]
mod tests;
