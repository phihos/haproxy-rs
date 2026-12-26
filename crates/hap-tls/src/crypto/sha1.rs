//! Signatures with SHA-1 on certificates and revocation lists, which OpenSSL
//! verifies and rustls-graviola has nothing for. Only for those: a handshake
//! is never verified here. Whether the security level lets such a certificate
//! be is for the chain to say (`check_sig_level()`); a list is not held to it.
//! C (OpenSSL 3.5): a_verify.c: ASN1_item_verify_ctx(), rsa_sign.c:
//! ossl_rsa_verify(), rsa_ossl.c: rsa_ossl_public_decrypt()

use ::sha1::{Digest, Sha1};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rustls_pki_types::alg_id;

use crate::x509::der::{self, Der, DerError, magnitude};

/// `sha1WithRSAEncryption` and the older `sha1WithRSA`.
const RSA: [&[u8]; 2] = [
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05",
    b"\x2b\x0e\x03\x02\x1d",
];
/// `ecdsa-with-SHA1`
const ECDSA: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x01";
const NULL: u8 = 0x05;
/// What stands before the digest in a `DigestInfo` of SHA-1.
const DIGEST_INFO: &[u8] = b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";

/// The algorithm of an `AlgorithmIdentifier`'s content. OpenSSL does not look
/// at the parameters of these; taken are the usual ones: none, NULL or a
/// SEQUENCE.
fn algorithm_of(identifier: &[u8]) -> Result<&[u8], DerError> {
    let mut fields = Der::new(identifier);
    let oid = fields.expect(der::OID)?.content;
    if !fields.is_empty() {
        let parameters = fields.any()?;
        let null = parameters.tag == NULL && parameters.content.is_empty();
        if !null && parameters.tag != der::SEQUENCE {
            return Err(DerError::WrongTag);
        }
        fields.end()?;
    }
    Ok(oid)
}

/// Whether `key`, of the kind `key_algorithm` names, signed `message` with
/// SHA-1 and the algorithm of `identifier`; false for any other algorithm.
pub fn sha1_signed(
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
        key_algorithm == alg_id::RSA_ENCRYPTION.as_ref() && rsa(key, message, signature)
    } else if oid == ECDSA {
        // The digest as a number of the size of the curve's order.
        let digest = Sha1::digest(message);
        if key_algorithm == alg_id::ECDSA_P256.as_ref() {
            p256(key, &pad::<32>(&digest), signature)
        } else if key_algorithm == alg_id::ECDSA_P384.as_ref() {
            p384(key, &pad::<48>(&digest), signature)
        } else if key_algorithm == alg_id::ECDSA_P521.as_ref() {
            super::p521::verify_digest(key, &digest, signature)
        } else {
            false
        }
    } else {
        false
    }
}

fn pad<const N: usize>(digest: &[u8]) -> [u8; N] {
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

/// The modulus and exponent of an `RSAPublicKey`.
fn rsa_key(key: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut fields = Der::new(key).enter(der::SEQUENCE)?;
    let modulus = magnitude(fields.expect(der::INTEGER)?.content);
    let exponent = magnitude(fields.expect(der::INTEGER)?.content);
    Ok((modulus, exponent))
}

/// RSASSA-PKCS1-v1_5 (RFC 8017, 8.2.2). The keys are those graviola takes
/// for the other digests, 2048 to 8192 bits.
fn rsa(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if graviola::signing::rsa::VerifyingKey::from_pkcs1_der(key).is_err() {
        return false;
    }
    let Ok((modulus, exponent)) = rsa_key(key) else {
        return false;
    };
    if signature.len() != modulus.len() {
        return false;
    }
    let Some(recovered) = public_operation(modulus, exponent, signature) else {
        return false;
    };
    // The whole block is built and compared: nothing of it is parsed.
    let digest = Sha1::digest(message);
    let tail = DIGEST_INFO.len() + digest.len();
    let Some(padding) = modulus.len().checked_sub(tail + 3).filter(|&n| n >= 8) else {
        return false;
    };
    let mut expected = vec![0, 1];
    expected.resize(2 + padding, 0xff);
    expected.push(0);
    expected.extend_from_slice(DIGEST_INFO);
    expected.extend_from_slice(&digest);
    recovered == expected
}

/// `signature ^ exponent mod modulus`, of the length of the modulus; `None`
/// when the signature is not below it. All of it is public.
fn public_operation(modulus: &[u8], exponent: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    let bits = u32::try_from(modulus.len()).ok()?.checked_mul(8)?;
    let number = |bytes: &[u8]| BoxedUint::from_be_slice(bytes, bits).ok();
    let n: Odd<BoxedUint> = Option::from(Odd::new(number(modulus)?))?;
    let base = number(signature)?;
    if base >= *n.as_ref() {
        return None;
    }
    let exponent = number(exponent)?;
    let params = BoxedMontyParams::new_vartime(n);
    let result = BoxedMontyForm::new(base, &params)
        .pow_bounded_exp(&exponent, exponent.bit_width_vartime())
        .retrieve()
        .to_be_bytes();
    // The limbs may hold more bytes than the modulus.
    let start = result.len().checked_sub(modulus.len())?;
    Some(result[start..].to_vec())
}

#[cfg(test)]
mod tests;
