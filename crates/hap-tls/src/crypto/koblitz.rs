//! ECDSA on secp256k1 and the brainpool curves of 256 and 384 bits, from the
//! RustCrypto curves: signatures with a private key and their verification.
//! C (OpenSSL 3.5): ecdsa_sig.c, t1_lib.c: tls_choose_sigalg()

use std::fmt;

use bp256::BrainpoolP256r1;
use bp384::BrainpoolP384r1;
use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::Secp256k1;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::x509::Curve;

/// The content of the `AlgorithmIdentifier` of a key on each.
const SECP256K1: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a";
const BRAINPOOL256: &[u8] =
    b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x09\x2b\x24\x03\x03\x02\x08\x01\x01\x07";
const BRAINPOOL384: &[u8] =
    b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x09\x2b\x24\x03\x03\x02\x08\x01\x01\x0b";

/// The curve of a key whose `AlgorithmIdentifier` is one of these.
pub(super) fn curve_of(key_algorithm: &[u8]) -> Option<Curve> {
    match key_algorithm {
        SECP256K1 => Some(Curve::Secp256k1),
        BRAINPOOL256 => Some(Curve::BrainpoolP256),
        BRAINPOOL384 => Some(Curve::BrainpoolP384),
        _ => None,
    }
}

/// A private key on one of them.
pub(super) enum Secret {
    Secp256k1(k256::ecdsa::SigningKey),
    BrainpoolP256(ecdsa::SigningKey<BrainpoolP256r1>),
    BrainpoolP384(ecdsa::SigningKey<BrainpoolP384r1>),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ecdsa")
    }
}

/// `digest` as long as the order or longer: a shorter one stands for the same
/// number with zeros in front, of a longer one the first bytes count.
fn fit(digest: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0; size.saturating_sub(digest.len())];
    out.extend_from_slice(&digest[..digest.len().min(size)]);
    out
}

impl Secret {
    pub(super) fn new(curve: Curve, scalar: &[u8]) -> Option<Secret> {
        let size = match curve {
            Curve::BrainpoolP384 => 48,
            _ => 32,
        };
        let start = scalar.iter().position(|&b| b != 0)?;
        let scalar = &scalar[start..];
        if scalar.len() > size {
            return None;
        }
        let scalar = Zeroizing::new(fit(scalar, size));
        Some(match curve {
            Curve::Secp256k1 => {
                Secret::Secp256k1(k256::ecdsa::SigningKey::from_slice(&scalar).ok()?)
            }
            Curve::BrainpoolP256 => {
                Secret::BrainpoolP256(ecdsa::SigningKey::from_slice(&scalar).ok()?)
            }
            Curve::BrainpoolP384 => {
                Secret::BrainpoolP384(ecdsa::SigningKey::from_slice(&scalar).ok()?)
            }
            _ => return None,
        })
    }

    /// The signature of a digest, `r` and `s` in DER.
    pub(super) fn sign(&self, digest: &[u8]) -> Option<Vec<u8>> {
        macro_rules! sign {
            ($key:expr, $size:literal, $curve:ty) => {{
                let signature: ecdsa::Signature<$curve> =
                    $key.sign_prehash(&fit(digest, $size)).ok()?;
                signature.to_der().as_bytes().to_vec()
            }};
        }
        Some(match self {
            Secret::Secp256k1(key) => sign!(key, 32, Secp256k1),
            Secret::BrainpoolP256(key) => sign!(key, 32, BrainpoolP256r1),
            Secret::BrainpoolP384(key) => sign!(key, 48, BrainpoolP384r1),
        })
    }
}

/// Whether the uncompressed point `key` on `curve` signed the digest.
pub(super) fn verify(curve: Curve, key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    macro_rules! verify {
        ($curve:ty, $size:literal) => {
            ecdsa::VerifyingKey::<$curve>::from_sec1_bytes(key)
                .ok()
                .zip(ecdsa::Signature::<$curve>::from_der(signature).ok())
                .is_some_and(|(key, signature)| {
                    key.verify_prehash(&fit(digest, $size), &signature).is_ok()
                })
        };
    }
    key.first() == Some(&4)
        && match curve {
            // `s` above half the order is as good to OpenSSL.
            Curve::Secp256k1 => k256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .ok()
                .zip(k256::ecdsa::Signature::from_der(signature).ok())
                .is_some_and(|(key, signature)| {
                    let signature = signature.normalize_s();
                    key.verify_prehash(&fit(digest, 32), &signature).is_ok()
                }),
            Curve::BrainpoolP256 => verify!(BrainpoolP256r1, 32),
            Curve::BrainpoolP384 => verify!(BrainpoolP384r1, 48),
            _ => false,
        }
}

#[derive(Debug)]
struct Verify {
    key: &'static [u8],
    signature: AlgorithmIdentifier,
    digest: fn(&[u8]) -> Vec<u8>,
}

impl SignatureVerificationAlgorithm for Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.key)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        curve_of(self.key)
            .is_some_and(|curve| verify(curve, public_key, &(self.digest)(message), signature))
            .then_some(())
            .ok_or(InvalidSignature)
    }
}

fn digest<D: Digest>(message: &[u8]) -> Vec<u8> {
    D::digest(message).to_vec()
}

macro_rules! verifiers {
    ($name:ident, $signature:ident, $hash:ty) => {
        pub(super) static $name: [&dyn SignatureVerificationAlgorithm; 3] = [
            &Verify {
                key: SECP256K1,
                signature: alg_id::$signature,
                digest: digest::<$hash>,
            },
            &Verify {
                key: BRAINPOOL256,
                signature: alg_id::$signature,
                digest: digest::<$hash>,
            },
            &Verify {
                key: BRAINPOOL384,
                signature: alg_id::$signature,
                digest: digest::<$hash>,
            },
        ];
    };
}

verifiers!(SHA256, ECDSA_SHA256, Sha256);
verifiers!(SHA384, ECDSA_SHA384, Sha384);
verifiers!(SHA512, ECDSA_SHA512, Sha512);

/// The schemes of TLS 1.3 which name a brainpool curve, and what they are
/// verified with.
pub(super) const BRAINPOOL_SCHEMES: [(u16, Curve); 2] = [
    (0x081a, Curve::BrainpoolP256),
    (0x081b, Curve::BrainpoolP384),
];
pub(super) static SCHEME_256: [&dyn SignatureVerificationAlgorithm; 1] = [SHA256[1]];
pub(super) static SCHEME_384: [&dyn SignatureVerificationAlgorithm; 1] = [SHA384[2]];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_what_it_verifies() {
        let scalar = [3; 32];
        let secret = Secret::new(Curve::Secp256k1, &scalar).expect("key");
        let point = k256::ecdsa::SigningKey::from_slice(&scalar)
            .expect("key")
            .verifying_key()
            .to_sec1_point(false);
        // A digest shorter than the order, as of SHA-1.
        let digest = [7; 20];
        let signature = secret.sign(&digest).expect("signature");
        let holds = |digest: &[u8]| verify(Curve::Secp256k1, point.as_bytes(), digest, &signature);
        assert!(holds(&digest));
        assert!(!holds(&[8; 20]));
        for curve in [Curve::BrainpoolP256, Curve::BrainpoolP384] {
            assert!(Secret::new(curve, &[0; 4]).is_none());
            assert!(Secret::new(curve, &[1]).is_some());
        }
    }
}
