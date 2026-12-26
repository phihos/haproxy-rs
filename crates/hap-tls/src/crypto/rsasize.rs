//! RSA signatures of keys below 2048 or above 8192 bits, which
//! rustls-graviola does not verify and OpenSSL does. Verification only, all of
//! it of public values: nothing signs with such a key here.
//! C (OpenSSL 3.5): rsa_ossl.c: rsa_ossl_public_decrypt()

use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

use super::pss::{self, Hash};
use super::sha1;

/// The algorithm of rustls-graviola, and what takes over for the sizes it
/// leaves out.
#[derive(Debug)]
pub(super) struct AnySize {
    base: &'static dyn SignatureVerificationAlgorithm,
    pss: bool,
    hash: Hash,
}

impl AnySize {
    /// `base` with the other sizes, where it is one of RSA.
    pub(super) fn of(
        base: &'static dyn SignatureVerificationAlgorithm,
    ) -> Option<&'static dyn SignatureVerificationAlgorithm> {
        if base.public_key_alg_id() != alg_id::RSA_ENCRYPTION {
            return None;
        }
        let id = base.signature_alg_id();
        let (pss, hash) = [
            (false, Hash::Sha256, alg_id::RSA_PKCS1_SHA256),
            (false, Hash::Sha384, alg_id::RSA_PKCS1_SHA384),
            (false, Hash::Sha512, alg_id::RSA_PKCS1_SHA512),
            (true, Hash::Sha256, alg_id::RSA_PSS_SHA256),
            (true, Hash::Sha384, alg_id::RSA_PSS_SHA384),
            (true, Hash::Sha512, alg_id::RSA_PSS_SHA512),
        ]
        .into_iter()
        .find_map(|(pss, hash, of)| (of == id).then_some((pss, hash)))?;
        Some(Box::leak(Box::new(AnySize { base, pss, hash })))
    }
}

impl SignatureVerificationAlgorithm for AnySize {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.base.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.base.signature_alg_id()
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let known = self.base.verify_signature(public_key, message, signature);
        if known.is_ok() || super::rsapublic::usual_size(public_key) {
            return known;
        }
        let good = if self.pss {
            pss::verify_salted(public_key, message, signature, self.hash)
        } else {
            sha1::pkcs1(self.hash, public_key, message, signature)
        };
        good.then_some(()).ok_or(InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithms;

    const KEY: &[u8] = include_bytes!("testdata/rsasize/public.der");

    #[test]
    fn a_key_of_1024_bits_verifies() {
        let cases = [
            (
                alg_id::RSA_PKCS1_SHA256,
                &include_bytes!("testdata/rsasize/pkcs1.sig")[..],
            ),
            (
                alg_id::RSA_PSS_SHA384,
                &include_bytes!("testdata/rsasize/pss.sig")[..],
            ),
        ];
        for (id, signature) in cases {
            let algorithm = algorithms()
                .all
                .iter()
                .find(|a| {
                    a.signature_alg_id() == id && a.public_key_alg_id() == alg_id::RSA_ENCRYPTION
                })
                .expect("listed");
            let verify = |message: &[u8], signature: &[u8]| {
                algorithm.verify_signature(KEY, message, signature).is_ok()
            };
            assert!(verify(b"abc", signature));
            assert!(!verify(b"abd", signature));
            let mut changed = signature.to_vec();
            changed[5] ^= 1;
            assert!(!verify(b"abc", &changed));
        }
    }
}
