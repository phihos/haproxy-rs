//! SHA-1 and SHA-224 in the handshake signatures of TLS 1.2, which
//! rustls-graviola neither makes nor verifies: PKCS #1 v1.5 from the `rsa`
//! crate, ECDSA from the RustCrypto curves.
//! C (OpenSSL 3.5): t1_lib.c: tls_choose_sigalg(), tls12_check_peer_sigalg()

use std::fmt;
use std::sync::{Arc, OnceLock};

use ::sha1::{Digest, Sha1};
use rsa::Pkcs1v15Sign;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use sha2::Sha224;

use super::sha1;

pub(super) const RSA_SHA1: u16 = 0x0201;
pub(super) const ECDSA_SHA1: u16 = 0x0203;
pub(super) const RSA_SHA224: u16 = 0x0301;
pub(super) const ECDSA_SHA224: u16 = 0x0303;

/// The digest a scheme of these signs, `None` for any other scheme.
pub(super) fn digest(scheme: u16, message: &[u8]) -> Option<Vec<u8>> {
    match scheme {
        RSA_SHA1 | ECDSA_SHA1 => Some(Sha1::digest(message).to_vec()),
        RSA_SHA224 | ECDSA_SHA224 => Some(Sha224::digest(message).to_vec()),
        _ => None,
    }
}

/// An RSA key of TLS 1.2 or older, which signs with these two hashes too.
pub(super) fn rsa_key(
    inner: Arc<dyn SigningKey>,
    der: PrivateKeyDer<'static>,
) -> Arc<dyn SigningKey> {
    Arc::new(Rsa {
        inner,
        secret: Arc::new(Secret {
            der,
            key: OnceLock::new(),
        }),
    })
}

#[derive(Debug)]
struct Rsa {
    inner: Arc<dyn SigningKey>,
    secret: Arc<Secret>,
}

/// The key as the `rsa` crate has it, which is made when it is first needed.
struct Secret {
    der: PrivateKeyDer<'static>,
    key: OnceLock<Option<rsa::PrivateKey>>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rsa")
    }
}

#[derive(Debug)]
struct Signing {
    secret: Arc<Secret>,
    scheme: u16,
}

impl SigningKey for Rsa {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.iter().find_map(|&s| match u16::from(s) {
            scheme @ (RSA_SHA1 | RSA_SHA224) => Some(Box::new(Signing {
                secret: self.secret.clone(),
                scheme,
            }) as Box<dyn Signer>),
            _ => self.inner.choose_scheme(&[s]),
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Signer for Signing {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let failed = || Error::General("signing failed".to_string());
        let key = self.secret.key.get_or_init(|| match &self.secret.der {
            PrivateKeyDer::Pkcs8(der) => {
                rsa::PrivateKey::from_pkcs8_der(der.secret_pkcs8_der()).ok()
            }
            PrivateKeyDer::Pkcs1(der) => {
                rsa::PrivateKey::from_pkcs1_der(der.secret_pkcs1_der()).ok()
            }
            _ => None,
        });
        let key = key.as_ref().ok_or_else(failed)?;
        let digest = digest(self.scheme, message).ok_or_else(failed)?;
        let padding = if self.scheme == RSA_SHA1 {
            Pkcs1v15Sign::new::<Sha1>()
        } else {
            Pkcs1v15Sign::new::<Sha224>()
        };
        // Blinded, as the generator is given.
        key.sign_with_rng(&mut getrandom::SysRng, padding, &digest)
            .map_err(|_| failed())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::from(self.scheme)
    }
}

/// What a peer's signature of one of these schemes is verified with.
#[derive(Debug)]
struct Verify {
    scheme: u16,
    key: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for Verify {
    // Neither is looked at for a handshake, which goes by the scheme.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        sha1::handshake(
            self.scheme,
            self.key.as_ref(),
            public_key,
            message,
            signature,
        )
        .then_some(())
        .ok_or(InvalidSignature)
    }
}

macro_rules! verifiers {
    ($scheme:expr, $($key:ident),+) => {
        [$(&Verify { scheme: $scheme, key: alg_id::$key } as &dyn SignatureVerificationAlgorithm),+]
    };
}

static RSA_1: [&dyn SignatureVerificationAlgorithm; 1] = verifiers!(RSA_SHA1, RSA_ENCRYPTION);
static RSA_224: [&dyn SignatureVerificationAlgorithm; 1] = verifiers!(RSA_SHA224, RSA_ENCRYPTION);
static ECDSA_1: [&dyn SignatureVerificationAlgorithm; 3] =
    verifiers!(ECDSA_SHA1, ECDSA_P256, ECDSA_P384, ECDSA_P521);
static ECDSA_224: [&dyn SignatureVerificationAlgorithm; 3] =
    verifiers!(ECDSA_SHA224, ECDSA_P256, ECDSA_P384, ECDSA_P521);

/// The entries of the schemes for the mapping of the provider.
pub(super) fn mapping() -> [(
    SignatureScheme,
    &'static [&'static dyn SignatureVerificationAlgorithm],
); 4] {
    [
        (SignatureScheme::from(RSA_SHA1), &RSA_1),
        (SignatureScheme::from(ECDSA_SHA1), &ECDSA_1),
        (SignatureScheme::from(RSA_SHA224), &RSA_224),
        (SignatureScheme::from(ECDSA_SHA224), &ECDSA_224),
    ]
}

#[cfg(test)]
mod tests;
