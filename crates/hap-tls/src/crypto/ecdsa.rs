//! ECDSA signing on the three curves. Before TLS 1.3 a signature scheme names
//! only the hash, and OpenSSL signs with a key on any curve; in TLS 1.3 it
//! names the curve too.
//! C (OpenSSL 3.5): t1_lib.c: tls_choose_sigalg()

use std::fmt;
use std::sync::Arc;

use ::p521::ecdsa::signature::Signer as _;
use ::p521::ecdsa::signature::hazmat::PrehashSigner as _;
use graviola::hashing;
use graviola::signing::ecdsa::{P256, P384, SigningKey as Graviola};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use super::{curve_scheme, koblitz, legacy, p521, sha1};
use crate::store::key::PrivateKey;
use crate::x509::Curve;

const SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
];

enum Secret {
    P256(Graviola<P256>),
    P384(Graviola<P384>),
    P521(::p521::ecdsa::SigningKey),
    Other(koblitz::Secret),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ecdsa")
    }
}

/// The private number, for the signatures graviola does not make.
struct Scalar(Zeroizing<Vec<u8>>);

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scalar")
    }
}

/// ECDSA on P-256 or P-384 of a digest shorter than the order, which stands
/// for the same number with zeros in front.
macro_rules! short_digest {
    ($curve:ident, $size:literal, $scalar:expr, $digest:expr) => {{
        let scalar = $scalar;
        let start = scalar.len().saturating_sub($size);
        let key = ::$curve::ecdsa::SigningKey::from_slice(&sha1::pad::<$size>(&scalar[start..]))
            .map_err(|_| failed())?;
        let signature: ::$curve::ecdsa::Signature = key
            .sign_prehash(&sha1::pad::<$size>($digest))
            .map_err(|_| failed())?;
        Ok(signature.to_der().as_bytes().to_vec())
    }};
}

/// The schemes of SHA-224 and SHA-1, for what came before TLS 1.3.
const OLD: [u16; 2] = [legacy::ECDSA_SHA224, legacy::ECDSA_SHA1];

/// A key for TLS 1.3, which signs with the scheme of its curve, or for what
/// came before.
#[derive(Debug)]
struct Key {
    secret: Arc<Secret>,
    scalar: Arc<Scalar>,
    /// The scheme of TLS 1.3 for the curve; secp256k1 has none.
    own: Option<SignatureScheme>,
    any_hash: bool,
}

#[derive(Debug)]
struct Signing {
    secret: Arc<Secret>,
    scalar: Arc<Scalar>,
    scheme: SignatureScheme,
}

fn failed() -> Error {
    Error::General("signing failed".to_string())
}

macro_rules! graviola_key {
    ($curve:ident, $key:expr) => {
        match $key {
            PrivateKeyDer::Sec1(der) => Graviola::<$curve>::from_sec1_der(der.secret_sec1_der()),
            PrivateKeyDer::Pkcs8(der) => Graviola::<$curve>::from_pkcs8_der(der.secret_pkcs8_der()),
            _ => return None,
        }
        .ok()?
    };
}

/// The signing key of an elliptic curve key on one of the three curves.
pub(crate) fn signing_key(
    key: &PrivateKey,
    curve: Curve,
    tls13: bool,
) -> Option<Arc<dyn SigningKey>> {
    let secret = match curve {
        Curve::P256 => Secret::P256(graviola_key!(P256, key.der()?)),
        Curve::P384 => Secret::P384(graviola_key!(P384, key.der()?)),
        Curve::P521 => Secret::P521(p521::private_key(key.scalar()?)?),
        Curve::Secp256k1 | Curve::BrainpoolP256 | Curve::BrainpoolP384 => {
            Secret::Other(koblitz::Secret::new(curve, key.scalar()?)?)
        }
        _ => return None,
    };
    let scalar = Scalar(Zeroizing::new(key.scalar()?.to_vec()));
    Some(Arc::new(Key {
        secret: Arc::new(secret),
        scalar: Arc::new(scalar),
        own: curve_scheme(curve),
        any_hash: !tls13,
    }))
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *offered.iter().find(|&&s| {
            Some(s) == self.own
                || self.any_hash && (SCHEMES.contains(&s) || OLD.contains(&s.into()))
        })?;
        Some(Box::new(Signing {
            secret: self.secret.clone(),
            scalar: self.scalar.clone(),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

macro_rules! graviola_sign {
    ($key:expr, $scheme:expr, $message:expr, $into:expr) => {
        match $scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                $key.sign_asn1::<hashing::Sha256>(&[$message], &mut $into)
            }
            SignatureScheme::ECDSA_NISTP384_SHA384 => {
                $key.sign_asn1::<hashing::Sha384>(&[$message], &mut $into)
            }
            _ => $key.sign_asn1::<hashing::Sha512>(&[$message], &mut $into),
        }
        .map(<[u8]>::to_vec)
        .map_err(|_| failed())
    };
}

impl Signer for Signing {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        if let Some(digest) = legacy::digest(self.scheme.into(), message) {
            let scalar = self.scalar.0.as_slice();
            return match &*self.secret {
                Secret::P256(_) => short_digest!(p256, 32, scalar, &digest),
                Secret::P384(_) => short_digest!(p384, 48, scalar, &digest),
                Secret::P521(key) => {
                    let signature =
                        p521::sign_digest(key, &sha1::pad::<66>(&digest)).map_err(|_| failed())?;
                    Ok(signature.to_der().as_bytes().to_vec())
                }
                Secret::Other(key) => key.sign(&digest).ok_or_else(failed),
            };
        }
        let mut buffer = [0; 160];
        match &*self.secret {
            Secret::P256(key) => graviola_sign!(key, self.scheme, message, buffer),
            Secret::P384(key) => graviola_sign!(key, self.scheme, message, buffer),
            Secret::P521(key) => {
                let signature: ::p521::ecdsa::Signature = match self.scheme {
                    SignatureScheme::ECDSA_NISTP521_SHA512 => key.try_sign(message),
                    SignatureScheme::ECDSA_NISTP384_SHA384 => {
                        p521::sign_digest(key, &Sha384::digest(message))
                    }
                    _ => p521::sign_digest(key, &Sha256::digest(message)),
                }
                .map_err(|_| failed())?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            Secret::Other(key) => {
                let digest = match u16::from(self.scheme) {
                    0x0403 | 0x081a => Sha256::digest(message).to_vec(),
                    0x0503 | 0x081b => Sha384::digest(message).to_vec(),
                    _ => Sha512::digest(message).to_vec(),
                };
                key.sign(&digest).ok_or_else(failed)
            }
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
