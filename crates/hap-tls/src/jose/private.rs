//! The private halves, which decrypt the key of an encrypted token.
//!
//! Nothing here says why an operation failed.
//! C: jwe.c: do_decrypt_cek_rsa(), derive_ecdh_secret()

use crypto_bigint::{BoxedUint, Resize};
use getrandom::SysRng;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, Pkcs1v15Encrypt};
use rustls_pki_types::PrivateKeyDer;
use sha1::Sha1;
use sha2::Sha256;

use super::{EcCurve, fixed};
use crate::store::key::PrivateKey;
use crate::x509::Algorithm;
use crate::x509::der::{self, Der, context};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaPadding {
    Pkcs1,
    OaepSha1,
    OaepSha256,
}

/// The numbers of an RSA private key, big endian.
pub struct RsaNumbers<'a> {
    pub n: &'a [u8],
    pub e: &'a [u8],
    pub d: &'a [u8],
    pub p: &'a [u8],
    pub q: &'a [u8],
}

enum Kind {
    Rsa(Box<rsa::PrivateKey>),
    Ec {
        curve: EcCurve,
        scalar: Vec<u8>,
    },
    /// A key with which nothing here can decrypt.
    Other,
}

/// A private key.
pub struct DecryptKey(Kind);

impl std::fmt::Debug for DecryptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DecryptKey")
    }
}

impl Drop for DecryptKey {
    fn drop(&mut self) {
        if let Kind::Ec { scalar, .. } = &mut self.0 {
            scalar.fill(0);
            std::hint::black_box(scalar);
        }
    }
}

fn number(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
}

/// OpenSSL takes the numbers as they are and works from those which fit each
/// other: the primes, or the private exponent when those are wrong.
fn rsa(numbers: &RsaNumbers) -> Option<Kind> {
    let (n, e, d) = (number(numbers.n), number(numbers.e), number(numbers.d));
    let primes = vec![number(numbers.p), number(numbers.q)];
    let key = rsa::PrivateKey::from_components(n.clone(), e.clone(), d.clone(), primes.clone())
        .ok()
        .or_else(|| {
            let [p, q] = <[BoxedUint; 2]>::try_from(primes).ok()?;
            let key = rsa::PrivateKey::from_p_q(p, q, e.clone()).ok()?;
            let size = key.as_ref().n().bits_precision();
            (key.as_ref().n().as_ref() == &n.clone().try_resize(size)?).then_some(key)
        })
        .or_else(|| rsa::PrivateKey::from_components(n, e, d, Vec::new()).ok());
    Some(Kind::Rsa(Box::new(key?)))
}

/// An `RSAPrivateKey`.
fn pkcs1(data: &[u8]) -> Option<Kind> {
    let mut fields = Der::new(data).enter(der::SEQUENCE).ok()?;
    let mut next = || Some(der::magnitude(fields.expect(der::INTEGER).ok()?.content));
    next()?;
    rsa(&RsaNumbers {
        n: next()?,
        e: next()?,
        d: next()?,
        p: next()?,
        q: next()?,
    })
}

/// An `ECPrivateKey`, with the curve it may or may not name.
fn sec1(data: &[u8], curve: Option<EcCurve>) -> Option<Kind> {
    let mut fields = Der::new(data).enter(der::SEQUENCE).ok()?;
    fields.expect(der::INTEGER).ok()?;
    let scalar = fields.expect(der::OCTET_STRING).ok()?.content;
    let named = (fields.peek() == Some(context(0))).then(|| {
        let mut inner = Der::new(fields.expect(context(0)).ok()?.content);
        EcCurve::of(crate::x509::Curve::from_parameters(inner.any().ok()))
    });
    let curve = match named {
        Some(named) => named?,
        None => curve?,
    };
    Some(Kind::Ec {
        curve,
        scalar: fixed(scalar, curve.size())?,
    })
}

fn pkcs8(data: &[u8]) -> Option<Kind> {
    let mut fields = Der::new(data).enter(der::SEQUENCE).ok()?;
    fields.expect(der::INTEGER).ok()?;
    let (algorithm, _) = Algorithm::parse(fields.enter(der::SEQUENCE).ok()?).ok()?;
    let inner = fields.expect(der::OCTET_STRING).ok()?.content;
    match algorithm {
        Algorithm::Rsa => pkcs1(inner),
        Algorithm::Ec(curve) => sec1(inner, EcCurve::of(curve)),
        _ => None,
    }
}

/// The shared secret of `scalar` and the point of a peer of one curve.
macro_rules! ecdh_with {
    ($curve:ident, $scalar:expr, $point:expr) => {{
        let scalar = $curve::NonZeroScalar::try_from($scalar).ok()?;
        let peer = $curve::PublicKey::from_sec1_bytes($point).ok()?;
        let shared = $curve::ecdh::diffie_hellman(scalar, peer.as_affine());
        shared.raw_secret_bytes().to_vec()
    }};
}

impl DecryptKey {
    pub fn from_private(key: &PrivateKey) -> DecryptKey {
        let kind = match key.der() {
            Some(PrivateKeyDer::Pkcs1(der)) => pkcs1(der.secret_pkcs1_der()),
            Some(PrivateKeyDer::Sec1(der)) => sec1(der.secret_sec1_der(), None),
            Some(PrivateKeyDer::Pkcs8(der)) => pkcs8(der.secret_pkcs8_der()),
            _ => None,
        };
        DecryptKey(kind.unwrap_or(Kind::Other))
    }

    /// The key of a JSON web key of type `RSA`.
    pub fn from_rsa(numbers: &RsaNumbers) -> Option<DecryptKey> {
        rsa(numbers).map(DecryptKey)
    }

    /// The key of a JSON web key of type `EC`. `d` is absent in a public key.
    pub fn from_ec(curve: EcCurve, d: Option<&[u8]>) -> Option<DecryptKey> {
        let kind = match d {
            Some(d) => Kind::Ec {
                curve,
                scalar: fixed(d, curve.size())?,
            },
            None => Kind::Other,
        };
        Some(DecryptKey(kind))
    }

    pub fn is_rsa(&self) -> bool {
        matches!(self.0, Kind::Rsa(_))
    }

    /// `EVP_PKEY_decrypt()`.
    pub fn rsa_decrypt(&self, padding: RsaPadding, encrypted: &[u8]) -> Option<Vec<u8>> {
        let Kind::Rsa(key) = &self.0 else {
            return None;
        };
        let size = PublicKeyParts::size(key.as_ref());
        // OpenSSL takes a shorter number than the modulus.
        let encrypted = fixed_left(encrypted, size)?;
        let mut rng = SysRng;
        match padding {
            RsaPadding::Pkcs1 => key.decrypt_blinded(&mut rng, Pkcs1v15Encrypt, &encrypted),
            RsaPadding::OaepSha1 => key.decrypt_blinded(&mut rng, Oaep::<Sha1>::new(), &encrypted),
            RsaPadding::OaepSha256 => {
                key.decrypt_blinded(&mut rng, Oaep::<Sha256>::new(), &encrypted)
            }
        }
        .ok()
    }

    /// `EVP_PKEY_derive()` with the uncompressed point of the peer.
    pub fn ecdh(&self, peer_curve: EcCurve, point: &[u8]) -> Option<Vec<u8>> {
        let Kind::Ec { curve, scalar } = &self.0 else {
            return None;
        };
        if *curve != peer_curve {
            return None;
        }
        let scalar = scalar.as_slice();
        Some(match curve {
            EcCurve::P256 => ecdh_with!(p256, scalar, point),
            EcCurve::P384 => ecdh_with!(p384, scalar, point),
            EcCurve::P521 => ecdh_with!(p521, scalar, point),
            EcCurve::Secp256k1 => ecdh_with!(k256, scalar, point),
        })
    }
}

/// `data` with zeros before it up to `size` bytes, if it is not longer.
fn fixed_left(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let fill = size.checked_sub(data.len())?;
    let mut out = vec![0; fill];
    out.extend_from_slice(data);
    Some(out)
}

/// Whether a point is on its curve, which a public key must be.
pub(super) fn on_curve(curve: EcCurve, point: &[u8]) -> bool {
    match curve {
        EcCurve::P256 => p256::PublicKey::from_sec1_bytes(point).is_ok(),
        EcCurve::P384 => p384::PublicKey::from_sec1_bytes(point).is_ok(),
        EcCurve::P521 => p521::PublicKey::from_sec1_bytes(point).is_ok(),
        EcCurve::Secp256k1 => k256::PublicKey::from_sec1_bytes(point).is_ok(),
    }
}
