//! The private halves, which decrypt the key of an encrypted token.
//!
//! Nothing here says why an operation failed.
//! C: jwe.c: do_decrypt_cek_rsa(), derive_ecdh_secret()

use crypto_bigint::{BoxedUint, Integer, Resize};
use getrandom::SysRng;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, Pkcs1v15Encrypt};
use rustls_pki_types::PrivateKeyDer;
use sha1::Sha1;
use sha2::Sha256;

use super::EcCurve;
use super::curve::{self, Parameters, Params};
use crate::store::key::PrivateKey;
use crate::x509::Algorithm;
use crate::x509::der::{self, Der, Value, context};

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
    /// On a curve of one of the curve crates.
    Ec {
        curve: EcCurve,
        scalar: Vec<u8>,
    },
    Weierstrass {
        curve: Box<Params>,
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
        if let Kind::Ec { scalar, .. } | Kind::Weierstrass { scalar, .. } = &mut self.0 {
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
    // OpenSSL computes with the primes first and gives up where it cannot: a
    // modulus of Montgomery's method is odd, and no number is longer than `n`.
    let longest = n.bit_width_vartime();
    if primes.iter().any(|p| !bool::from(Integer::is_odd(p)))
        || primes
            .iter()
            .chain([&d])
            .any(|x| x.bit_width_vartime() > longest)
    {
        return None;
    }
    // OpenSSL has no bound of its own on the public exponent.
    let build = rsa::PrivateKey::from_components_with_large_exponent;
    let key = build(n.clone(), e.clone(), d.clone(), primes.clone())
        .ok()
        .or_else(|| {
            let [p, q] = <[BoxedUint; 2]>::try_from(primes).ok()?;
            let key = rsa::PrivateKey::from_p_q(p, q, e.clone()).ok()?;
            let size = key.as_ref().n().bits_precision();
            (key.as_ref().n().as_ref() == &n.clone().try_resize(size)?).then_some(key)
        })
        .or_else(|| build(n, e, d, Vec::new()).ok());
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

/// The private key of a curve given by its parameters.
fn elliptic(parameters: Value, scalar: &[u8]) -> Option<Kind> {
    let Parameters::Prime { named, params } = curve::parameters(parameters)? else {
        return None;
    };
    Some(match named.map(EcCurve::of) {
        Some(curve) if !matches!(curve, EcCurve::Other(_)) => Kind::Ec {
            curve,
            scalar: params.reduce(scalar)?,
        },
        _ => Kind::Weierstrass {
            scalar: params.reduce(scalar)?,
            curve: Box::new(params),
        },
    })
}

/// An `ECPrivateKey`, with the curve it may or may not name.
fn sec1(data: &[u8], outer: Option<Value>) -> Option<Kind> {
    let mut fields = Der::new(data).enter(der::SEQUENCE).ok()?;
    fields.expect(der::INTEGER).ok()?;
    let scalar = fields.expect(der::OCTET_STRING).ok()?.content;
    let parameters = if fields.peek() == Some(context(0)) {
        Der::new(fields.expect(context(0)).ok()?.content)
            .any()
            .ok()?
    } else {
        outer?
    };
    elliptic(parameters, scalar)
}

fn pkcs8(data: &[u8]) -> Option<Kind> {
    let mut fields = Der::new(data).enter(der::SEQUENCE).ok()?;
    fields.expect(der::INTEGER).ok()?;
    let (algorithm, parameters) = Algorithm::parse(fields.enter(der::SEQUENCE).ok()?).ok()?;
    let inner = fields.expect(der::OCTET_STRING).ok()?.content;
    match algorithm {
        Algorithm::Rsa => pkcs1(inner),
        Algorithm::Ec(_) => sec1(inner, parameters),
        _ => None,
    }
}

/// The shared secret of `scalar` and the point of a peer of one curve.
macro_rules! ecdh_brainpool {
    ($curve:ty, $scalar:expr, $point:expr) => {{
        let scalar = p256::elliptic_curve::NonZeroScalar::<$curve>::try_from($scalar).ok()?;
        let peer = p256::elliptic_curve::PublicKey::<$curve>::from_sec1_bytes($point).ok()?;
        let shared = p256::elliptic_curve::ecdh::diffie_hellman(scalar, peer.as_affine());
        shared.raw_secret_bytes().to_vec()
    }};
}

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
            Some(d) => {
                let params = curve.params()?;
                let scalar = params.reduce(d)?;
                match curve {
                    EcCurve::Other(_) => Kind::Weierstrass {
                        curve: Box::new(params),
                        scalar,
                    },
                    _ => Kind::Ec { curve, scalar },
                }
            }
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
        if let Kind::Weierstrass { curve, scalar } = &self.0 {
            if peer_curve.params()? != **curve {
                return None;
            }
            return curve.agree(scalar, point);
        }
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
            EcCurve::BrainpoolP256 => ecdh_brainpool!(bp256::BrainpoolP256r1, scalar, point),
            EcCurve::BrainpoolP384 => ecdh_brainpool!(bp384::BrainpoolP384r1, scalar, point),
            EcCurve::Other(_) => return None,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A prime which OpenSSL cannot compute with makes the key useless, though
    /// the private exponent alone would do.
    #[test]
    fn useless_primes() {
        let n = [0xc5; 256];
        let odd = [0x0b; 128];
        let long = [1; 300];
        for (p, d) in [
            (&[][..], &odd[..]),
            (&[2], &odd),
            (&long, &odd),
            (&odd, &long),
        ] {
            let numbers = RsaNumbers {
                n: &n,
                e: &[1, 0, 1],
                d,
                p,
                q: &odd,
            };
            assert!(DecryptKey::from_rsa(&numbers).is_none());
        }
    }
}
