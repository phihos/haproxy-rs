//! The private halves, which decrypt the key of an encrypted token.
//!
//! Nothing here says why an operation failed.
//! C: jwe.c: do_decrypt_cek_rsa(), derive_ecdh_secret()

use crypto_bigint::ConcatenatingMul;
use crypto_bigint::{BoxedUint, Integer, NonZero, Resize};
use getrandom::SysRng;
use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::elliptic_curve::{CurveArithmetic, Scalar};
use rsa::traits::PrivateKeyParts;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, Pkcs1v15Encrypt};
use rustls_pki_types::PrivateKeyDer;
use sha1::Sha1;
use sha2::Sha256;

use super::EcCurve;
use super::curve::{self, Parameters};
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
    /// `dp`, `dq` and `qi`, of the Chinese remainder theorem.
    pub crt: [&'a [u8]; 3],
}

pub(super) enum Kind {
    Rsa(Box<rsa::PrivateKey>),
    /// On a curve of one of the curve crates.
    Ec {
        curve: EcCurve,
        scalar: Vec<u8>,
    },
    /// A key with which nothing here can decrypt.
    Other,
    /// A key of an elliptic curve that no curve crate has.
    Curve,
}

/// A private key.
pub struct DecryptKey(pub(super) Kind);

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

/// The private number modulo the order of its curve, which OpenSSL takes it by,
/// in the arithmetic of the curve crate. `None` if no crate has the curve.
fn reduce(curve: EcCurve, number: &[u8]) -> Option<Vec<u8>> {
    fn modulo_order<C: CurveArithmetic>(number: &[u8]) -> Vec<u8> {
        let shift = Scalar::<C>::from(256_u64);
        let sum = number.iter().fold(Scalar::<C>::ZERO, |sum, &byte| {
            sum * shift + Scalar::<C>::from(u64::from(byte))
        });
        sum.to_repr().to_vec()
    }
    Some(match curve {
        EcCurve::P256 => modulo_order::<p256::NistP256>(number),
        EcCurve::P384 => modulo_order::<p384::NistP384>(number),
        EcCurve::P521 => modulo_order::<p521::NistP521>(number),
        EcCurve::Secp256k1 => modulo_order::<k256::Secp256k1>(number),
        EcCurve::BrainpoolP256 => modulo_order::<bp256::BrainpoolP256r1>(number),
        EcCurve::BrainpoolP384 => modulo_order::<bp384::BrainpoolP384r1>(number),
        EcCurve::Other(_) => return None,
    })
}

fn number(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
}

/// Whether `p` is a large multiple of what `n` over `q` is, and the numbers of
/// the theorem are those of that factor. OpenSSL's result is then right modulo
/// `n` but not below it, which its own check does not see and writing it down
/// does: such a key decrypts nothing. (With a small multiple it depends on
/// what is decrypted.)
fn unreduced(n: &BoxedUint, e: &BoxedUint, p: &BoxedUint, q: &BoxedUint, crt: &[&[u8]; 3]) -> bool {
    let width = n.bits_precision();
    let wide = |x: &BoxedUint| x.try_resize(width);
    let numbers = || {
        let [dp, dq, qi] = crt.map(|bytes| wide(&number(bytes)));
        Some((wide(p)?, wide(q)?, dp?, dq?, qi?))
    };
    let Some((p, q, dp, dq, qi)) = numbers() else {
        return false;
    };
    let one = BoxedUint::one_with_precision(width);
    let by = |x: &BoxedUint| NonZero::new(x.clone()).into_option();
    let Some(q_nonzero) = by(&q) else {
        return false;
    };
    let (real, left) = n.div_rem(&q_nonzero);
    let fits = || {
        let real_nonzero = by(&real)?;
        // `e * d` is one modulo a prime less one.
        let inverse = |d: &BoxedUint, prime: &BoxedUint| {
            let less = by(&prime.wrapping_sub(&one))?;
            Some(e.concatenating_mul(d).rem(&less) == one)
        };
        Some(
            bool::from(p.rem(&real_nonzero).is_zero())
                && p.bit_width() > real.bit_width() + 64
                && qi.concatenating_mul(&q).rem(&real_nonzero) == one
                && inverse(&dp, &real)?
                && inverse(&dq, &q)?,
        )
    };
    bool::from(left.is_zero()) && real != one && q != one && fits().unwrap_or(false)
}

/// OpenSSL takes the numbers as they are: it computes with the primes and the
/// three numbers that go with them, and where the result is wrong once more
/// with the private exponent. So a key works if either of the two fits.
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
    // Nor does it get through the theorem with a number too wide for its
    // place: an exponent longer than the modulus, or, between primes of one
    // size, a coefficient longer than a prime.
    let words = |bytes: &[u8]| der::bits(bytes).div_ceil(64);
    let [dp, dq, qi] = numbers.crt;
    let balanced = der::bits(numbers.p) == der::bits(numbers.q);
    if words(dp) > words(numbers.n)
        || words(dq) > words(numbers.n)
        || balanced && words(qi) > words(numbers.p)
    {
        return None;
    }
    if unreduced(&n, &e, &primes[0], &primes[1], &numbers.crt) {
        return None;
    }
    // OpenSSL has no bound of its own on the public exponent.
    let build = rsa::PrivateKey::from_components_with_large_exponent;
    // The crate cannot take an exponent of zero.
    let usable = !bool::from(d.is_zero());
    let key = usable
        .then(|| {
            build(n.clone(), e.clone(), d.clone(), primes.clone())
                .ok()
                .or_else(|| build(n.clone(), e.clone(), d, Vec::new()).ok())
        })
        .flatten()
        .or_else(|| {
            let [p, q] = <[BoxedUint; 2]>::try_from(primes).ok()?;
            let d_said = number(numbers.d);
            let key = rsa::PrivateKey::from_p_q(p, q, e.clone()).ok()?;
            let size = key.as_ref().n().bits_precision();
            let same = key.as_ref().n().as_ref() == &n.try_resize(size)?;
            // What was said must do what the primes give: an exponent counts
            // modulo its prime less one.
            let [first, second] = key.primes() else {
                return None;
            };
            let reduced = |said: &[u8], prime: &BoxedUint| {
                let one = BoxedUint::one_with_precision(prime.bits_precision());
                let modulus = NonZero::new(prime.wrapping_sub(&one)).into_option()?;
                Some(number(said).rem(&modulus))
            };
            let given = |number: &BoxedUint, said: &[u8]| {
                der::magnitude(&number.to_be_bytes()) == der::magnitude(said)
            };
            // An exponent above the modulus, which the crate does not take,
            // still says what the one of these primes does.
            let inverts = |prime: &BoxedUint| {
                let one = BoxedUint::one_with_precision(prime.bits_precision());
                let less = NonZero::new(prime.wrapping_sub(&one)).into_option()?;
                Some(e.concatenating_mul(&d_said).rem(&less) == one)
            };
            let theorem = reduced(dp, first.as_ref())? == *key.dp()?
                && reduced(dq, second.as_ref())? == *key.dq()?
                && given(&key.qinv()?.retrieve(), qi);
            (same && (theorem || inverts(first.as_ref())? && inverts(second.as_ref())?))
                .then_some(key)
        });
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
        crt: [next()?, next()?, next()?],
    })
}

/// The key of a private number on the curve, if it is one of a crate.
fn private(curve: Option<EcCurve>, number: &[u8]) -> Kind {
    let scalar = curve.and_then(|curve| Some((curve, reduce(curve, number)?)));
    scalar.map_or(Kind::Curve, |(curve, scalar)| Kind::Ec { curve, scalar })
}

/// The private key of a curve given by its parameters.
fn elliptic(parameters: Value, scalar: &[u8]) -> Option<Kind> {
    let Parameters::Prime { named, .. } = curve::parameters(parameters)? else {
        return None;
    };
    Some(private(named.map(EcCurve::of), scalar))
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
            Some(d) => private(Some(curve), d),
            None => Kind::Other,
        };
        Some(DecryptKey(kind))
    }

    /// Whether this key can be used here, if it is of a kind that decrypts.
    pub fn supported(&self) -> bool {
        !matches!(self.0, Kind::Curve)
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
                crt: [&odd, &odd, &odd],
            };
            assert!(DecryptKey::from_rsa(&numbers).is_none());
        }
        // No exponent, which the crate cannot take, and a number too wide
        // for its place.
        for (d, dp) in [(&[][..], &odd[..]), (&odd, &long)] {
            let numbers = RsaNumbers {
                n: &n,
                e: &[1, 0, 1],
                d,
                p: &odd,
                q: &odd,
                crt: [dp, &odd, &odd],
            };
            assert!(DecryptKey::from_rsa(&numbers).is_none());
        }
    }
}
