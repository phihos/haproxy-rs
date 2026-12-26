//! Verifying a signature as `EVP_DigestVerify*()` of the reference does.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, NonZero, Odd};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::curve::{self, Parameters, Params};
use super::{EcCurve, fixed};
use crate::x509::Algorithm;
use crate::x509::der::{self, Der, Value, context};
use crypto_bigint::U704;
use graviola::signing::{ecdsa as fast_ecdsa, rsa as fast_rsa};
use std::sync::Arc;

/// The largest modulus OpenSSL computes with (`OPENSSL_RSA_MAX_MODULUS_BITS`
/// and the like of DSA).
const MAX_RSA_BITS: u32 = 16384;
const MAX_DSA_BITS: u32 = 10000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// The content of the OID.
    fn oid(self) -> [u8; 9] {
        let last = match self {
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
        };
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]
    }

    /// The `DigestInfo` of RFC 8017 before the digest itself.
    fn prefix(self) -> Vec<u8> {
        let length: u8 = match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        };
        let oid = self.oid();
        let mut out = vec![0x30, 17 + length, 0x30, 13, 0x06, 9];
        out.extend_from_slice(&oid);
        out.extend_from_slice(&[0x05, 0x00, 0x04, length]);
        out
    }
}

/// What a signature algorithm asks of the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// RSASSA-PKCS1-v1_5.
    Pkcs1,
    /// RSASSA-PSS with MGF1 of the same hash and a salt of any length, unless
    /// the key says which.
    Pss,
    /// The signature is `R || S`.
    Ecdsa,
}

/// What the parameters of an `RSASSA-PSS` key allow.
#[derive(Clone, Debug)]
struct Restriction {
    hash: Vec<u8>,
    mask_hash: Vec<u8>,
    salt: usize,
}

#[derive(Clone, Debug)]
enum Kind {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        /// The same key where graviola takes it, for PKCS#1 v1.5.
        fast: Option<Arc<fast_rsa::VerifyingKey>>,
    },
    RsaPss {
        n: Vec<u8>,
        e: Vec<u8>,
        restriction: Option<Restriction>,
    },
    /// On a curve of one of the curve crates.
    Ec { curve: EcCurve, point: Vec<u8> },
    Weierstrass {
        curve: Box<Params>,
        point: (U704, U704),
    },
    Dsa {
        p: Vec<u8>,
        q: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
    /// A key which signs nothing that is verified here.
    Other,
    /// An elliptic curve that cannot be computed with here.
    Curve,
}

/// An elliptic curve key. `None` if OpenSSL would not load it either.
fn elliptic(parameters: Value, point: &[u8]) -> Option<Kind> {
    Some(match curve::parameters(parameters)? {
        Parameters::Prime { named, params } => {
            let at = params.decode(point)?;
            match named.map(EcCurve::of) {
                Some(curve) if !matches!(curve, EcCurve::Other(_)) => Kind::Ec {
                    curve,
                    point: params.encode(&at.0, &at.1)?,
                },
                _ => Kind::Weierstrass {
                    curve: Box::new(params),
                    point: at,
                },
            }
        }
        Parameters::Binary => Kind::Curve,
        Parameters::Sm2(params) => {
            params.decode(point)?;
            Kind::Other
        }
    })
}

/// A public key.
#[derive(Clone, Debug)]
pub struct VerifyKey(Kind);

/// A `SEQUENCE` of `N` numbers and nothing else. OpenSSL reads such a number
/// as unsigned whatever its first byte says (`x_bignum.c`).
fn integers<const N: usize>(data: &[u8]) -> Option<[Vec<u8>; N]> {
    let mut outer = Der::new(data);
    let mut fields = outer.enter(der::SEQUENCE).ok()?;
    outer.end().ok()?;
    let mut out = [const { Vec::new() }; N];
    for slot in &mut out {
        let number = fields.field().ok()?;
        if number.tag != der::INTEGER {
            return None;
        }
        *slot = der::magnitude(number.content).to_vec();
    }
    fields.end().ok()?;
    Some(out)
}

/// The OID of the `AlgorithmIdentifier` in `[n]`, of SHA-1 when there is none.
fn explicit_algorithm<'a>(fields: &mut Der<'a>, n: u8) -> Option<Option<Der<'a>>> {
    if fields.peek() != Some(context(n)) {
        return Some(None);
    }
    let mut inner = Der::new(fields.expect(context(n)).ok()?.content);
    Some(Some(inner.enter(der::SEQUENCE).ok()?))
}

const SHA1: [u8; 5] = [0x2b, 0x0e, 0x03, 0x02, 0x1a];

/// SHA-1 and the SHA-2 family.
fn pss_digest(oid: &[u8]) -> bool {
    oid == SHA1 || matches!(oid, [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 1..=6])
}

fn restriction(parameters: &[u8]) -> Option<Restriction> {
    let mut fields = Der::new(parameters);
    let oid = |mut algorithm: Der| Some(algorithm.expect(der::OID).ok()?.content.to_vec());
    let hash = match explicit_algorithm(&mut fields, 0)? {
        Some(algorithm) => oid(algorithm)?,
        None => SHA1.to_vec(),
    };
    // The mask function and then its hash.
    let mask_hash = match explicit_algorithm(&mut fields, 1)? {
        Some(mut algorithm) => {
            algorithm.expect(der::OID).ok()?;
            oid(algorithm.enter(der::SEQUENCE).ok()?)?
        }
        None => SHA1.to_vec(),
    };
    let salt = if fields.peek() == Some(context(2)) {
        let mut inner = Der::new(fields.expect(context(2)).ok()?.content);
        let salt = der::magnitude(inner.expect(der::INTEGER).ok()?.content);
        salt.iter().try_fold(0usize, |v, &b| {
            v.checked_mul(256)?.checked_add(usize::from(b))
        })?
    } else {
        20
    };
    // `trailerField`, and nothing after it.
    if fields.peek() == Some(context(3)) {
        fields.expect(context(3)).ok()?;
    }
    fields.end().ok()?;
    // The digests an RSASSA-PSS key may name.
    if ![&hash, &mask_hash].iter().all(|oid| pss_digest(oid)) {
        return None;
    }
    Some(Restriction {
        hash,
        mask_hash,
        salt,
    })
}

impl VerifyKey {
    /// A `SubjectPublicKeyInfo`.
    pub fn from_spki(spki: &[u8]) -> Option<VerifyKey> {
        // OpenSSL's decoder wants every SEQUENCE used up, not the input.
        let mut info = Der::new(spki).enter(der::SEQUENCE).ok()?;
        let identifier = info.enter(der::SEQUENCE).ok()?;
        let mut rest = identifier;
        rest.expect(der::OID).ok()?;
        if !rest.is_empty() {
            let any = rest.field().ok()?;
            // Universal types other than SEQUENCE and SET are never built of
            // others.
            if any.tag & 0xe0 == 0x20 && !matches!(any.tag, der::SEQUENCE | der::SET) {
                return None;
            }
            der::primitive(any).ok()?;
        }
        rest.end().ok()?;
        let (algorithm, parameters) = Algorithm::parse(identifier).ok()?;
        let (&unused, key) = info.expect(der::BIT_STRING).ok()?.content.split_first()?;
        info.end().ok()?;
        // The unused bits of the last byte are cleared.
        let mut key = key.to_vec();
        if let Some(last) = key.last_mut() {
            *last &= 0xff_u8.checked_shl(u32::from(unused)).unwrap_or(0);
        }
        let key = &key[..];
        let kind = match algorithm {
            Algorithm::Rsa => {
                let [n, e] = integers(key)?;
                let fast = fast_rsa::VerifyingKey::from_pkcs1_der(key)
                    .ok()
                    .map(Arc::new);
                Kind::Rsa { n, e, fast }
            }
            Algorithm::RsaPss => {
                let [n, e] = integers(key)?;
                let restriction = match parameters {
                    Some(p) if p.tag == der::SEQUENCE => Some(restriction(p.content)?),
                    Some(_) => return None,
                    None => None,
                };
                Kind::RsaPss { n, e, restriction }
            }
            Algorithm::Ec(_) => elliptic(parameters?, key)?,
            Algorithm::Dsa => {
                let [p, q, g] = integers(parameters?.whole)?;
                let mut number = Der::new(key);
                let y = number.expect(der::INTEGER).ok()?.content;
                number.end().ok()?;
                Kind::Dsa {
                    p,
                    q,
                    g,
                    y: der::magnitude(y).to_vec(),
                }
            }
            Algorithm::Unknown => return None,
            _ => Kind::Other,
        };
        Some(VerifyKey(kind))
    }

    /// The key of a certificate in DER.
    pub fn from_certificate(certificate: &[u8]) -> Option<VerifyKey> {
        let mut whole = Der::new(certificate).enter(der::SEQUENCE).ok()?;
        let mut body = whole.enter(der::SEQUENCE).ok()?;
        if body.peek() == Some(context(0)) {
            body.any().ok()?;
        }
        // Serial number, signature, issuer, validity and subject.
        for _ in 0..5 {
            body.any().ok()?;
        }
        Self::from_spki(body.any().ok()?.whole)
    }

    /// Whether signatures of this key can be judged here.
    pub fn supported(&self) -> bool {
        !matches!(self.0, Kind::Curve)
    }

    /// Whether `signature` signs `message`.
    pub fn verify(&self, hash: Hash, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
        let digest = hash.digest(message);
        match (&self.0, scheme) {
            (
                Kind::Rsa {
                    fast: Some(fast), ..
                },
                Scheme::Pkcs1,
            ) => match hash {
                Hash::Sha256 => fast.verify_pkcs1_sha256(signature, message),
                Hash::Sha384 => fast.verify_pkcs1_sha384(signature, message),
                Hash::Sha512 => fast.verify_pkcs1_sha512(signature, message),
            }
            .is_ok(),
            (Kind::Rsa { n, e, .. }, Scheme::Pkcs1) => pkcs1(n, e, hash, &digest, signature),
            (Kind::Rsa { n, e, fast }, Scheme::Pss) => {
                // graviola takes only a salt as long as the hash, which is
                // what signers choose; any other is looked at again.
                let usual = fast.as_ref().is_some_and(|fast| {
                    match hash {
                        Hash::Sha256 => fast.verify_pss_sha256(signature, message),
                        Hash::Sha384 => fast.verify_pss_sha384(signature, message),
                        Hash::Sha512 => fast.verify_pss_sha512(signature, message),
                    }
                    .is_ok()
                });
                usual || pss(n, e, hash, &digest, signature, None)
            }
            // No padding is asked for with `ES*`, which leaves the key's own.
            (Kind::Rsa { n, e, .. }, Scheme::Ecdsa) => {
                pkcs1(n, e, hash, &digest, &der_signature(signature))
            }
            (Kind::RsaPss { n, e, restriction }, Scheme::Pss | Scheme::Ecdsa) => {
                // The least salt of the parameters is then the only one.
                let exact = match restriction {
                    Some(r) if r.hash != hash.oid() || r.mask_hash != hash.oid() => return false,
                    Some(r) => Some(r.salt),
                    None => None,
                };
                let encoded;
                let signature = if scheme == Scheme::Ecdsa {
                    encoded = der_signature(signature);
                    &encoded
                } else {
                    signature
                };
                pss(n, e, hash, &digest, signature, exact)
            }
            (Kind::Ec { curve, point }, Scheme::Ecdsa) => {
                fast_curve(*curve, point, hash, message, signature)
                    .unwrap_or_else(|| ecdsa(*curve, point, &digest, signature))
            }
            (Kind::Weierstrass { curve, point }, Scheme::Ecdsa) => {
                let (r, s) = signature.split_at(signature.len() / 2);
                curve.verify(point, &digest, r, s)
            }
            (Kind::Dsa { p, q, g, y }, Scheme::Ecdsa) => dsa([p, q, g, y], &digest, signature),
            _ => false,
        }
    }
}

/// graviola's verification for the pairs of curve and hash it has, with a
/// signature of the usual length; `None` for all other.
fn fast_curve(
    curve: EcCurve,
    point: &[u8],
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> Option<bool> {
    macro_rules! verify {
        ($curve:ident, $hash:ident) => {{
            let key = fast_ecdsa::VerifyingKey::<fast_ecdsa::$curve>::from_x962_uncompressed(point);
            Some(
                key.ok()?
                    .verify::<graviola::hashing::$hash>(&[message], signature)
                    .is_ok(),
            )
        }};
    }
    match (curve, hash, signature.len()) {
        (EcCurve::P256, Hash::Sha256, 64) => verify!(P256, Sha256),
        (EcCurve::P384, Hash::Sha384, 96) => verify!(P384, Sha384),
        _ => None,
    }
}

/// The DER of `R || S`.
fn der_signature(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    let integer = |number: &[u8]| {
        let start = number.iter().position(|&b| b != 0).unwrap_or(number.len());
        let mut content = number[start..].to_vec();
        if content.first().is_none_or(|&b| b & 0x80 != 0) {
            content.insert(0, 0);
        }
        let mut out = vec![der::INTEGER, content.len() as u8];
        out.extend(content);
        out
    };
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![der::SEQUENCE];
    if body.len() >= 128 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

fn number(bytes: &[u8], bits: u32) -> Option<BoxedUint> {
    BoxedUint::from_be_slice(bytes, bits).ok()
}

fn bit_length(bytes: &[u8]) -> u32 {
    match bytes.iter().position(|&b| b != 0) {
        Some(at) => (bytes.len() - at) as u32 * 8 - bytes[at].leading_zeros(),
        None => 0,
    }
}

/// `RSA_public_decrypt()` without padding: the signature raised to the public
/// exponent, in the bytes of the modulus.
fn rsa_public_operation(n: &[u8], e: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    let bits = bit_length(n);
    let exponent_bits = bit_length(e);
    if bits > MAX_RSA_BITS || (bits > 3072 && exponent_bits > 64) {
        return None;
    }
    let size = bits.div_ceil(8) as usize;
    if signature.len() > size || exponent_bits > bits {
        return None;
    }
    let precision = bits.next_multiple_of(64).max(64);
    let modulus = number(n, precision)?;
    let exponent = number(e, precision)?;
    let value = number(&fixed(signature, size)?, precision)?;
    if exponent >= modulus || value >= modulus {
        return None;
    }
    let modulus = Option::from(Odd::new(modulus))?;
    let params = BoxedMontyParams::new_vartime(modulus);
    // The key is public: only as many steps as its exponent has bits.
    let result = BoxedMontyForm::new(value, &params)
        .pow_bounded_exp(&exponent, exponent_bits.max(1))
        .retrieve();
    fixed(&result.to_be_bytes(), size)
}

fn pkcs1(n: &[u8], e: &[u8], hash: Hash, digest: &[u8], signature: &[u8]) -> bool {
    let size = bit_length(n).div_ceil(8) as usize;
    let mut info = hash.prefix();
    info.extend_from_slice(digest);
    // At least eight bytes of padding.
    let Some(fill) = size.checked_sub(info.len() + 3).filter(|&f| f >= 8) else {
        return false;
    };
    if signature.len() != size {
        return false;
    }
    let mut expected = vec![0, 1];
    expected.resize(2 + fill, 0xff);
    expected.push(0);
    expected.extend(info);
    rsa_public_operation(n, e, signature) == Some(expected)
}

/// MGF1 of `seed`, xored onto `data`.
fn unmask(hash: Hash, seed: &[u8], data: &mut [u8]) {
    for (counter, chunk) in data.chunks_mut(seed.len()).enumerate() {
        let mut input = seed.to_vec();
        input.extend_from_slice(&(counter as u32).to_be_bytes());
        for (byte, mask) in chunk.iter_mut().zip(hash.digest(&input)) {
            *byte ^= mask;
        }
    }
}

/// `RSA_verify_PKCS1_PSS_mgf1()` with the salt length found in the signature.
fn pss(
    n: &[u8],
    e: &[u8],
    hash: Hash,
    digest: &[u8],
    signature: &[u8],
    exact: Option<usize>,
) -> bool {
    let Some(encoded) = rsa_public_operation(n, e, signature) else {
        return false;
    };
    let high = (bit_length(n).wrapping_sub(1) & 7) as u8;
    let mut encoded = &encoded[..];
    let Some(&first) = encoded.first() else {
        return false;
    };
    if first & (0xff_u8.checked_shl(u32::from(high)).unwrap_or(0)) != 0 {
        return false;
    }
    if high == 0 {
        encoded = &encoded[1..];
    }
    let size = digest.len();
    if encoded.len() < size + 2 || encoded.last() != Some(&0xbc) {
        return false;
    }
    let (masked, rest) = encoded.split_at(encoded.len() - size - 1);
    let expected = &rest[..size];
    let mut block = masked.to_vec();
    unmask(hash, expected, &mut block);
    if high != 0
        && let Some(first) = block.first_mut()
    {
        *first &= 0xff >> (8 - high);
    }
    let Some(at) = block.iter().position(|&b| b != 0) else {
        return false;
    };
    if block[at] != 1 {
        return false;
    }
    let salt = &block[at + 1..];
    if exact.is_some_and(|exact| salt.len() != exact) {
        return false;
    }
    let message = [&[0; 8][..], digest, salt].concat();
    hash.digest(&message) == expected
}

/// Verifies with a key of one of the curve crates, which want `S` in its lower
/// half where OpenSSL does not mind.
macro_rules! verify_with {
    ($curve:ident, $point:expr, $digest:expr, $signature:expr) => {{
        let Ok(key) = $curve::ecdsa::VerifyingKey::from_sec1_bytes($point) else {
            return false;
        };
        let Ok(signature) = $curve::ecdsa::Signature::from_slice($signature) else {
            return false;
        };
        let signature = signature.normalize_s();
        key.verify_prehash($digest, &signature).is_ok()
    }};
}

/// The curves whose crates have no names of their own for the key and the
/// signature.
macro_rules! verify_brainpool {
    ($curve:ty, $point:expr, $digest:expr, $signature:expr) => {{
        let Ok(key) = ::ecdsa::VerifyingKey::<$curve>::from_sec1_bytes($point) else {
            return false;
        };
        let Ok(signature) = ::ecdsa::Signature::<$curve>::from_slice($signature) else {
            return false;
        };
        key.verify_prehash($digest, &signature).is_ok()
    }};
}

fn ecdsa(curve: EcCurve, point: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let (r, s) = signature.split_at(signature.len() / 2);
    // Numbers too large for the curve are not below its order.
    let (Some(r), Some(s)) = (fixed(r, curve.size()), fixed(s, curve.size())) else {
        return false;
    };
    let signature = [r, s].concat();
    let signature = signature.as_slice();
    match curve {
        EcCurve::P256 => verify_with!(p256, point, digest, signature),
        EcCurve::P384 => verify_with!(p384, point, digest, signature),
        EcCurve::P521 => verify_with!(p521, point, digest, signature),
        EcCurve::Secp256k1 => verify_with!(k256, point, digest, signature),
        EcCurve::BrainpoolP256 => {
            verify_brainpool!(bp256::BrainpoolP256r1, point, digest, signature)
        }
        EcCurve::BrainpoolP384 => {
            verify_brainpool!(bp384::BrainpoolP384r1, point, digest, signature)
        }
        EcCurve::Other(_) => false,
    }
}

/// FIPS 186-4 section 4.7.
fn dsa(key: [&Vec<u8>; 4], digest: &[u8], signature: &[u8]) -> bool {
    dsa_numbers(key, digest, signature) == Some(true)
}

fn dsa_numbers([p, q, g, y]: [&Vec<u8>; 4], digest: &[u8], signature: &[u8]) -> Option<bool> {
    let (bits, order_bits) = (bit_length(p), bit_length(q));
    // The sizes of `q` OpenSSL takes.
    if bits > MAX_DSA_BITS || !matches!(order_bits, 160 | 224 | 256) {
        return None;
    }
    let precision = bits.next_multiple_of(64).max(64);
    let order = number(q, precision)?;
    let modulus = number(p, precision)?;
    let (r, s) = signature.split_at(signature.len() / 2);
    let size = order_bits.div_ceil(8) as usize;
    let r = number(&fixed(r, size)?, precision)?;
    let s = number(&fixed(s, size)?, precision)?;
    let zero = BoxedUint::zero_with_precision(precision);
    if r == zero || r >= order || s == zero || s >= order {
        return None;
    }
    // The leftmost bits of the digest, as many as `q` has.
    let z = number(&digest[..digest.len().min(size)], precision)?;
    let odd_order = Option::from(Odd::new(order.clone()))?;
    let order = Option::from(NonZero::new(order))?;
    let w = Option::<BoxedUint>::from(s.invert_odd_mod_vartime(&odd_order))?;
    let first = z.mul_mod(&w, &order);
    let second = r.mul_mod(&w, &order);
    let params = BoxedMontyParams::new_vartime(Option::from(Odd::new(modulus.clone()))?);
    let power = |base: &[u8], exponent: &BoxedUint| {
        let base = number(base, precision).filter(|b| *b < modulus)?;
        Some(BoxedMontyForm::new(base, &params).pow_bounded_exp(exponent, order_bits))
    };
    let product = power(g, &first)?.mul(&power(y, &second)?).retrieve();
    Some(product.rem_vartime(&order) == r)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &str = "30819f300d06092a864886f70d010101050003818d0030818902818100a2c6323fac0bd55869d5d0ce85883457c9ed17ae70b7e25359cd8ed92a210369cee52e44896f50e659d9913f040de46eec66b091f6ec7413fa15a22769ee8068818b308c2b41ac01ac761f8da39f0ee1a0e5116aadfd9358c016efcb9c18994ea0ad2c4383735fe0cc987ef6fd1705bc81abd6581a5f29c5d661fe1dec516fa90203010001";
    const EC: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200047476d520442767fc8bcdb76441e5488dff75ec2f0ac1337a7469ab8ab0dbae629d14a5969be942bf412e793189333966ffce50142c983361de1bb800f30e5f05";
    const PKCS1: &str = "9db097034d5b5aa700cc7e41db34d698a6505417a622cfb78fe79799f225518adc071c2b4b4c3a5abe365aa9ac0db90a63d8224cb4cc5d3ce05cf4211268f2f419bbab8bb9b619f35715b8f0bdfb564a7ecc9d0a9e58d0d92fd8a3a90657079ecb1b7d44f4d4d060ac00d2568d739dc4c441095aa77c516d39564f5a9733908e";
    const PSS: &str = "9a47d691d554161c437553eede48fb582e9488a7a5ad8fb0d6bb7f95be76169183859cd47749972b2c446af024e74d14265983752bef213d8c428836fac34f1be8b52b54abced4d40d22aa2b800477cd0c4e8b63520a5e03904e79338fa0585d2c96ca037472ce794006f0a2eb2aa6a240f067edea2b24d99b75dc23a56f8524";
    const ECDSA: &str = "a4f789080566c3b84d7714dd9489c0af798ce009870ff42019e74daecd05fea6f6bd1b6eb4712ec192bc8378dfab8ee8f0dd6fb97bfb1f27093396f5f3976615";

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn signatures() {
        let rsa = VerifyKey::from_spki(&hex(RSA)).unwrap();
        let ec = VerifyKey::from_spki(&hex(EC)).unwrap();
        for (key, scheme, signature) in [
            (&rsa, Scheme::Pkcs1, PKCS1),
            (&rsa, Scheme::Pss, PSS),
            (&ec, Scheme::Ecdsa, ECDSA),
        ] {
            let mut signature = hex(signature);
            assert!(key.verify(Hash::Sha256, scheme, b"signed text", &signature));
            assert!(!key.verify(Hash::Sha384, scheme, b"signed text", &signature));
            assert!(!key.verify(Hash::Sha256, scheme, b"other text", &signature));
            signature[20] ^= 1;
            assert!(!key.verify(Hash::Sha256, scheme, b"signed text", &signature));
        }
        // The algorithm does not fit the key.
        assert!(!ec.verify(Hash::Sha256, Scheme::Pkcs1, b"signed text", &hex(ECDSA)));
        assert!(!rsa.verify(Hash::Sha256, Scheme::Ecdsa, b"signed text", &hex(ECDSA)));
    }

    /// What OpenSSL's decoder lets pass in a public key, and what not.
    #[test]
    fn decoder() {
        // A P-256 key.
        let key = VerifyKey::from_spki(&hex(EC)).unwrap();
        assert!(matches!(key.0, Kind::Ec { .. }));
        let mut spki = hex(EC);
        spki.extend([1, 2, 3]);
        assert!(VerifyKey::from_spki(&spki).is_some());
        // The algorithm 1.2.840.10045.2.9, which nothing is known of.
        let mut spki = hex(EC);
        spki[12] = 9;
        assert!(VerifyKey::from_spki(&spki).is_none());
    }

    /// graviola answers what the slower path answers.
    #[test]
    fn fast_paths() {
        const RSA2048: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100d146f4e334eb7cb3bf22c68bc73e9edbbf0ccba672c5fc68fdbb7786610d30ad1cbe2e8849c041548722d66646dd5d6580020ab9facfb026441ce8b27f83bcb047868a6341709568f4c7b11091aaf456513064cded6fe89f53ef2e44957e3d6176808a50303241f0a627f08c3dcc6efe149dc5e4658160190a65eed62622f4113059f34279d2e5fc6572230e0ea1250c819e81ca940b6a771218c1f84949a1f1ccb69f0566924cdd2ef2de00cbfd525f79cd1d5bfb34cdd2ee818435b60945baf10b68dad82d8d992713826d5209dfe678ed7bd2eb461a4f9290c5ba4f20bc4ae492c30f00b055db008d8c8ad2f97ed0076a7edf5bd0cfbc69e19f775f83207d0203010001";
        const P384: &str = "3076301006072a8648ce3d020106052b81040022036200042c9982adb9b9ea41960f98275a276f7aa70d549087165121b2c907ed1e313a3e471fdf5c8d1ddacfdd55f397636977e010707fb70f906d3f6fca8d55b67228235a9aac776abf7b0e2285c7778eb83b8fddaa204da29f5633bca288f52b22a78d";
        const P384_SIGNATURE: &str = "3a5b72a273ff6798145105ba76b90b84e858670daed6c408201a21247bf6f85dbdc7f6eedd54e9f2c06f80728acdb285b8709275cffd847834e9d5b3e68a6266096af35433ea497c6f808b0a16cb8bef50a899d4984ac080094d11b1b118aa73";
        let key = VerifyKey::from_spki(&hex(RSA2048)).unwrap();
        let Kind::Rsa {
            n,
            e,
            fast: Some(_),
        } = &key.0
        else {
            panic!("graviola takes a 2048-bit key");
        };
        for (hash, signature) in [
            (
                Hash::Sha256,
                "68da8e74afe3bd8304903db64d38f17f82341a609847659f8127cd0bd3c8c8918f89559321f4e1319530727daee70ebd427850025c5d7de6253e71c1d4ea57d1b50a9af6990f537c0fc4710f9c0fcf8622cbc4043d9d9c36b72fa4c7c01e2953543ab2dddaa925e3c11d5ecdd70004dc38656728adb9b71b47743017eb5d2bc42fe448ea4671756c1652988eb7f022da4cdd06f597117a11453d8c3c5093f52b7d32a81adf3c68bd9ab27a9c3aa8d0931cf7ba69ddf9233c6147771f0d69a24cd199d94e260038cbed7c862b5ffdcc680f65eb7ca5ce935d71ea31ae60103608cc7acaa8e20c094309dc1346e478fa95325d055ff6b5d3a1319163374c49501d",
            ),
            (
                Hash::Sha384,
                "023274e24ed99743acafd6aa6b6598c3cbf75b07024245daff9f270464eff3f99cc9e43ae95fc6d6ae070976473e7340adb863d45968068c382bf43b295531099239a57e10c8bfd070dabc0d9e8ab0c5808440f9b898bed55b14ccde79e13189a7eda4580cc2085d03387c8a4dae6ea2ba24a6c59384e0cfd9bf485c81a3a4a58ed79be020f8a2639c9001af68518853ef1698a7e9e953b22e1624f5b833717e4136ba55d0db30ed54d38813f8f3aade77b0992f57aebd891e9684e952e14aadb093e5853e4095a25074b06d37ec16964398371821116ab2092390eee532d5d913597a20e091cecacdfa1263886146e269efca457f6dab2e61db4c517ea9a92f",
            ),
            (
                Hash::Sha512,
                "41a69b03188c04a50636d6896da4c8cbe63bb2033824533ed0362a0443103716e75ba47b23a6a6da766cb0e18c7d48e5649316e64df5984db43cb274aeb4dc7d71a63bbe7e184cae89589b4dd1f89984b16025f945803fd014f35d9de8d5c8f58990617fe76858cb4c195ab1f9612f04210564bfed6cb8b208d863afa33b403641b9c99a6a61c85f291c0d6daafefd9446444495a35d1880a290f9919bf9b1ea9a4fbc8e546aac89562ac7a7e786f2ac1ad23472b43c8ded9706b596522be139b9048651485e2285e984e5d037aee4b09884ed119a14e9e711e6653588e91c602b7049bb827286141a39750444679da59ccdcbe2b8c48074c7831a78b0f12a77",
            ),
        ] {
            let mut signature = hex(signature);
            let message = b"signed text";
            assert!(key.verify(hash, Scheme::Pkcs1, message, &signature));
            for length in [0, 1, 255] {
                assert!(!key.verify(hash, Scheme::Pkcs1, message, &signature[..length]));
            }
            for at in (0..signature.len()).step_by(17) {
                signature[at] ^= 1;
                let slow = pkcs1(n, e, hash, &hash.digest(message), &signature);
                assert_eq!(key.verify(hash, Scheme::Pkcs1, message, &signature), slow);
                signature[at] ^= 1;
            }
        }
        let key = VerifyKey::from_spki(&hex(P384)).unwrap();
        let signature = hex(P384_SIGNATURE);
        assert!(key.verify(Hash::Sha384, Scheme::Ecdsa, b"signed text", &signature));
        assert!(!key.verify(Hash::Sha384, Scheme::Ecdsa, b"other text", &signature));
        assert!(!key.verify(Hash::Sha256, Scheme::Ecdsa, b"signed text", &signature));
    }
}
