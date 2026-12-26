//! New private keys, as PEM files: `ssl_gen_EVP_PKEY()`.

use ::rsa::pkcs1::EncodeRsaPrivateKey;
use graviola::signing::{ecdsa, rsa};
use p256::elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use p256::elliptic_curve::{CurveArithmetic, FieldBytesSize, SecretKey};

use super::key::{self, PrivateKey};
use crate::jose::SigningKey;
use crate::x509::Certificate;

/// The kinds of key there is code to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// By the group number of the curve: 22 (secp256k1) to 27
    /// (brainpoolP384r1).
    Ec(u16),
    /// The size of the modulus in bits.
    Rsa(u32),
}

/// An expired self-signed certificate with its key: `ssl_gen_x509()` on a new
/// key, subject and issuer `CN=expired`, valid from two days ago until
/// yesterday. `None` for a kind of key there is no code for.
pub(super) fn dummy_certificate(kind: KeyKind, now: i64) -> Option<(Certificate, PrivateKey)> {
    let pem = private_key(kind)?;
    let key = key::read(&pem, &mut NoPhrase).ok()?;
    let signer = SigningKey::new(&key);
    let spki = signer.public_key_info()?;
    // Only for the `AlgorithmIdentifier`, which is part of what is signed.
    let (_, algorithm) = signer.sign_sha256(b"")?;
    let common_name = tlv(
        0x30,
        &[
            &tlv(0x06, &[&[0x55, 0x04, 0x03]]),
            &tlv(0x0c, &[b"expired"]),
        ],
    );
    let name = tlv(0x30, &[&tlv(0x31, &[&common_name])]);
    let validity = tlv(0x30, &[&utc_time(now - 2 * 86400), &utc_time(now - 86400)]);
    let tbs = tlv(
        0x30,
        &[
            &tlv(0xa0, &[&tlv(0x02, &[&[2]])]),
            &tlv(0x02, &[&[0]]),
            &algorithm,
            &name,
            &validity,
            &name,
            &spki,
        ],
    );
    let (signature, _) = signer.sign_sha256(&tbs)?;
    let der = tlv(0x30, &[&tbs, &algorithm, &tlv(0x03, &[&[0], &signature])]);
    Some((Certificate::parse(&der).ok()?, key))
}

/// A DER value of the parts.
pub(crate) fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    match length {
        ..128 => out.push(length as u8),
        128..256 => out.extend([0x81, length as u8]),
        _ => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

pub(crate) fn utc_time(seconds: i64) -> Vec<u8> {
    let tm = hap_core::time::gmtime(seconds);
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        tm.year % 100,
        tm.month + 1,
        tm.day,
        tm.hour,
        tm.minute,
        tm.second
    );
    tlv(0x17, &[text.as_bytes()])
}

struct NoPhrase;

impl key::PassPhrases for NoPhrase {
    fn next(&mut self, _: usize) -> Option<Vec<u8>> {
        None
    }
}

/// A new key as `PEM_write_bio_PrivateKey()` writes it (PKCS#8), or `None`
/// for a kind there is no code for.
pub fn private_key(kind: KeyKind) -> Option<Vec<u8>> {
    match kind {
        // Curves graviola has not.
        KeyKind::Ec(22) => {
            return curve_key::<k256::Secp256k1>(&[0x2b, 0x81, 0x04, 0x00, 0x0a], 32);
        }
        KeyKind::Ec(25) => return curve_key::<p521::NistP521>(&[0x2b, 0x81, 0x04, 0x00, 0x23], 66),
        KeyKind::Ec(26) => {
            let oid = [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];
            return curve_key::<bp256::BrainpoolP256r1>(&oid, 32);
        }
        KeyKind::Ec(27) => {
            let oid = [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b];
            return curve_key::<bp384::BrainpoolP384r1>(&oid, 48);
        }
        KeyKind::Rsa(bits) if ![2048, 3072, 4096, 6144, 8192].contains(&bits) => {
            return odd_rsa_key(bits);
        }
        _ => {}
    }
    if !graviola::util::is_cpu_supported() {
        return None;
    }
    let mut buffer = vec![0; 8192];
    let der = match kind {
        KeyKind::Ec(23) => ecdsa::SigningKey::<ecdsa::P256>::generate()
            .ok()?
            .to_pkcs8_der(&mut buffer)
            .ok()?,
        KeyKind::Ec(24) => ecdsa::SigningKey::<ecdsa::P384>::generate()
            .ok()?
            .to_pkcs8_der(&mut buffer)
            .ok()?,
        KeyKind::Ec(_) => return None,
        KeyKind::Rsa(bits) => {
            let size = match bits {
                2048 => rsa::KeySize::Rsa2048,
                3072 => rsa::KeySize::Rsa3072,
                4096 => rsa::KeySize::Rsa4096,
                6144 => rsa::KeySize::Rsa6144,
                8192 => rsa::KeySize::Rsa8192,
                // Returned above.
                _ => return None,
            };
            rsa::SigningKey::generate(size)
                .ok()?
                .to_pkcs8_der(&mut buffer)
                .ok()?
        }
    };
    Some(super::pem(b"PRIVATE KEY", der))
}

/// What OpenSSL takes for an RSA modulus.
const RSA_BITS: std::ops::RangeInclusive<u32> = 512..=16384;

/// An RSA key of a size graviola has not, with `rsa`.
fn odd_rsa_key(bits: u32) -> Option<Vec<u8>> {
    if !RSA_BITS.contains(&bits) {
        return None;
    }
    // From 2048 bits on OpenSSL makes two primes of the same size.
    let bits = if bits > 2048 { bits & !1 } else { bits };
    let mut rng = getrandom::SysRng;
    // OpenSSL makes keys down to 512 bits, below what the crate takes unasked.
    let key = ::rsa::PrivateKey::new_unchecked(&mut rng, bits as usize).ok()?;
    let der = key.to_pkcs1_der().ok()?;
    let pem = super::pem(b"RSA PRIVATE KEY", der.as_bytes());
    key::read(&pem, &mut NoPhrase).ok()?.pem()
}

/// A key of a curve of one of the curve crates, whose numbers are `size`
/// bytes long, as PKCS#8 with the public point.
fn curve_key<C>(oid: &[u8], size: usize) -> Option<Vec<u8>>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
{
    let mut number = vec![0; size];
    // Numbers which are no key of the curve are drawn again.
    let secret = (0..1000).find_map(|_| {
        getrandom::fill(&mut number).ok()?;
        // The order of P-521 has 521 bits.
        if size == 66 {
            number[0] &= 1;
        }
        SecretKey::<C>::from_slice(&number).ok()
    })?;
    let point = secret.public_key().as_affine().to_sec1_point(false);
    let scalar = secret.to_bytes();
    number.fill(0);
    let public = tlv(0xa1, &[&tlv(0x03, &[&[0], point.as_bytes()])]);
    let inner = tlv(
        0x30,
        &[&tlv(0x02, &[&[1]]), &tlv(0x04, &[&scalar]), &public],
    );
    let ec_public_key = tlv(0x06, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]]);
    let algorithm = tlv(0x30, &[&ec_public_key, &tlv(0x06, &[oid])]);
    let der = tlv(
        0x30,
        &[&tlv(0x02, &[&[0]]), &algorithm, &tlv(0x04, &[&inner])],
    );
    Some(super::pem(b"PRIVATE KEY", &der))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [KeyKind; 9] = [
        KeyKind::Ec(22),
        KeyKind::Ec(23),
        KeyKind::Ec(24),
        KeyKind::Ec(25),
        KeyKind::Ec(26),
        KeyKind::Ec(27),
        KeyKind::Rsa(512),
        KeyKind::Rsa(1025),
        KeyKind::Rsa(2048),
    ];

    #[test]
    fn a_dummy_certificate_belongs_to_its_key() {
        for kind in KINDS {
            let (certificate, key) = dummy_certificate(kind, 1_700_000_000).expect("made");
            assert!(key.matches(&certificate.public_key), "{kind:?}");
            assert!(certificate.self_signed(), "{kind:?}");
        }
    }

    #[test]
    fn what_is_written_is_read() {
        for kind in KINDS {
            let pem = private_key(kind).expect("a key");
            assert!(
                pem.starts_with(b"-----BEGIN PRIVATE KEY-----\n"),
                "{kind:?}"
            );
            assert!(key::read(&pem, &mut NoPhrase).is_ok(), "{kind:?}");
        }
        assert_eq!(private_key(KeyKind::Ec(28)), None);
        assert_eq!(private_key(KeyKind::Rsa(511)), None);
    }
}
