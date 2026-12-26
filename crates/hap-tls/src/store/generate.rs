//! New private keys, as PEM files: `ssl_gen_EVP_PKEY()`.

use graviola::hashing::Sha256;
use graviola::signing::{ecdsa, rsa};

use super::key::{self, PrivateKey};
use crate::pem::Reader;
use crate::x509::Certificate;

/// The kinds of key there is code to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// By the group number of the curve: 23 (P-256) or 24 (P-384).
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
    let block = Reader::new(&pem).next_block().ok()?;
    let mut spki = vec![0; 2048];
    let mut signature = vec![0; 2048];
    // The OID of the signature, with the parameters RSA wants.
    let (algorithm, spki): (&[u8], &[u8]) = match kind {
        KeyKind::Rsa(_) => (
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
            ],
            rsa::SigningKey::from_pkcs8_der(&block.data)
                .ok()?
                .public_key()
                .to_spki_der(&mut spki)
                .ok()?,
        ),
        KeyKind::Ec(curve) => {
            let out = &mut spki;
            let encoded = if curve == 23 {
                ecdsa::SigningKey::<ecdsa::P256>::from_pkcs8_der(&block.data)
                    .ok()?
                    .to_spki_der(out)
            } else {
                ecdsa::SigningKey::<ecdsa::P384>::from_pkcs8_der(&block.data)
                    .ok()?
                    .to_spki_der(out)
            };
            (
                &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
                encoded.ok()?,
            )
        }
    };
    let algorithm = tlv(0x30, &[algorithm]);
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
            spki,
        ],
    );
    let signature: &[u8] = match kind {
        KeyKind::Rsa(_) => rsa::SigningKey::from_pkcs8_der(&block.data)
            .ok()?
            .sign_pkcs1_sha256(&mut signature, &tbs)
            .ok()?,
        KeyKind::Ec(23) => ecdsa::SigningKey::<ecdsa::P256>::from_pkcs8_der(&block.data)
            .ok()?
            .sign_asn1::<Sha256>(&[&tbs], &mut signature)
            .ok()?,
        KeyKind::Ec(_) => ecdsa::SigningKey::<ecdsa::P384>::from_pkcs8_der(&block.data)
            .ok()?
            .sign_asn1::<Sha256>(&[&tbs], &mut signature)
            .ok()?,
    };
    let der = tlv(0x30, &[&tbs, &algorithm, &tlv(0x03, &[&[0], signature])]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dummy_certificate_belongs_to_its_key() {
        for kind in [KeyKind::Ec(23), KeyKind::Ec(24), KeyKind::Rsa(2048)] {
            let (certificate, key) = dummy_certificate(kind, 1_700_000_000).expect("made");
            assert!(key.matches(&certificate.public_key), "{kind:?}");
            assert!(certificate.self_signed(), "{kind:?}");
        }
    }

    #[test]
    fn what_is_written_is_read() {
        for kind in [KeyKind::Ec(23), KeyKind::Ec(24), KeyKind::Rsa(2048)] {
            let pem = private_key(kind).expect("a key");
            assert!(
                pem.starts_with(b"-----BEGIN PRIVATE KEY-----\n"),
                "{kind:?}"
            );
            assert!(key::read(&pem, &mut NoPhrase).is_ok(), "{kind:?}");
        }
        assert_eq!(private_key(KeyKind::Ec(25)), None);
        assert_eq!(private_key(KeyKind::Rsa(1024)), None);
    }
}
