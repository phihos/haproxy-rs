//! New private keys, as PEM files: `ssl_gen_EVP_PKEY()`.

use graviola::signing::{ecdsa, rsa};

/// The kinds of key there is code to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// By the group number of the curve: 23 (P-256) or 24 (P-384).
    Ec(u16),
    /// The size of the modulus in bits.
    Rsa(u32),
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
    use crate::store::key;

    struct NoPhrase;

    impl key::PassPhrases for NoPhrase {
        fn next(&mut self, _: usize) -> Option<Vec<u8>> {
            None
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
