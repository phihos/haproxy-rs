//! The two ways a PEM key is encrypted: an RFC 1421 header over the old
//! formats, and `ENCRYPTED PRIVATE KEY` (PKCS#8).
//! C (OpenSSL): pem_lib.c: PEM_get_EVP_CIPHER_INFO(), PEM_do_header()

use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use md5::{Digest, Md5};
use pkcs5::EncryptionScheme;

use super::key::{KeyError, PassPhrases};
use crate::x509::der::{self, Der};

/// The ciphers of `DEK-Info` that are understood. OpenSSL knows more.
#[derive(Clone, Copy)]
enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    DesEde3,
}

impl Cipher {
    fn named(name: &[u8]) -> Option<Self> {
        let name = name.to_ascii_uppercase();
        Some(match name.as_slice() {
            b"AES-128-CBC" | b"AES128" => Self::Aes128,
            b"AES-192-CBC" | b"AES192" => Self::Aes192,
            b"AES-256-CBC" | b"AES256" => Self::Aes256,
            b"DES-EDE3-CBC" | b"DES3" => Self::DesEde3,
            _ => return None,
        })
    }

    fn key_and_iv(self) -> (usize, usize) {
        match self {
            Self::Aes128 => (16, 16),
            Self::Aes192 => (24, 16),
            Self::Aes256 => (32, 16),
            Self::DesEde3 => (24, 8),
        }
    }

    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        fn run<C: BlockModeDecrypt + KeyIvInit>(
            key: &[u8],
            iv: &[u8],
            data: &[u8],
        ) -> Option<Vec<u8>> {
            C::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_vec::<Pkcs7>(data)
                .ok()
        }
        match self {
            Self::Aes128 => run::<cbc::Decryptor<aes::Aes128>>(key, iv, data),
            Self::Aes192 => run::<cbc::Decryptor<aes::Aes192>>(key, iv, data),
            Self::Aes256 => run::<cbc::Decryptor<aes::Aes256>>(key, iv, data),
            Self::DesEde3 => run::<cbc::Decryptor<des::TdesEde3>>(key, iv, data),
        }
    }
}

/// `EVP_BytesToKey()` with MD5 and one round.
fn derive(phrase: &[u8], salt: &[u8], length: usize) -> Vec<u8> {
    let mut key: Vec<u8> = Vec::with_capacity(length + 16);
    let mut last: Vec<u8> = Vec::new();
    while key.len() < length {
        let mut hash = Md5::new();
        hash.update(&last);
        hash.update(phrase);
        hash.update(salt);
        last = hash.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(length);
    key
}

fn from_hex(text: &[u8], length: usize) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16);
    text.get(..2 * length)?
        .chunks_exact(2)
        .map(|pair| Some((digit(pair[0])? << 4 | digit(pair[1])?) as u8))
        .collect()
}

/// The cipher and IV of the header lines.
fn header(header: &[u8]) -> Option<(Cipher, Vec<u8>)> {
    let mut lines = header.split(|&c| c == b'\n');
    let mut kind = lines
        .next()?
        .strip_prefix(b"Proc-Type:")?
        .trim_ascii_start();
    kind = kind.strip_prefix(b"4,")?.trim_ascii_start();
    kind.strip_prefix(b"ENCRYPTED")?;
    let info = lines.next()?.strip_prefix(b"DEK-Info:")?.trim_ascii_start();
    let end = info
        .iter()
        .position(|&c| matches!(c, b' ' | b'\t' | b','))
        .unwrap_or(info.len());
    let cipher = Cipher::named(&info[..end])?;
    let iv = info[end..].trim_ascii_start().strip_prefix(b",")?;
    Some((cipher, from_hex(iv, cipher.key_and_iv().1)?))
}

/// Decrypts the data of a block with a `Proc-Type` header.
pub(super) fn traditional(
    text: &[u8],
    data: &[u8],
    phrases: &mut dyn PassPhrases,
    good: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, KeyError> {
    let (cipher, iv) = header(text).ok_or(KeyError::Unsupported)?;
    let mut failure = KeyError::NoPassword;
    for attempt in 0.. {
        let Some(phrase) = phrases.next(attempt) else {
            break;
        };
        let key = derive(&phrase, &iv[..8], cipher.key_and_iv().0);
        match cipher.decrypt(&key, &iv, data) {
            Some(plain) if good(&plain) => {
                return Ok(plain);
            }
            _ => failure = KeyError::BadDecrypt,
        }
    }
    Err(failure)
}

pub(super) enum Error {
    /// Not an `EncryptedPrivateKeyInfo`.
    Encoding,
    Key(KeyError),
}

/// Decrypts an `EncryptedPrivateKeyInfo`. Of the schemes, PBES2 is understood.
pub(super) fn pkcs8(
    data: &[u8],
    phrases: &mut dyn PassPhrases,
    good: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, Error> {
    let parts = || {
        let mut info = Der::new(data).enter(der::SEQUENCE)?;
        let scheme = info.expect(der::SEQUENCE)?.whole;
        let encrypted = info.expect(der::OCTET_STRING)?.content;
        Ok::<_, der::DerError>((scheme, encrypted))
    };
    let (scheme, encrypted) = parts().map_err(|_| Error::Encoding)?;
    // A scheme that is not known is a key that no pass phrase opens.
    let scheme = EncryptionScheme::try_from(scheme).ok();
    let mut failure = KeyError::NoPassword;
    for attempt in 0.. {
        let Some(phrase) = phrases.next(attempt) else {
            break;
        };
        match scheme.as_ref().map(|s| s.decrypt(&phrase, encrypted)) {
            Some(Ok(plain)) if good(&plain) => {
                return Ok(plain);
            }
            _ => failure = KeyError::Cipher,
        }
    }
    Err(Error::Key(failure))
}
