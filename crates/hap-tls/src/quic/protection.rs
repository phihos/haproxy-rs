//! The AEAD of the payload and the header protection (RFC 9001 5.3, 5.4).

use std::sync::atomic::{AtomicU64, Ordering};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128Enc, Aes256Enc};
use chacha20::cipher::{KeyIvInit, StreamCipherCore};
use chacha20::{ChaChaCore, R20, variants::Ietf};
use graviola::aead::{AesGcm, ChaCha20Poly1305};
use rustls::Error;
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag};
use zeroize::Zeroizing;

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
/// Packet numbers are below 2^62 (RFC 9000 12.3).
const MAX_PACKET_NUMBER: u64 = (1 << 62) - 1;

#[derive(Clone, Copy, Debug)]
pub(super) enum Protection {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Algorithm for Protection {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        let key = key.as_ref();
        // rustls gives `aead_key_len()` bytes; graviola takes 16 or 32.
        let aead = match self {
            Self::Aes128Gcm | Self::Aes256Gcm => Aead::AesGcm(Box::new(AesGcm::new(key))),
            Self::ChaCha20Poly1305 => Aead::ChaCha(ChaCha20Poly1305::new(exactly(key))),
        };
        let mut nonce = Zeroizing::new([0; 12]);
        nonce.copy_from_slice(iv.as_ref());
        // C: quic_aead_confidentiality_limit(), quic_aead_integrity_limit().
        let (confidentiality, integrity) = match self {
            Self::Aes128Gcm | Self::Aes256Gcm => (1 << 23, 1 << 52),
            Self::ChaCha20Poly1305 => (u64::MAX, 1 << 36),
        };
        Box::new(Payload {
            aead,
            iv: nonce,
            unused: AtomicU64::new(0),
            sealed: AtomicU64::new(0),
            confidentiality,
            integrity,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        let key = key.as_ref();
        Box::new(match self {
            Self::Aes128Gcm => Header::Aes128(Box::new(Aes128Enc::new(&exactly(key).into()))),
            Self::Aes256Gcm => Header::Aes256(Box::new(Aes256Enc::new(&exactly(key).into()))),
            Self::ChaCha20Poly1305 => Header::ChaCha(Zeroizing::new(exactly(key))),
        })
    }

    fn aead_key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// A key of the length `aead_key_len()` asked rustls for.
#[allow(clippy::expect_used)]
fn exactly<const N: usize>(key: &[u8]) -> [u8; N] {
    key.try_into()
        .expect("rustls derives keys of aead_key_len() bytes")
}

enum Aead {
    AesGcm(Box<AesGcm>),
    ChaCha(ChaCha20Poly1305),
}

/// The packet protection key of one direction and key phase. It seals packet
/// numbers in rising order only, and no more than the confidentiality limit,
/// so no nonce is used twice.
struct Payload {
    aead: Aead,
    iv: Zeroizing<[u8; 12]>,
    /// The lowest packet number not yet sealed.
    unused: AtomicU64,
    sealed: AtomicU64,
    confidentiality: u64,
    integrity: u64,
}

impl Payload {
    /// The IV with the packet number XORed into its last bytes
    /// (`quic_aead_iv_build()`).
    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        let mut nonce = *self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }
}

impl PacketKey for Payload {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        if packet_number > MAX_PACKET_NUMBER {
            return Err(Error::EncryptError);
        }
        self.unused
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |unused| {
                (packet_number >= unused).then_some(packet_number + 1)
            })
            .map_err(|_| Error::EncryptError)?;
        if self.sealed.fetch_add(1, Ordering::Relaxed) >= self.confidentiality {
            return Err(Error::EncryptError);
        }
        let nonce = self.nonce(packet_number);
        let mut tag = [0; TAG_LEN];
        match &self.aead {
            Aead::AesGcm(key) => key.encrypt(&nonce, header, payload, &mut tag),
            Aead::ChaCha(key) => key.encrypt(&nonce, header, payload, &mut tag),
        }
        Ok(Tag::from(&tag[..]))
    }

    /// A payload that does not authenticate is zeroed: it cannot be tried
    /// with another key. The tags are compared in constant time.
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let length = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let (text, tag) = payload.split_at_mut(length);
        let nonce = self.nonce(packet_number);
        match &self.aead {
            Aead::AesGcm(key) => key.decrypt(&nonce, header, text, tag),
            Aead::ChaCha(key) => key.decrypt(&nonce, header, text, tag),
        }
        .map_err(|_| Error::DecryptError)?;
        Ok(text)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity
    }
}

/// The header protection key of one direction. Key updates leave it as it is.
enum Header {
    Aes128(Box<Aes128Enc>),
    Aes256(Box<Aes256Enc>),
    ChaCha(Zeroizing<[u8; 32]>),
}

impl Header {
    /// The first five bytes of the mask for `sample` (RFC 9001 5.4.3, 5.4.4).
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> [u8; 5] {
        let mut mask = [0; 5];
        match self {
            Self::Aes128(key) => {
                let mut block = (*sample).into();
                key.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::Aes256(key) => {
                let mut block = (*sample).into();
                key.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::ChaCha(key) => {
                // The block function itself: the stream interface refuses
                // the last block of the counter, which a sample may name.
                let [a, b, c, d, nonce @ ..] = *sample;
                let mut state = ChaChaCore::<R20, Ietf>::new(&(**key).into(), &nonce.into());
                state.set_block_pos(u32::from_le_bytes([a, b, c, d]));
                let mut block = Default::default();
                state.write_keystream_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
        }
        mask
    }

    /// Protects or unprotects the header, as `rustls::quic` defines it:
    /// `packet_number` may be longer than the number is, up to four bytes.
    fn apply(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        protected: bool,
    ) -> Result<(), Error> {
        let sample: &[u8; SAMPLE_LEN] = sample
            .try_into()
            .map_err(|_| Error::General("invalid sample length".into()))?;
        if packet_number.len() > 4 {
            return Err(Error::General("packet number too long".into()));
        }
        let [first_mask, mask @ ..] = self.mask(sample);
        let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
        let masked = *first ^ (first_mask & bits);
        let plain = if protected { masked } else { *first };
        *first = masked;
        for (byte, mask) in packet_number
            .iter_mut()
            .zip(mask)
            .take(usize::from(plain & 0x03) + 1)
        {
            *byte ^= mask;
        }
        Ok(())
    }
}

impl HeaderProtectionKey for Header {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.apply(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.apply(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key itself refuses to go past its confidentiality limit.
    #[test]
    fn no_more_than_the_limit_is_sealed() {
        let key = Payload {
            aead: Aead::AesGcm(Box::new(AesGcm::new(&[1; 16]))),
            iv: Zeroizing::new([0; 12]),
            unused: AtomicU64::new(0),
            sealed: AtomicU64::new(1),
            confidentiality: 2,
            integrity: 1,
        };
        assert!(key.encrypt_in_place(0, b"", &mut []).is_ok());
        assert!(key.encrypt_in_place(1, b"", &mut []).is_err());
    }
}
