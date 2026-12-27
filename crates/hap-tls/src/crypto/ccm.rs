//! The AES-CCM suites of TLS 1.2 (RFC 6655, RFC 7251) and 1.3, which
//! rustls-graviola has not: records sealed with the `ccm` crate, the key
//! schedule that of the AES-128-GCM suites, whose hash theirs is.
//! C (OpenSSL 3.5): s3_lib.c

use std::marker::PhantomData;

use ::ccm::aead::array::ArraySize;
use ::ccm::aead::{AeadInOut, KeyInit};
use ::ccm::consts::{U8, U12, U16};
use ::ccm::{Ccm, TagSize};
use aes::cipher::{BlockCipherEncrypt, BlockSizeUser};
use aes::{Aes128, Aes256};
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
    make_tls13_aad,
};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};

/// The block cipher and the length of the tag.
struct Algorithm<C, T>(PhantomData<fn() -> (C, T)>);

impl<C, T> Algorithm<C, T> {
    const NEW: Self = Algorithm(PhantomData);
}

trait Cipher:
    BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit + Send + Sync + 'static
{
    const KEY: usize;
}

impl Cipher for Aes128 {
    const KEY: usize = 16;
}

impl Cipher for Aes256 {
    const KEY: usize = 32;
}

trait Tag: TagSize + ArraySize + Send + Sync + 'static {
    const BYTES: usize;
}

impl Tag for U8 {
    const BYTES: usize = 8;
}

impl Tag for U16 {
    const BYTES: usize = 16;
}

/// The keyed cipher of one direction of a connection, and its nonce's base.
struct Sealing<C: Cipher, T: Tag> {
    /// None for a key of another length, which rustls does not derive.
    key: Option<Ccm<C, T, U12>>,
    iv: [u8; 12],
}

impl<C: Cipher, T: Tag> Sealing<C, T> {
    fn new(key: &AeadKey, iv: [u8; 12]) -> Box<Self> {
        Box::new(Sealing {
            key: Ccm::new_from_slice(key.as_ref()).ok(),
            iv,
        })
    }

    /// Encrypts `payload` where it is and appends the tag.
    fn seal(&self, nonce: [u8; 12], aad: &[u8], payload: &mut [u8]) -> Result<Vec<u8>, Error> {
        let key = self.key.as_ref().ok_or(Error::EncryptError)?;
        let tag = key
            .encrypt_inout_detached(&nonce.into(), aad, payload.into())
            .map_err(|_| Error::EncryptError)?;
        Ok(tag.to_vec())
    }

    fn open(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let key = self.key.as_ref().ok_or(Error::DecryptError)?;
        let tag = tag.try_into().map_err(|_| Error::DecryptError)?;
        key.decrypt_inout_detached(&nonce.into(), aad, payload.into(), &tag)
            .map_err(|_| Error::DecryptError)
    }
}

struct Records13<C: Cipher, T: Tag>(Box<Sealing<C, T>>);

impl<C: Cipher, T: Tag> MessageEncrypter for Records13<C, T> {
    fn encrypt(
        &mut self,
        m: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());
        let nonce = Nonce::new(&Iv::new(self.0.iv), seq);
        let tag = self
            .0
            .seal(nonce.0, &make_tls13_aad(total), payload.as_mut())?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + T::BYTES
    }
}

impl<C: Cipher, T: Tag> MessageDecrypter for Records13<C, T> {
    fn decrypt<'a>(
        &mut self,
        mut m: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let aad = make_tls13_aad(m.payload.len());
        let length = m.payload.len();
        let cipher = length.checked_sub(T::BYTES).ok_or(Error::DecryptError)?;
        let nonce = Nonce::new(&Iv::new(self.0.iv), seq);
        let (payload, tag) = m.payload.split_at_mut(cipher);
        self.0.open(nonce.0, &aad, payload, tag)?;
        m.payload.truncate(cipher);
        m.into_tls13_unpadded_message()
    }
}

impl<C: Cipher, T: Tag> Tls13AeadAlgorithm for Algorithm<C, T> {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Records13(Sealing::<C, T>::new(&key, nonce_of(&iv))))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Records13(Sealing::<C, T>::new(&key, nonce_of(&iv))))
    }

    fn key_len(&self) -> usize {
        C::KEY
    }

    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

/// The twelve bytes of an [`Iv`], which keeps them to itself but for making a
/// nonce, that of record 0.
fn nonce_of(iv: &Iv) -> [u8; 12] {
    Nonce::new(iv, 0).0
}

/// A record of TLS 1.2 has the second part of its nonce in front, and four
/// bytes of the key block stand before it.
struct Records12<C: Cipher, T: Tag>(Box<Sealing<C, T>>);

const EXPLICIT: usize = 8;

impl<C: Cipher, T: Tag> MessageEncrypter for Records12<C, T> {
    fn encrypt(
        &mut self,
        m: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = Nonce::new(&Iv::new(self.0.iv), seq).0;
        payload.extend_from_slice(&nonce[4..]);
        payload.extend_from_chunks(&m.payload);
        let aad = make_tls12_aad(seq, m.typ, m.version, m.payload.len());
        let tag = self
            .0
            .seal(nonce, &aad, &mut payload.as_mut()[EXPLICIT..])?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(m.typ, m.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        EXPLICIT + payload_len + T::BYTES
    }
}

impl<C: Cipher, T: Tag> MessageDecrypter for Records12<C, T> {
    fn decrypt<'a>(
        &mut self,
        mut m: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let length = m.payload.len();
        let plain = length
            .checked_sub(EXPLICIT + T::BYTES)
            .ok_or(Error::DecryptError)?;
        let mut nonce = self.0.iv;
        nonce[4..].copy_from_slice(&m.payload[..EXPLICIT]);
        let aad = make_tls12_aad(seq, m.typ, m.version, plain);
        let (payload, tag) = m.payload[EXPLICIT..].split_at_mut(plain);
        self.0.open(nonce, &aad, payload, tag)?;
        m.payload.copy_within(EXPLICIT..EXPLICIT + plain, 0);
        m.payload.truncate(plain);
        Ok(m.into_plain_message())
    }
}

impl<C: Cipher, T: Tag> Tls12AeadAlgorithm for Algorithm<C, T> {
    fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        // The bytes after the four of the key block are where the count of
        // records is added, as with AES-GCM.
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&iv[..4]);
        nonce[4..].copy_from_slice(&explicit[..EXPLICIT]);
        Box::new(Records12(Sealing::<C, T>::new(&key, nonce)))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&iv[..4]);
        Box::new(Records12(Sealing::<C, T>::new(&key, nonce)))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: C::KEY,
            fixed_iv_len: 4,
            explicit_nonce_len: EXPLICIT,
        }
    }

    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

/// Opens a record of TLS 1.3 sealed with AES-128-CCM, of either length of tag,
/// for what reads records after the fact.
pub(crate) fn open_tls13(
    key: &[u8],
    nonce: [u8; 12],
    aad: &[u8],
    payload: &mut [u8],
    tag: &[u8],
) -> bool {
    fn of<T: Tag>(key: &[u8], nonce: [u8; 12], aad: &[u8], payload: &mut [u8], tag: &[u8]) -> bool {
        let sealing: Sealing<Aes128, T> = Sealing {
            key: Ccm::new_from_slice(key).ok(),
            iv: nonce,
        };
        sealing.open(nonce, aad, payload, tag).is_ok()
    }
    if tag.len() == U8::BYTES {
        of::<U8>(key, nonce, aad, payload, tag)
    } else {
        of::<U16>(key, nonce, aad, payload, tag)
    }
}

/// The suites, made of the ones with AES-128-GCM that `known` has: those of
/// TLS 1.3, and of TLS 1.2 those signed with ECDSA and those of DHE with RSA.
pub(super) fn suites(known: &[SupportedCipherSuite]) -> Vec<SupportedCipherSuite> {
    macro_rules! each {
        ($($number:literal, $cipher:ty, $tag:ty;)+) => {
            [$((CipherSuite::from($number), &Algorithm::<$cipher, $tag>::NEW)),+]
        };
    }
    let tls13: [(CipherSuite, &'static dyn Tls13AeadAlgorithm); 2] = each!(
        0x1304, Aes128, U16;
        0x1305, Aes128, U8;
    );
    let ecdsa: [(CipherSuite, &'static dyn Tls12AeadAlgorithm); 4] = each!(
        0xc0ac, Aes128, U16;
        0xc0ad, Aes256, U16;
        0xc0ae, Aes128, U8;
        0xc0af, Aes256, U8;
    );
    let dhe: [(CipherSuite, &'static dyn Tls12AeadAlgorithm); 4] = each!(
        0xc09e, Aes128, U16;
        0xc09f, Aes256, U16;
        0xc0a2, Aes128, U8;
        0xc0a3, Aes256, U8;
    );
    let mut suites = Vec::new();
    let of = |wanted: CipherSuite| known.iter().find(|s| s.suite() == wanted);
    // Each is made once: the provider is kept.
    if let Some(base) = of(CipherSuite::TLS13_AES_128_GCM_SHA256).and_then(|s| s.tls13()) {
        for (suite, aead_alg) in tls13 {
            let new: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
                common: CipherSuiteCommon {
                    suite,
                    hash_provider: base.common.hash_provider,
                    confidentiality_limit: base.common.confidentiality_limit,
                },
                hkdf_provider: base.hkdf_provider,
                aead_alg,
                quic: None,
            }));
            suites.push(SupportedCipherSuite::Tls13(new));
        }
    }
    let ecdhe = of(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    let finite = of(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    for (base, kx, list) in [
        (ecdhe, KeyExchangeAlgorithm::ECDHE, ecdsa),
        (finite, KeyExchangeAlgorithm::DHE, dhe),
    ] {
        let Some(SupportedCipherSuite::Tls12(base)) = base else {
            continue;
        };
        for (suite, aead_alg) in list {
            let new: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
                common: CipherSuiteCommon {
                    suite,
                    hash_provider: base.common.hash_provider,
                    confidentiality_limit: base.common.confidentiality_limit,
                },
                prf_provider: base.prf_provider,
                kx,
                sign: base.sign,
                aead_alg,
            }));
            suites.push(SupportedCipherSuite::Tls12(new));
        }
    }
    suites
}
