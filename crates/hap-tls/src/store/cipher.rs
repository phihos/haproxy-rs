//! The ciphers a key file may be encrypted with: those of OpenSSL's default
//! provider that decrypt without an authentication tag. The legacy ones (DES,
//! RC2, RC4, Blowfish, CAST, SEED) are not loaded in the reference either.

use aes::{Aes128, Aes192, Aes256};
use aria::{Aria128, Aria192, Aria256};
use block_buffer::BlockSizes;
use camellia::{Camellia128, Camellia192, Camellia256};
use cbc::cipher::block_padding::{Padding, Pkcs7};
use cbc::cipher::{
    Array, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockSizeUser, InnerIvInit,
    KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek,
};
use des::{TdesEde2, TdesEde3};
use sm4::Sm4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block {
    Aes128,
    Aes192,
    Aes256,
    Aria128,
    Aria192,
    Aria256,
    Camellia128,
    Camellia192,
    Camellia256,
    Sm4,
    DesEde,
    DesEde3,
    /// Not a block cipher.
    ChaCha20,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Cbc,
    Ecb,
    Cfb,
    Cfb8,
    Cfb1,
    Ofb,
    Ctr,
    /// RFC 3394.
    Wrap,
    Stream,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Cipher {
    block: Block,
    pub(super) mode: Mode,
}

/// The names and object identifiers of each, as `EVP_get_cipherbyname()`
/// knows them.
const NAMES: &[(Block, Mode, &str)] = {
    use Block::*;
    use Mode::*;
    &[
        (Aes128, Ecb, "aes-128-ecb 2.16.840.1.101.3.4.1.1"),
        (Aes128, Cbc, "aes-128-cbc aes128 2.16.840.1.101.3.4.1.2"),
        (Aes128, Ofb, "aes-128-ofb 2.16.840.1.101.3.4.1.3"),
        (Aes128, Cfb, "aes-128-cfb 2.16.840.1.101.3.4.1.4"),
        (
            Aes128,
            Wrap,
            "aes-128-wrap aes128-wrap id-aes128-wrap 2.16.840.1.101.3.4.1.5",
        ),
        (Aes128, Cfb1, "aes-128-cfb1"),
        (Aes128, Cfb8, "aes-128-cfb8"),
        (Aes128, Ctr, "aes-128-ctr"),
        (Aes192, Ecb, "aes-192-ecb 2.16.840.1.101.3.4.1.21"),
        (Aes192, Cbc, "aes-192-cbc aes192 2.16.840.1.101.3.4.1.22"),
        (Aes192, Ofb, "aes-192-ofb 2.16.840.1.101.3.4.1.23"),
        (Aes192, Cfb, "aes-192-cfb 2.16.840.1.101.3.4.1.24"),
        (
            Aes192,
            Wrap,
            "aes-192-wrap aes192-wrap id-aes192-wrap 2.16.840.1.101.3.4.1.25",
        ),
        (Aes192, Cfb1, "aes-192-cfb1"),
        (Aes192, Cfb8, "aes-192-cfb8"),
        (Aes192, Ctr, "aes-192-ctr"),
        (Aes256, Ecb, "aes-256-ecb 2.16.840.1.101.3.4.1.41"),
        (Aes256, Cbc, "aes-256-cbc aes256 2.16.840.1.101.3.4.1.42"),
        (Aes256, Ofb, "aes-256-ofb 2.16.840.1.101.3.4.1.43"),
        (Aes256, Cfb, "aes-256-cfb 2.16.840.1.101.3.4.1.44"),
        (
            Aes256,
            Wrap,
            "aes-256-wrap aes256-wrap id-aes256-wrap 2.16.840.1.101.3.4.1.45",
        ),
        (Aes256, Cfb1, "aes-256-cfb1"),
        (Aes256, Cfb8, "aes-256-cfb8"),
        (Aes256, Ctr, "aes-256-ctr"),
        (Aria128, Ecb, "aria-128-ecb 1.2.410.200046.1.1.1"),
        (Aria128, Cbc, "aria-128-cbc aria128 1.2.410.200046.1.1.2"),
        (Aria128, Cfb, "aria-128-cfb 1.2.410.200046.1.1.3"),
        (Aria128, Ofb, "aria-128-ofb 1.2.410.200046.1.1.4"),
        (Aria128, Ctr, "aria-128-ctr 1.2.410.200046.1.1.5"),
        (Aria128, Cfb1, "aria-128-cfb1"),
        (Aria128, Cfb8, "aria-128-cfb8"),
        (Aria192, Ecb, "aria-192-ecb 1.2.410.200046.1.1.6"),
        (Aria192, Cbc, "aria-192-cbc aria192 1.2.410.200046.1.1.7"),
        (Aria192, Cfb, "aria-192-cfb 1.2.410.200046.1.1.8"),
        (Aria192, Ofb, "aria-192-ofb 1.2.410.200046.1.1.9"),
        (Aria192, Ctr, "aria-192-ctr 1.2.410.200046.1.1.10"),
        (Aria192, Cfb1, "aria-192-cfb1"),
        (Aria192, Cfb8, "aria-192-cfb8"),
        (Aria256, Ecb, "aria-256-ecb 1.2.410.200046.1.1.11"),
        (Aria256, Cbc, "aria-256-cbc aria256 1.2.410.200046.1.1.12"),
        (Aria256, Cfb, "aria-256-cfb 1.2.410.200046.1.1.13"),
        (Aria256, Ofb, "aria-256-ofb 1.2.410.200046.1.1.14"),
        (Aria256, Ctr, "aria-256-ctr 1.2.410.200046.1.1.15"),
        (Aria256, Cfb1, "aria-256-cfb1"),
        (Aria256, Cfb8, "aria-256-cfb8"),
        (Camellia128, Ecb, "camellia-128-ecb 0.3.4401.5.3.1.9.1"),
        (
            Camellia128,
            Cbc,
            "camellia-128-cbc camellia128 1.2.392.200011.61.1.1.1.2",
        ),
        (Camellia128, Ofb, "camellia-128-ofb 0.3.4401.5.3.1.9.3"),
        (Camellia128, Cfb, "camellia-128-cfb 0.3.4401.5.3.1.9.4"),
        (Camellia128, Ctr, "camellia-128-ctr 0.3.4401.5.3.1.9.9"),
        (Camellia128, Cfb1, "camellia-128-cfb1"),
        (Camellia128, Cfb8, "camellia-128-cfb8"),
        (Camellia192, Ecb, "camellia-192-ecb 0.3.4401.5.3.1.9.21"),
        (
            Camellia192,
            Cbc,
            "camellia-192-cbc camellia192 1.2.392.200011.61.1.1.1.3",
        ),
        (Camellia192, Ofb, "camellia-192-ofb 0.3.4401.5.3.1.9.23"),
        (Camellia192, Cfb, "camellia-192-cfb 0.3.4401.5.3.1.9.24"),
        (Camellia192, Ctr, "camellia-192-ctr 0.3.4401.5.3.1.9.29"),
        (Camellia192, Cfb1, "camellia-192-cfb1"),
        (Camellia192, Cfb8, "camellia-192-cfb8"),
        (Camellia256, Ecb, "camellia-256-ecb 0.3.4401.5.3.1.9.41"),
        (
            Camellia256,
            Cbc,
            "camellia-256-cbc camellia256 1.2.392.200011.61.1.1.1.4",
        ),
        (Camellia256, Ofb, "camellia-256-ofb 0.3.4401.5.3.1.9.43"),
        (Camellia256, Cfb, "camellia-256-cfb 0.3.4401.5.3.1.9.44"),
        (Camellia256, Ctr, "camellia-256-ctr 0.3.4401.5.3.1.9.49"),
        (Camellia256, Cfb1, "camellia-256-cfb1"),
        (Camellia256, Cfb8, "camellia-256-cfb8"),
        (Sm4, Ecb, "sm4-ecb 1.2.156.10197.1.104.1"),
        (Sm4, Cbc, "sm4-cbc sm4 1.2.156.10197.1.104.2"),
        (Sm4, Ofb, "sm4-ofb sm4-ofb128 1.2.156.10197.1.104.3"),
        (Sm4, Cfb, "sm4-cfb sm4-cfb128 1.2.156.10197.1.104.4"),
        (Sm4, Ctr, "sm4-ctr 1.2.156.10197.1.104.7"),
        (DesEde, Ecb, "des-ede des-ede-ecb 1.3.14.3.2.17"),
        (DesEde, Cbc, "des-ede-cbc"),
        (DesEde, Cfb, "des-ede-cfb"),
        (DesEde, Ofb, "des-ede-ofb"),
        (DesEde3, Ecb, "des-ede3 des-ede3-ecb"),
        (DesEde3, Cbc, "des-ede3-cbc des3 1.2.840.113549.3.7"),
        (DesEde3, Cfb, "des-ede3-cfb"),
        (DesEde3, Cfb1, "des-ede3-cfb1"),
        (DesEde3, Cfb8, "des-ede3-cfb8"),
        (DesEde3, Ofb, "des-ede3-ofb"),
        (ChaCha20, Stream, "chacha20"),
    ]
};

/// What is done with a block cipher, one for each of them.
trait Run {
    fn run<C>(self) -> Option<Vec<u8>>
    where
        C: BlockCipherDecrypt + BlockCipherEncrypt + KeyInit + Clone,
        C::BlockSize: BlockSizes;
}

impl Block {
    fn with(self, run: impl Run) -> Option<Vec<u8>> {
        match self {
            Self::Aes128 => run.run::<Aes128>(),
            Self::Aes192 => run.run::<Aes192>(),
            Self::Aes256 => run.run::<Aes256>(),
            Self::Aria128 => run.run::<Aria128>(),
            Self::Aria192 => run.run::<Aria192>(),
            Self::Aria256 => run.run::<Aria256>(),
            Self::Camellia128 => run.run::<Camellia128>(),
            Self::Camellia192 => run.run::<Camellia192>(),
            Self::Camellia256 => run.run::<Camellia256>(),
            Self::Sm4 => run.run::<Sm4>(),
            Self::DesEde => run.run::<TdesEde2>(),
            Self::DesEde3 => run.run::<TdesEde3>(),
            Self::ChaCha20 => None,
        }
    }
}

impl Cipher {
    /// The cipher of a name or of a dotted object identifier.
    pub(super) fn named(name: &[u8]) -> Option<Self> {
        NAMES.iter().find_map(|&(block, mode, names)| {
            names
                .split(' ')
                .any(|n| n.as_bytes().eq_ignore_ascii_case(name))
                .then_some(Self { block, mode })
        })
    }

    pub(super) fn triple_des(keys: usize) -> Self {
        let block = if keys == 2 {
            Block::DesEde
        } else {
            Block::DesEde3
        };
        Self {
            block,
            mode: Mode::Cbc,
        }
    }

    pub(super) fn key_len(self) -> usize {
        match self.block {
            Block::Aes128 | Block::Aria128 | Block::Camellia128 | Block::Sm4 | Block::DesEde => 16,
            Block::Aes192 | Block::Aria192 | Block::Camellia192 | Block::DesEde3 => 24,
            Block::Aes256 | Block::Aria256 | Block::Camellia256 | Block::ChaCha20 => 32,
        }
    }

    pub(super) fn iv_len(self) -> usize {
        match (self.mode, self.block) {
            (Mode::Ecb, _) => 0,
            (Mode::Wrap, _) => 8,
            (_, Block::DesEde | Block::DesEde3) => 8,
            _ => 16,
        }
    }

    /// Decrypts and takes the padding away. `iv` has at least
    /// [`Self::iv_len`] bytes; without one, wrapping uses that of RFC 3394.
    pub(super) fn decrypt(self, key: &[u8], iv: Option<&[u8]>, data: &[u8]) -> Option<Vec<u8>> {
        let job = Job {
            mode: self.mode,
            key,
            iv: match iv {
                Some(iv) => iv.get(..self.iv_len())?,
                None if self.mode == Mode::Wrap => &[0xa6; 8],
                None => &[],
            },
            data,
        };
        if self.block == Block::ChaCha20 {
            return chacha(key, job.iv, data);
        }
        if self.mode == Mode::Ctr {
            return ctr(self.block, key, job.iv, data);
        }
        self.block.with(job)
    }
}

/// The counter mode, of the ciphers with blocks of 16 bytes.
fn ctr(block: Block, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    macro_rules! over {
        ($cipher:ty) => {
            ctr::Ctr128BE::<$cipher>::new_from_slices(key, iv)
                .ok()?
                .try_apply_keystream(&mut out)
                .ok()?
        };
    }
    match block {
        Block::Aes128 => over!(Aes128),
        Block::Aes192 => over!(Aes192),
        Block::Aes256 => over!(Aes256),
        Block::Aria128 => over!(Aria128),
        Block::Aria192 => over!(Aria192),
        Block::Aria256 => over!(Aria256),
        Block::Camellia128 => over!(Camellia128),
        Block::Camellia192 => over!(Camellia192),
        Block::Camellia256 => over!(Camellia256),
        Block::Sm4 => over!(Sm4),
        Block::DesEde | Block::DesEde3 | Block::ChaCha20 => return None,
    }
    Some(out)
}

/// OpenSSL's 16 bytes are the block counter and the nonce.
fn chacha(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (counter, nonce) = iv.split_at_checked(4)?;
    let mut stream = chacha20::ChaCha20::new_from_slices(key, nonce).ok()?;
    let counter = u32::from_le_bytes(counter.try_into().ok()?);
    stream.try_seek(u64::from(counter) * 64).ok()?;
    let mut out = data.to_vec();
    stream.try_apply_keystream(&mut out).ok()?;
    Some(out)
}

struct Job<'a> {
    mode: Mode,
    key: &'a [u8],
    iv: &'a [u8],
    data: &'a [u8],
}

impl Run for Job<'_> {
    fn run<C>(self) -> Option<Vec<u8>>
    where
        C: BlockCipherDecrypt + BlockCipherEncrypt + KeyInit + Clone,
        C::BlockSize: BlockSizes,
    {
        let cipher = C::new_from_slice(self.key).ok()?;
        let mut out = self.data.to_vec();
        match self.mode {
            Mode::Cbc => {
                return cbc::Decryptor::inner_iv_slice_init(cipher, self.iv)
                    .ok()?
                    .decrypt_padded_vec::<Pkcs7>(self.data)
                    .ok();
            }
            Mode::Ecb => return ecb(&cipher, self.data),
            Mode::Wrap => return unwrap(&cipher, self.iv, self.data),
            Mode::Cfb => cfb_mode::Decryptor::inner_iv_slice_init(cipher, self.iv)
                .ok()?
                .decrypt(&mut out),
            Mode::Cfb8 => cfb8::Decryptor::inner_iv_slice_init(cipher, self.iv)
                .ok()?
                .decrypt(&mut out),
            Mode::Cfb1 => cfb1(&cipher, self.iv, &mut out),
            Mode::Ofb => {
                ofb::Ofb::from_core(ofb::OfbCore::inner_iv_slice_init(cipher, self.iv).ok()?)
                    .try_apply_keystream(&mut out)
                    .ok()?
            }
            // Not over any block cipher.
            Mode::Ctr | Mode::Stream => return None,
        }
        Some(out)
    }
}

fn ecb<C: BlockCipherDecrypt>(cipher: &C, data: &[u8]) -> Option<Vec<u8>> {
    let size = C::block_size();
    if data.is_empty() || !data.len().is_multiple_of(size) {
        return None;
    }
    let mut out = data.to_vec();
    for chunk in out.chunks_exact_mut(size) {
        cipher.decrypt_block(chunk.try_into().ok()?);
    }
    let last = Array::<u8, C::BlockSize>::try_from(&out[out.len() - size..]).ok()?;
    let kept = Pkcs7::unpad(&last).ok()?.len();
    out.truncate(out.len() - size + kept);
    Some(out)
}

/// CFB with a feedback of one bit. No crate has it.
fn cfb1<C: BlockCipherEncrypt + BlockSizeUser>(cipher: &C, iv: &[u8], data: &mut [u8]) {
    let mut register = Array::<u8, C::BlockSize>::default();
    for (to, from) in register.iter_mut().zip(iv) {
        *to = *from;
    }
    for byte in data.iter_mut() {
        let mut plain = 0;
        for bit in (0..8).rev() {
            let input = *byte >> bit & 1;
            let mut block = register.clone();
            cipher.encrypt_block(&mut block);
            plain |= (input ^ block[0] >> 7) << bit;
            let mut carry = input;
            for value in register.iter_mut().rev() {
                let out = *value >> 7;
                *value = *value << 1 | carry;
                carry = out;
            }
        }
        *byte = plain;
    }
}

/// The key unwrap of RFC 3394 against the IV of the file, which no crate
/// takes: OpenSSL writes a random one into `DEK-Info`.
fn unwrap<C: BlockCipherDecrypt>(cipher: &C, iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 24 || !data.len().is_multiple_of(8) || C::block_size() != 16 {
        return None;
    }
    let mut check = <[u8; 8]>::try_from(&data[..8]).ok()?;
    let mut out = data[8..].to_vec();
    let blocks = out.len() / 8;
    for round in (0..6).rev() {
        for i in (0..blocks).rev() {
            let step = (blocks * round + i + 1) as u64;
            let mut block = [0; 16];
            let mixed = u64::from_be_bytes(check) ^ step;
            block[..8].copy_from_slice(&mixed.to_be_bytes());
            block[8..].copy_from_slice(&out[i * 8..i * 8 + 8]);
            cipher.decrypt_block(block.as_mut_slice().try_into().ok()?);
            check.copy_from_slice(&block[..8]);
            out[i * 8..i * 8 + 8].copy_from_slice(&block[8..]);
        }
    }
    let differs = check.iter().zip(iv).fold(0, |all, (a, b)| all | (a ^ b));
    (std::hint::black_box(differs) == 0).then_some(out)
}
