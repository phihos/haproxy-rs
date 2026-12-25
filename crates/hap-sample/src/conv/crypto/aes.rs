//! `aes_gcm_*` and `aes_cbc_*`, and the AES operations the encrypted tokens
//! use: GCM with an IV of any length, CBC with PKCS#7 padding, key unwrapping.
//! C: ssl_sample.c, aes_process()

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256, Block};
use ghash::GHash;
use ghash::universal_hash::UniversalHash;
use hap_core::base64;
use subtle::ConstantTimeEq;

use crate::args::{Arg, Args};
use crate::context::{Context, Direction};
use crate::sample::{Data, Sample, flag};
use crate::vars::{Scope, cond};

/// The longest IV OpenSSL's GCM takes.
const MAX_GCM_IV: usize = 128;

/// An AES key of one of the three sizes.
pub(super) enum Key {
    Short(Aes128),
    Middle(Aes192),
    Long(Aes256),
}

impl Key {
    /// The first `bits` bits of `key`, if it has them.
    pub(super) fn new(bits: usize, key: &[u8]) -> Option<Key> {
        let key = key.get(..bits / 8)?;
        Some(match bits {
            128 => Key::Short(Aes128::new_from_slice(key).ok()?),
            192 => Key::Middle(Aes192::new_from_slice(key).ok()?),
            256 => Key::Long(Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        let mut b = Block::from(*block);
        match self {
            Key::Short(k) => k.encrypt_block(&mut b),
            Key::Middle(k) => k.encrypt_block(&mut b),
            Key::Long(k) => k.encrypt_block(&mut b),
        }
        *block = b.into();
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let mut b = Block::from(*block);
        match self {
            Key::Short(k) => k.decrypt_block(&mut b),
            Key::Middle(k) => k.decrypt_block(&mut b),
            Key::Long(k) => k.decrypt_block(&mut b),
        }
        *block = b.into();
    }

    /// The counter mode of GCM, from the block after `counter`.
    fn counter_mode(&self, mut counter: [u8; 16], data: &mut [u8]) {
        for chunk in data.chunks_mut(16) {
            let next = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
                .wrapping_add(1);
            counter[12..].copy_from_slice(&next.to_be_bytes());
            let mut stream = counter;
            self.encrypt(&mut stream);
            for (byte, mask) in chunk.iter_mut().zip(stream) {
                *byte ^= mask;
            }
        }
    }

    /// `GHASH` of the two parts, each padded to whole blocks, and their lengths
    /// in bits.
    fn hash(&self, first: &[u8], second: &[u8]) -> [u8; 16] {
        let mut h = [0; 16];
        self.encrypt(&mut h);
        let mut ghash = GHash::new(&h.into());
        ghash.update_padded(first);
        ghash.update_padded(second);
        let mut lengths = [0; 16];
        lengths[..8].copy_from_slice(&(first.len() as u64 * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&(second.len() as u64 * 8).to_be_bytes());
        ghash.update(&[lengths.into()]);
        ghash.finalize().into()
    }

    fn gcm_start(&self, iv: &[u8]) -> Option<[u8; 16]> {
        if iv.is_empty() || iv.len() > MAX_GCM_IV {
            return None;
        }
        if iv.len() == 12 {
            let mut counter = [0; 16];
            counter[..12].copy_from_slice(iv);
            counter[15] = 1;
            Some(counter)
        } else {
            Some(self.hash(&[], iv))
        }
    }

    fn gcm_tag(&self, start: [u8; 16], aad: &[u8], encrypted: &[u8]) -> [u8; 16] {
        let mut tag = start;
        self.encrypt(&mut tag);
        for (byte, mask) in tag.iter_mut().zip(self.hash(aad, encrypted)) {
            *byte ^= mask;
        }
        tag
    }

    /// The encrypted data and the tag.
    pub(super) fn gcm_seal(
        &self,
        iv: &[u8],
        aad: &[u8],
        data: &[u8],
    ) -> Option<(Vec<u8>, [u8; 16])> {
        let start = self.gcm_start(iv)?;
        let mut out = data.to_vec();
        self.counter_mode(start, &mut out);
        let tag = self.gcm_tag(start, aad, &out);
        Some((out, tag))
    }

    /// The data, if the whole tag of 16 bytes is right.
    pub(super) fn gcm_open(
        &self,
        iv: &[u8],
        aad: &[u8],
        data: &[u8],
        tag: &[u8],
    ) -> Option<Vec<u8>> {
        let start = self.gcm_start(iv)?;
        if tag.len() != 16 || !bool::from(self.gcm_tag(start, aad, data).ct_eq(tag)) {
            return None;
        }
        let mut out = data.to_vec();
        self.counter_mode(start, &mut out);
        Some(out)
    }

    /// CBC with PKCS#7 padding. A short IV has zeros after it.
    pub(super) fn cbc_encrypt(&self, iv: &[u8], data: &[u8]) -> Vec<u8> {
        let mut chain = padded_iv(iv);
        let fill = 16 - data.len() % 16;
        let mut out = data.to_vec();
        out.resize(data.len() + fill, fill as u8);
        for chunk in out.as_chunks_mut::<16>().0 {
            for (byte, mask) in chunk.iter_mut().zip(chain) {
                *byte ^= mask;
            }
            self.encrypt(chunk);
            chain = *chunk;
        }
        out
    }

    /// `None` if the data is not whole blocks or the padding is not right.
    pub(super) fn cbc_decrypt(&self, iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return None;
        }
        let mut chain = padded_iv(iv);
        let mut out = data.to_vec();
        for chunk in out.as_chunks_mut::<16>().0 {
            let next = *chunk;
            self.decrypt(chunk);
            for (byte, mask) in chunk.iter_mut().zip(chain) {
                *byte ^= mask;
            }
            chain = next;
        }
        let fill = usize::from(*out.last()?);
        let kept = out.len().checked_sub(fill)?;
        if fill == 0 || fill > 16 || out[kept..].iter().any(|&b| usize::from(b) != fill) {
            return None;
        }
        out.truncate(kept);
        Some(out)
    }

    /// RFC 3394, as OpenSSL takes it: at least two blocks of eight bytes and
    /// the check value.
    pub(super) fn unwrap(&self, wrapped: &[u8]) -> Option<Vec<u8>> {
        if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
            return None;
        }
        let (check, rest) = wrapped.split_first_chunk::<8>()?;
        let mut check = u64::from_be_bytes(*check);
        let mut out = rest.to_vec();
        let count = out.len() / 8;
        for round in (0..6).rev() {
            for (i, half) in out.as_chunks_mut::<8>().0.iter_mut().enumerate().rev() {
                let mut block = [0; 16];
                let step = (count * round + i + 1) as u64;
                block[..8].copy_from_slice(&(check ^ step).to_be_bytes());
                block[8..].copy_from_slice(half);
                self.decrypt(&mut block);
                let (first, second) = block.split_at(8);
                check = u64::from_be_bytes(first.try_into().ok()?);
                half.copy_from_slice(second);
            }
        }
        bool::from(check.to_be_bytes().ct_eq(&[0xa6; 8])).then_some(out)
    }
}

fn padded_iv(iv: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    let len = iv.len().min(16);
    out[..len].copy_from_slice(&iv[..len]);
    out
}

/// The nonce, key, tag or additional data of a converter, which a variable
/// holds in base64.
fn operand(args: &[Arg], at: usize, opt: u32, ctx: &mut dyn Context) -> Option<Vec<u8>> {
    match args.get(at)? {
        Arg::Str(bytes) => Some(bytes.clone()),
        Arg::Var(_) => super::secret(args, at, opt, ctx),
        _ => None,
    }
}

/// `sample_conv_aes`: the key size, the nonce, the key, for GCM the tag, and
/// the additional data, which CBC reads and does not use.
fn run(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, gcm: bool, dec: bool) -> bool {
    let bufsize = ctx.bufsize();
    let opt = smp.opt;
    let bits = args.sint_at(0).unwrap_or(0) as usize;
    let data = smp.data.bytes();
    let data = &data[..data.len().min(bufsize)];
    let Some(nonce) = operand(args, 1, opt, ctx) else {
        return false;
    };
    let Some(key) = operand(args, 2, opt, ctx) else {
        return false;
    };
    let aad_at = if gcm { 4 } else { 3 };
    let aad = match args.get(aad_at) {
        None => Vec::new(),
        Some(_) => match operand(args, aad_at, opt, ctx) {
            Some(aad) => aad,
            None => return false,
        },
    };
    let tag = match (gcm, dec) {
        (true, true) => match operand(args, 3, opt, ctx) {
            Some(tag) => tag,
            None => return false,
        },
        _ => Vec::new(),
    };
    let Some(key) = Key::new(bits, &key) else {
        return false;
    };
    let out = if !gcm {
        if dec {
            key.cbc_decrypt(&nonce, data)
        } else if bufsize < (data.len() / 16 + 1) * 16 {
            None
        } else {
            Some(key.cbc_encrypt(&nonce, data))
        }
    } else if dec {
        key.gcm_open(&nonce, &aad, data, &tag)
    } else {
        key.gcm_seal(&nonce, &aad, data)
            .and_then(|(out, tag)| store_tag(args, &tag, opt, ctx).then_some(out))
    };
    let Some(out) = out else {
        return false;
    };
    smp.data = Data::Bin(out);
    smp.flags &= !flag::CONST;
    true
}

/// Puts the tag into the variable the converter names, in base64.
fn store_tag(args: &[Arg], tag: &[u8], opt: u32, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Var(desc)) = args.get(3) else {
        return false;
    };
    // The list of the request's variables becomes the response's.
    let absent = match Direction::of(opt) {
        Direction::Request => Scope::Res,
        Direction::Response => Scope::Req,
    };
    if desc.scope == absent {
        return false;
    }
    let value = Data::Str(base64::encode(tag));
    let flags = if desc.scope == Scope::Proc {
        cond::IFEXISTS
    } else {
        0
    };
    let mut stored = false;
    ctx.with_vars(&mut |scopes, limits| {
        stored = scopes.set(desc, Some(&value), flags, limits);
    });
    stored
}

pub(super) fn gcm_enc(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    run(args, smp, ctx, true, false)
}

pub(super) fn gcm_dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    run(args, smp, ctx, true, true)
}

pub(super) fn cbc_enc(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    run(args, smp, ctx, false, false)
}

pub(super) fn cbc_dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    run(args, smp, ctx, false, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_default())
            .collect()
    }

    /// RFC 3394 section 4.1 and the fourth case of the GCM specification.
    #[test]
    fn vectors() {
        let key = Key::new(128, &hex("000102030405060708090a0b0c0d0e0f")).unwrap();
        let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        let inner = hex("00112233445566778899aabbccddeeff");
        assert_eq!(key.unwrap(&wrapped), Some(inner));

        let key = Key::new(128, &[0; 16]).unwrap();
        let (out, tag) = key.gcm_seal(&[0; 12], &[], &[0; 16]).unwrap();
        assert_eq!(out, hex("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(tag.to_vec(), hex("ab6e47d42cec13bdf53a67b21257bddf"));
        assert_eq!(key.gcm_open(&[0; 12], &[], &out, &tag), Some(vec![0; 16]));
        assert_eq!(key.gcm_open(&[0; 12], &[], &out, &tag[..15]), None);
    }
}
