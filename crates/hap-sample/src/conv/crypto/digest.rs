//! `sha2`, `digest`, `hmac` and `secure_memcmp`, and the message digests they
//! take by name.
//! C: ssl_sample.c

use blake2::{Blake2b512, Blake2s256};
use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use sm3::Sm3;
use subtle::ConstantTimeEq;

use crate::args::{Arg, Args};
use crate::context::Context;
use crate::sample::{Data, Sample, SmpType as T, flag};
use crate::vars;

use super::super::c_str;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Algorithm {
    Md5,
    /// Both, one after the other.
    Md5Sha1,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Blake2b512,
    Blake2s256,
    Ripemd160,
    Sm3,
    /// A name OpenSSL knows for which it gives nothing: MD4, MDC2 and
    /// Whirlpool are of the provider which is not there, and the SHAKEs need a
    /// length nobody gives.
    Nothing,
}

use Algorithm as D;

/// What `EVP_get_digestbyname()` of the reference's OpenSSL knows, in any
/// case.
#[rustfmt::skip]
const NAMES: &[(Algorithm, &[&str])] = &[
    (D::Md5, &["md5", "md5withrsaencryption", "rsa-md5", "ssl3-md5", "1.2.840.113549.2.5"]),
    (D::Md5Sha1, &["md5-sha1"]),
    (D::Sha1, &["sha1", "sha-1", "sha1withrsaencryption", "rsa-sha1", "rsa-sha1-2", "ssl3-sha1",
        "1.3.14.3.2.26"]),
    (D::Sha224, &["sha224", "sha-224", "sha2-224", "sha224withrsaencryption", "rsa-sha224",
        "2.16.840.1.101.3.4.2.4"]),
    (D::Sha256, &["sha256", "sha-256", "sha2-256", "sha256withrsaencryption", "rsa-sha256",
        "2.16.840.1.101.3.4.2.1"]),
    (D::Sha384, &["sha384", "sha-384", "sha2-384", "sha384withrsaencryption", "rsa-sha384",
        "2.16.840.1.101.3.4.2.2"]),
    (D::Sha512, &["sha512", "sha-512", "sha2-512", "sha512withrsaencryption", "rsa-sha512",
        "2.16.840.1.101.3.4.2.3"]),
    (D::Sha512_224, &["sha512-224", "sha-512/224", "sha2-512/224", "sha512-224withrsaencryption",
        "rsa-sha512/224", "2.16.840.1.101.3.4.2.5"]),
    (D::Sha512_256, &["sha512-256", "sha-512/256", "sha2-512/256", "sha512-256withrsaencryption",
        "rsa-sha512/256", "2.16.840.1.101.3.4.2.6"]),
    (D::Sha3_224, &["sha3-224", "rsa-sha3-224", "id-rsassa-pkcs1-v1_5-with-sha3-224",
        "2.16.840.1.101.3.4.2.7"]),
    (D::Sha3_256, &["sha3-256", "rsa-sha3-256", "id-rsassa-pkcs1-v1_5-with-sha3-256",
        "2.16.840.1.101.3.4.2.8"]),
    (D::Sha3_384, &["sha3-384", "rsa-sha3-384", "id-rsassa-pkcs1-v1_5-with-sha3-384",
        "2.16.840.1.101.3.4.2.9"]),
    (D::Sha3_512, &["sha3-512", "rsa-sha3-512", "id-rsassa-pkcs1-v1_5-with-sha3-512",
        "2.16.840.1.101.3.4.2.10"]),
    (D::Blake2b512, &["blake2b512", "blake2b-512", "1.3.6.1.4.1.1722.12.2.1.16"]),
    (D::Blake2s256, &["blake2s256", "blake2s-256", "1.3.6.1.4.1.1722.12.2.2.8"]),
    (D::Ripemd160, &["ripemd160", "ripemd", "ripemd-160", "rmd160", "ripemd160withrsa",
        "rsa-ripemd160", "1.3.36.3.2.1"]),
    (D::Sm3, &["sm3", "sm3withrsaencryption", "rsa-sm3", "1.2.156.10197.1.401"]),
    (D::Nothing, &["md4", "md4withrsaencryption", "rsa-md4", "1.2.840.113549.2.4", "mdc2",
        "mdc2withrsa", "rsa-mdc2", "2.5.8.3.101", "whirlpool", "1.0.10118.3.0.55", "shake128",
        "shake-128", "2.16.840.1.101.3.4.2.11", "shake256", "shake-256",
        "2.16.840.1.101.3.4.2.12"]),
];

fn hashed<H: md5::Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut hash = H::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().to_vec()
}

impl Algorithm {
    pub(super) fn named(name: &[u8]) -> Option<Algorithm> {
        NAMES
            .iter()
            .find(|(_, names)| {
                names
                    .iter()
                    .any(|n| n.as_bytes().eq_ignore_ascii_case(name))
            })
            .map(|&(algorithm, _)| algorithm)
    }

    /// The digest of the parts put together.
    pub(super) fn hash(self, parts: &[&[u8]]) -> Option<Vec<u8>> {
        Some(match self {
            D::Md5 => hashed::<Md5>(parts),
            D::Md5Sha1 => [hashed::<Md5>(parts), hashed::<Sha1>(parts)].concat(),
            D::Sha1 => hashed::<Sha1>(parts),
            D::Sha224 => hashed::<Sha224>(parts),
            D::Sha256 => hashed::<Sha256>(parts),
            D::Sha384 => hashed::<Sha384>(parts),
            D::Sha512 => hashed::<Sha512>(parts),
            D::Sha512_224 => hashed::<Sha512_224>(parts),
            D::Sha512_256 => hashed::<Sha512_256>(parts),
            D::Sha3_224 => hashed::<Sha3_224>(parts),
            D::Sha3_256 => hashed::<Sha3_256>(parts),
            D::Sha3_384 => hashed::<Sha3_384>(parts),
            D::Sha3_512 => hashed::<Sha3_512>(parts),
            D::Blake2b512 => hashed::<Blake2b512>(parts),
            D::Blake2s256 => hashed::<Blake2s256>(parts),
            D::Ripemd160 => hashed::<Ripemd160>(parts),
            D::Sm3 => hashed::<Sm3>(parts),
            D::Nothing => return None,
        })
    }

    /// The bytes of one block, which HMAC pads its key to.
    fn block(self) -> usize {
        match self {
            D::Sha384 | D::Sha512 | D::Sha512_224 | D::Sha512_256 | D::Blake2b512 => 128,
            D::Sha3_224 => 144,
            D::Sha3_256 => 136,
            D::Sha3_384 => 104,
            D::Sha3_512 => 72,
            _ => 64,
        }
    }

    /// RFC 2104.
    pub(super) fn hmac(self, key: &[u8], message: &[u8]) -> Option<Vec<u8>> {
        let mut padded = if key.len() > self.block() {
            self.hash(&[key])?
        } else {
            key.to_vec()
        };
        padded.resize(self.block(), 0);
        let inner: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
        let outer: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
        let first = self.hash(&[&inner, message])?;
        self.hash(&[&outer, &first])
    }
}

/// Puts a digest into the sample.
fn give(smp: &mut Sample, digest: Option<Vec<u8>>) -> bool {
    let Some(digest) = digest else {
        return false;
    };
    smp.data = Data::Bin(digest);
    smp.flags &= !flag::CONST;
    true
}

pub(super) fn sha2(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let algorithm = match args.sint_at(0).unwrap_or(0) {
        0 | 256 => D::Sha256,
        224 => D::Sha224,
        384 => D::Sha384,
        512 => D::Sha512,
        _ => return false,
    };
    let digest = algorithm.hash(&[smp.data.bytes()]);
    give(smp, digest)
}

fn algorithm(args: &[Arg]) -> Option<Algorithm> {
    Algorithm::named(c_str(args.str_at(0).unwrap_or_default()))
}

pub(super) fn digest(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let digest = algorithm(args).and_then(|a| a.hash(&[smp.data.bytes()]));
    give(smp, digest)
}

pub(super) fn hmac(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(key) = super::secret(args, 1, smp.opt, ctx) else {
        return false;
    };
    let digest = algorithm(args).and_then(|a| a.hmac(&key, smp.data.bytes()));
    give(smp, digest)
}

pub(super) fn secure_memcmp(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Var(desc)) = args.first() else {
        return false;
    };
    let mut other = Sample::new(smp.opt);
    if !vars::fetch(ctx, desc, &mut other, None) || !other.data.convert(T::Bin) {
        return false;
    }
    // Constant in time for equal lengths only, as C.
    let same = smp.data.bytes().ct_eq(other.data.bytes()).into();
    smp.set_bool(same);
    true
}
