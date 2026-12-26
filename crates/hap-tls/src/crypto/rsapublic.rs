//! The public operation of RSA, for the signatures rustls-graviola does not
//! verify. All of it is public.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};

use crate::x509::rsa_public;

fn bits_of(number: &[u8]) -> usize {
    let zeros = number.first().map_or(0, |b| b.leading_zeros() as usize);
    number.len() * 8 - zeros
}

/// Whether the key is of a size which graviola has.
pub(super) fn usual_size(key: &[u8]) -> bool {
    rsa_public(key).is_some_and(|(modulus, _)| (2048..=8192).contains(&bits_of(modulus)))
}

/// `signature ^ exponent mod modulus` of the key, an `RSAPublicKey` of 512 to
/// 16384 bits. The result is as long as the modulus, whose bits are told too;
/// `None` when the signature does not fit the key.
pub(super) fn open(key: &[u8], signature: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (modulus, exponent) = rsa_public(key)?;
    if signature.len() != modulus.len() {
        return None;
    }
    let bits = bits_of(modulus);
    if usual_size(key) {
        graviola::signing::rsa::VerifyingKey::from_pkcs1_der(key).ok()?;
    } else {
        // The limits of OpenSSL, the exponent's of a large modulus among them.
        let long = bits_of(exponent);
        let odd = exponent.last().is_some_and(|b| b & 1 == 1);
        if !(512..=16384).contains(&bits) || long < 2 || !odd || long >= bits {
            return None;
        }
        if bits > 3072 && long > 64 {
            return None;
        }
    }
    let size = u32::try_from(modulus.len()).ok()?.checked_mul(8)?;
    let number = |bytes: &[u8]| BoxedUint::from_be_slice(bytes, size).ok();
    let n: Odd<BoxedUint> = Option::from(Odd::new(number(modulus)?))?;
    let base = number(signature)?;
    if base >= *n.as_ref() {
        return None;
    }
    let exponent = number(exponent)?;
    let params = BoxedMontyParams::new_vartime(n);
    let result = BoxedMontyForm::new(base, &params)
        .pow_bounded_exp(&exponent, exponent.bit_width_vartime())
        .retrieve()
        .to_be_bytes();
    // The limbs may hold more bytes than the modulus.
    let start = result.len().checked_sub(modulus.len())?;
    Some((result[start..].to_vec(), bits))
}
