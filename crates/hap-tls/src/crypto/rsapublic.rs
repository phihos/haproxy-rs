//! The public operation of RSA, for the signatures rustls-graviola does not
//! verify. All of it is public.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};

use crate::x509::rsa_public;

/// `signature ^ exponent mod modulus` of the key, an `RSAPublicKey` which
/// graviola takes, 2048 to 8192 bits. The result is as long as the modulus,
/// whose bits are told too; `None` when the signature does not fit the key.
pub(super) fn open(key: &[u8], signature: &[u8]) -> Option<(Vec<u8>, usize)> {
    graviola::signing::rsa::VerifyingKey::from_pkcs1_der(key).ok()?;
    let (modulus, exponent) = rsa_public(key)?;
    if signature.len() != modulus.len() {
        return None;
    }
    let bits = modulus.len() * 8 - modulus.first()?.leading_zeros() as usize;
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
