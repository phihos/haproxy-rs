//! DSA signatures of certificates and revocation lists, which OpenSSL verifies
//! and rustls-graviola has nothing for. Those of OCSP responses are still
//! refused (`ocsp/verify.rs`). Verification only:
//! every value is public. Whether the security level lets such a certificate be
//! is for the chain to say.
//! C (OpenSSL 3.5): dsa_ossl.c: ossl_dsa_do_verify_int()

use ::sha1::{Digest, Sha1};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use sha2::{Sha224, Sha256, Sha384, Sha512};

use super::sha1::algorithm_of;
use crate::x509::der::{self, Der, DerError, magnitude};

/// `id-dsa`, of a key.
const DSA: &[u8] = b"\x2a\x86\x48\xce\x38\x04\x01";
/// `OPENSSL_DSA_MAX_MODULUS_BITS`
const MAX_BITS: usize = 10_000;

/// Whether `key`, an INTEGER, of the kind `key_algorithm` names, signed
/// `message` as `signature_algorithm` says; both are the content of an
/// `AlgorithmIdentifier`, the key's with the numbers of its group.
pub(super) fn signed(
    signature_algorithm: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(oid) = algorithm_of(signature_algorithm) else {
        return false;
    };
    let digest = match oid {
        b"\x2a\x86\x48\xce\x38\x04\x03" => Sha1::digest(message).to_vec(),
        b"\x60\x86\x48\x01\x65\x03\x04\x03\x01" => Sha224::digest(message).to_vec(),
        b"\x60\x86\x48\x01\x65\x03\x04\x03\x02" => Sha256::digest(message).to_vec(),
        b"\x60\x86\x48\x01\x65\x03\x04\x03\x03" => Sha384::digest(message).to_vec(),
        b"\x60\x86\x48\x01\x65\x03\x04\x03\x04" => Sha512::digest(message).to_vec(),
        _ => return false,
    };
    verify(key_algorithm, key, &digest, signature).unwrap_or(false)
}

/// The content of an INTEGER without leading zeros.
fn integer<'a>(from: &mut Der<'a>) -> Result<&'a [u8], DerError> {
    Ok(magnitude(from.expect(der::INTEGER)?.content))
}

fn verify(
    key_algorithm: &[u8],
    key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<bool, DerError> {
    let mut identifier = Der::new(key_algorithm);
    if identifier.expect(der::OID)?.content != DSA {
        return Ok(false);
    }
    let mut group = identifier.enter(der::SEQUENCE)?;
    let p = integer(&mut group)?;
    let q = integer(&mut group)?;
    let g = integer(&mut group)?;
    let y = integer(&mut Der::new(key))?;
    let mut pair = Der::new(signature);
    let mut values = pair.enter(der::SEQUENCE)?;
    let r = integer(&mut values)?;
    let s = integer(&mut values)?;
    values.end()?;
    pair.end()?;
    // q of 160, 224 or 256 bits, whose first byte then has its top bit set.
    if ![20, 28, 32].contains(&q.len()) || q[0] < 0x80 || p.len() > MAX_BITS.div_ceil(8) {
        return Ok(false);
    }
    Ok(check(p, q, g, y, &digest[..digest.len().min(q.len())], r, s).unwrap_or(false))
}

/// `g^(H/s) * y^(r/s) mod p mod q` is `r`.
fn check(
    p: &[u8],
    q: &[u8],
    g: &[u8],
    y: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> Option<bool> {
    let precision = u32::try_from(p.len()).ok()?.checked_mul(8)?;
    let number = |bytes: &[u8]| BoxedUint::from_be_slice(bytes, precision).ok();
    let p: Odd<BoxedUint> = Option::from(Odd::new(number(p)?))?;
    let q: Odd<BoxedUint> = Option::from(Odd::new(number(q)?))?;
    let (r, s) = (number(r)?, number(s)?);
    let inside = |x: &BoxedUint| !bool::from(x.is_zero()) && x < q.as_ref();
    let (g, y) = (number(g)?, number(y)?);
    if !inside(&r) || !inside(&s) || g >= *p.as_ref() || y >= *p.as_ref() {
        return Some(false);
    }
    let w: BoxedUint = Option::from(s.invert_odd_mod_vartime(&q))?;
    let modulus = q.as_nz_ref();
    let u1 = number(digest)?.rem_vartime(modulus).mul_mod(&w, modulus);
    let u2 = r.mul_mod(&w, modulus);
    let params = BoxedMontyParams::new_vartime(p);
    let bits = modulus.bit_width_vartime();
    let power = |base, exponent| BoxedMontyForm::new(base, &params).pow_bounded_exp(exponent, bits);
    let v = (power(g, &u1) * power(y, &u2)).retrieve();
    Some(v.rem_vartime(modulus) == r)
}

#[cfg(test)]
mod tests {
    use crate::server::info;
    use crate::x509::Certificate;

    #[test]
    fn signatures_of_openssl() {
        for pem in [
            &include_bytes!("testdata/dsa1024sha1.pem")[..],
            include_bytes!("testdata/dsa2048sha224.pem"),
            include_bytes!("testdata/dsa2048sha256.pem"),
        ] {
            let mut reader = crate::pem::Reader::new(pem);
            let mut next = || {
                let block = reader.next_block().expect("block");
                let certificate = Certificate::parse(&block.data).expect("certificate");
                info(certificate).expect("info")
            };
            let (ca, leaf) = (next(), next());
            let holds = |body: &[u8], signature: &[u8]| {
                super::signed(
                    &leaf.signature.algorithm,
                    &ca.key_algorithm,
                    &ca.certificate.public_key.key,
                    body,
                    signature,
                )
            };
            assert!(holds(&leaf.signature.body, &leaf.signature.bytes));
            let mut other = leaf.signature.body.clone();
            other[20] ^= 1;
            assert!(!holds(&other, &leaf.signature.bytes));
            let mut other = leaf.signature.bytes.clone();
            *other.last_mut().expect("signature") ^= 1;
            assert!(!holds(&leaf.signature.body, &other));
        }
    }
}
