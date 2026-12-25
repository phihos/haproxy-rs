//! The public key operations of signed and encrypted tokens, with the keys and
//! the answers OpenSSL would have, and the keys the converters find by the
//! name of a certificate.
//! C: jwt.c: the certificate tree, and the EVP calls of jwt.c and jwe.c

mod private;
mod tree;
mod verify;

use crypto_bigint::{BoxedUint, NonZero};

pub use private::{DecryptKey, RsaNumbers, RsaPadding};
pub use tree::{Jwt, JwtTree, KeyError};
pub use verify::{Hash, Scheme, VerifyKey};

/// The curves of elliptic curve keys that can be used here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
    Secp256k1,
}

impl EcCurve {
    /// The bytes of a coordinate or a scalar.
    pub fn size(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// By one of the names OpenSSL has for it (`curves2nid`).
    pub fn by_name(name: &[u8]) -> Option<Self> {
        match name {
            // Not `secp256r1`, which the key cannot be built with.
            b"P-256" | b"prime256v1" => Some(Self::P256),
            b"P-384" | b"secp384r1" => Some(Self::P384),
            b"P-521" | b"secp521r1" => Some(Self::P521),
            b"secp256k1" => Some(Self::Secp256k1),
            _ => None,
        }
    }

    /// The prime of the field.
    fn prime(self) -> Vec<u8> {
        let mut prime = vec![0xff; self.size()];
        match self {
            Self::P256 => {
                prime[4..20].fill(0);
                prime[7] = 1;
            }
            Self::P384 => {
                prime[31] = 0xfe;
                prime[36..44].fill(0);
            }
            Self::P521 => prime[0] = 1,
            Self::Secp256k1 => {
                prime[27] = 0xfe;
                prime[30] = 0xfc;
                prime[31] = 0x2f;
            }
        }
        prime
    }

    /// The uncompressed point of the coordinates, which OpenSSL takes modulo
    /// the prime, if it is on the curve.
    pub fn point(self, x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
        let prime = BoxedUint::from_be_slice_vartime(&self.prime());
        let modulus = Option::<NonZero<BoxedUint>>::from(NonZero::new(prime))?;
        let mut point = vec![4];
        for coordinate in [x, y] {
            let reduced = BoxedUint::from_be_slice_vartime(coordinate).rem_vartime(&modulus);
            point.extend(fixed(&reduced.to_be_bytes(), self.size())?);
        }
        private::on_curve(self, &point).then_some(point)
    }

    pub(crate) fn of(curve: crate::x509::Curve) -> Option<Self> {
        use crate::x509::Curve as C;
        match curve {
            C::P256 => Some(Self::P256),
            C::P384 => Some(Self::P384),
            C::P521 => Some(Self::P521),
            C::Secp256k1 => Some(Self::Secp256k1),
            C::P224 | C::Other => None,
        }
    }
}

/// `number` without leading zeros, in `size` bytes, if it fits.
fn fixed(number: &[u8], size: usize) -> Option<Vec<u8>> {
    let start = number.iter().position(|&b| b != 0).unwrap_or(number.len());
    let number = &number[start..];
    let fill = size.checked_sub(number.len())?;
    let mut out = vec![0; fill];
    out.extend_from_slice(number);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primes() {
        for (curve, prime) in [
            (
                EcCurve::P256,
                "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            ),
            (
                EcCurve::P384,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            ),
            (
                EcCurve::Secp256k1,
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            ),
        ] {
            let text: String = curve.prime().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(text, prime);
        }
    }
}
