//! The public key operations of signed and encrypted tokens, with the keys and
//! the answers OpenSSL would have, and the keys the converters find by the
//! name of a certificate.
//! C: jwt.c: the certificate tree, and the EVP calls of jwt.c and jwe.c

mod private;
mod tree;
mod verify;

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
