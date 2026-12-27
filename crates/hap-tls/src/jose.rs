//! The public key operations of signed and encrypted tokens, with the keys and
//! the answers OpenSSL would have, and the keys the converters find by the
//! name of a certificate.
//! C: jwt.c: the certificate tree, and the EVP calls of jwt.c and jwe.c

mod binary;
mod curve;
mod private;
mod sign;
mod tree;
mod verify;

pub use binary::on_binary_curve;
pub use curve::Named;
pub use private::{DecryptKey, RsaNumbers, RsaPadding};
pub use sign::{SigningKey, certificate_request, hmac};
pub use tree::{Jwt, JwtTree, KeyError};
pub use verify::{Hash, Scheme, VerifyKey};

/// The curves over prime fields, which are all an elliptic curve key can have
/// here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256,
    BrainpoolP384,
    /// One no curve crate has, computed with from its numbers.
    Other(&'static Named),
}

impl EcCurve {
    /// By one of the names OpenSSL has for it (`curves2nid`).
    pub fn by_name(name: &[u8]) -> Option<Self> {
        Named::by_name(name).map(Self::of)
    }

    /// Whether a private key on this curve can be used here.
    pub fn private_supported(self) -> bool {
        !matches!(self, Self::Other(_))
    }

    pub(crate) fn of(named: &'static Named) -> Self {
        match named.name() {
            Some("prime256v1") => Self::P256,
            Some("secp384r1") => Self::P384,
            Some("secp521r1") => Self::P521,
            Some("secp256k1") => Self::Secp256k1,
            Some("brainpoolP256r1") => Self::BrainpoolP256,
            Some("brainpoolP384r1") => Self::BrainpoolP384,
            _ => Self::Other(named),
        }
    }

    fn params(self) -> Option<curve::Params> {
        let name: &[u8] = match self {
            Self::P256 => b"prime256v1",
            Self::P384 => b"secp384r1",
            Self::P521 => b"secp521r1",
            Self::Secp256k1 => b"secp256k1",
            Self::BrainpoolP256 => b"brainpoolP256r1",
            Self::BrainpoolP384 => b"brainpoolP384r1",
            Self::Other(named) => return Some(named.params()),
        };
        Some(Named::by_name(name)?.params())
    }

    /// The bytes of a coordinate or a scalar of those of the curve crates.
    fn size(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 | Self::BrainpoolP256 => 32,
            Self::P384 | Self::BrainpoolP384 => 48,
            Self::P521 => 66,
            Self::Other(named) => named.params().scalar_size(),
        }
    }

    /// The uncompressed point of the coordinates, which OpenSSL takes modulo
    /// the prime, if it is on the curve.
    pub fn point(self, x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
        let params = self.params()?;
        let (x, y) = params.point(x, y)?;
        params.encode(&x, &y)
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
