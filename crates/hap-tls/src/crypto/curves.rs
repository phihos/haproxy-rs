//! Key exchange on secp256k1 and the brainpool curves of 256 and 384 bits,
//! from the RustCrypto curves. The brainpool curves have a number for TLS 1.2
//! and another for 1.3; secp256k1 is of TLS 1.2 alone.
//! C (OpenSSL 3.5): providers/common/capabilities.c

use std::fmt;
use std::marker::PhantomData;

use bp256::BrainpoolP256r1;
use bp384::BrainpoolP384r1;
use k256::Secp256k1;
use k256::elliptic_curve::ecdh::EphemeralSecret;
use k256::elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use k256::elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, Generate, PublicKey};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

struct Group<C> {
    number: u16,
    version: ProtocolVersion,
    curve: PhantomData<fn() -> C>,
}

impl<C> Group<C> {
    const fn new(number: u16, version: ProtocolVersion) -> Self {
        Group {
            number,
            version,
            curve: PhantomData,
        }
    }
}

impl<C> fmt::Debug for Group<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Group({})", self.number)
    }
}

struct Exchange<C: CurveArithmetic> {
    name: NamedGroup,
    secret: EphemeralSecret<C>,
    public: Vec<u8>,
}

impl<C> SupportedKxGroup for Group<C>
where
    C: CurveArithmetic + Send + Sync + 'static,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    EphemeralSecret<C>: Send + Sync,
{
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret =
            EphemeralSecret::<C>::try_generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        // Uncompressed, as OpenSSL sends it.
        let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        Ok(Box::new(Exchange {
            name: self.name(),
            secret,
            public,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.number)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == self.version
    }
}

impl<C> ActiveKeyExchange for Exchange<C>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    EphemeralSecret<C>: Send + Sync,
{
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // Only the uncompressed form is taken.
        let invalid = || Error::from(PeerMisbehaved::InvalidKeyShare);
        if peer.first() != Some(&4) {
            return Err(invalid());
        }
        let peer = PublicKey::<C>::from_sec1_bytes(peer).map_err(|_| invalid())?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

const OLD: ProtocolVersion = ProtocolVersion::TLSv1_2;
const NEW: ProtocolVersion = ProtocolVersion::TLSv1_3;

pub(super) static GROUPS: [&dyn SupportedKxGroup; 5] = [
    &Group::<Secp256k1>::new(22, OLD),
    &Group::<BrainpoolP256r1>::new(26, OLD),
    &Group::<BrainpoolP384r1>::new(27, OLD),
    &Group::<BrainpoolP256r1>::new(31, NEW),
    &Group::<BrainpoolP384r1>::new(32, NEW),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_sides_share_a_secret() {
        for group in GROUPS {
            let one = group.start().expect("start");
            let other = group.start().expect("start");
            let (a, b) = (one.pub_key().to_vec(), other.pub_key().to_vec());
            assert_eq!(a.first(), Some(&4));
            let shared = one.complete(&b).expect("shared");
            let same = other.complete(&a).expect("shared");
            assert_eq!(shared.secret_bytes(), same.secret_bytes());
            assert!(group.start().expect("start").complete(&a[1..]).is_err());
        }
    }
}
