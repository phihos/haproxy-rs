//! ML-KEM alone and its hybrids with P-256 and P-384, for TLS 1.3 and QUIC.
//! The one of 768 bits is graviola's, as in the X25519MLKEM768 of
//! rustls-graviola; those of 512 and 1024 bits are of the `ml-kem` crate. The
//! elliptic curve half of a hybrid comes first, in shares and in secrets.
//! C (OpenSSL 3.5): providers/common/capabilities.c,
//! providers/implementations/kem/mlx_kem.c

use graviola::key_agreement::mlkem768;
use ml_kem::kem::{Decapsulate, Encapsulate, FromSeed, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem1024};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug)]
enum Set {
    K512,
    K768,
    K1024,
}

/// The private half of one exchange.
enum Private {
    K512(Box<DecapsulationKey<MlKem512>>),
    K768(Box<mlkem768::DecapKey>),
    K1024(Box<DecapsulationKey<MlKem1024>>),
}

fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn no_random<E>(_: E) -> Error {
    Error::FailedToGetRandomBytes
}

impl Set {
    /// A private key, and the public one as it is sent.
    fn generate(self) -> Result<(Private, Vec<u8>), Error> {
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(no_random)?;
        Ok(match self {
            Set::K512 => {
                let (private, public) = MlKem512::from_seed(&seed);
                let public = public.to_bytes().as_slice().to_vec();
                (Private::K512(Box::new(private)), public)
            }
            Set::K768 => {
                let private = mlkem768::DecapKey::generate().map_err(no_random)?;
                let public = private.encapsulation_key().as_bytes().to_vec();
                (Private::K768(Box::new(private)), public)
            }
            Set::K1024 => {
                let (private, public) = MlKem1024::from_seed(&seed);
                let public = public.to_bytes().as_slice().to_vec();
                (Private::K1024(Box::new(private)), public)
            }
        })
    }

    /// The answer to a peer's public key: the ciphertext and the secret.
    /// A key of the wrong length or with a value not below the modulus is
    /// refused.
    fn encapsulate(self, public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        macro_rules! of {
            ($set:ty) => {{
                let public = public.try_into().map_err(|_| invalid())?;
                let public = EncapsulationKey::<$set>::new(&public).map_err(|_| invalid())?;
                let (ciphertext, secret) = public.encapsulate();
                let secret = Zeroizing::new(secret);
                (
                    ciphertext.as_slice().to_vec(),
                    Zeroizing::new(secret.as_slice().to_vec()),
                )
            }};
        }
        Ok(match self {
            Set::K512 => of!(MlKem512),
            Set::K768 => {
                let public = public.try_into().map_err(|_| invalid())?;
                let public = mlkem768::EncapKey::from_bytes(public).map_err(|_| invalid())?;
                let (secret, ciphertext) = public.encaps().map_err(no_random)?;
                (
                    ciphertext.as_ref().to_vec(),
                    Zeroizing::new(secret.as_ref().to_vec()),
                )
            }
            Set::K1024 => of!(MlKem1024),
        })
    }

    /// The size of a public key.
    fn public_len(self) -> usize {
        match self {
            Set::K512 => 800,
            Set::K768 => 1184,
            Set::K1024 => 1568,
        }
    }
}

impl Private {
    /// What a ciphertext of the right length holds; one that was not made for
    /// this key gives a secret nobody else has.
    fn decapsulate(self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(match self {
            Private::K512(key) => {
                let secret = key.decapsulate_slice(ciphertext).map_err(|_| invalid())?;
                Zeroizing::new(Zeroizing::new(secret).as_slice().to_vec())
            }
            Private::K768(key) => {
                let ciphertext: [u8; 1088] = ciphertext.try_into().map_err(|_| invalid())?;
                let secret = key.decaps(&mlkem768::Ciphertext::from(ciphertext));
                Zeroizing::new(secret.as_ref().to_vec())
            }
            Private::K1024(key) => {
                let secret = key.decapsulate_slice(ciphertext).map_err(|_| invalid())?;
                Zeroizing::new(Zeroizing::new(secret).as_slice().to_vec())
            }
        })
    }
}

/// ML-KEM, after the exchange on an elliptic curve if there is one.
#[derive(Debug)]
struct Group {
    number: u16,
    /// The curve and the size of what it sends.
    curve: Option<(&'static dyn SupportedKxGroup, usize)>,
    set: Set,
}

struct Exchange {
    number: u16,
    curve: Option<(Box<dyn ActiveKeyExchange>, usize)>,
    private: Private,
    public: Vec<u8>,
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let curve = match self.curve {
            Some((group, length)) => Some((group.start()?, length)),
            None => None,
        };
        let (private, own) = self.set.generate()?;
        let mut public = curve
            .as_ref()
            .map_or_else(Vec::new, |(c, _)| c.pub_key().to_vec());
        public.extend_from_slice(&own);
        Ok(Box::new(Exchange {
            number: self.number,
            curve,
            private,
            public,
        }))
    }

    fn start_and_complete(&self, share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let length = self.curve.map_or(0, |(_, length)| length);
        if share.len() != length + self.set.public_len() {
            return Err(invalid());
        }
        let (of_curve, of_kem) = share.split_at(length);
        let (mut public, mut secret) = match self.curve {
            Some((group, _)) => {
                let done = group.start_and_complete(of_curve)?;
                let secret = Zeroizing::new(done.secret.secret_bytes().to_vec());
                (done.pub_key, secret)
            }
            None => (Vec::new(), Zeroizing::new(Vec::new())),
        };
        let (ciphertext, own) = self.set.encapsulate(of_kem)?;
        public.extend_from_slice(&ciphertext);
        secret = Zeroizing::new([secret.as_slice(), own.as_slice()].concat());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: public,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.number)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (mut secret, rest) = match self.curve {
            Some((curve, length)) => {
                let (of_curve, rest) = peer.split_at_checked(length).ok_or_else(invalid)?;
                let done = curve.complete(of_curve)?;
                (Zeroizing::new(done.secret_bytes().to_vec()), rest)
            }
            None => (Zeroizing::new(Vec::new()), peer),
        };
        let own = self.private.decapsulate(rest)?;
        secret = Zeroizing::new([secret.as_slice(), own.as_slice()].concat());
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.number)
    }
}

const fn alone(number: u16, set: Set) -> Group {
    Group {
        number,
        curve: None,
        set,
    }
}

static MLKEM512: Group = alone(0x0200, Set::K512);
static MLKEM768: Group = alone(0x0201, Set::K768);
static MLKEM1024: Group = alone(0x0202, Set::K1024);
static SECP256R1MLKEM768: Group = Group {
    number: 0x11eb,
    curve: Some((&rustls_graviola::kx::P256, 65)),
    set: Set::K768,
};
static SECP384R1MLKEM1024: Group = Group {
    number: 0x11ed,
    curve: Some((&rustls_graviola::kx::P384, 97)),
    set: Set::K1024,
};

pub(super) static GROUPS: [&dyn SupportedKxGroup; 5] = [
    &MLKEM512,
    &MLKEM768,
    &MLKEM1024,
    &SECP256R1MLKEM768,
    &SECP384R1MLKEM1024,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The number, the sizes of the two shares and of the secret.
    const SIZES: [(u16, usize, usize, usize); 5] = [
        (0x0200, 800, 768, 32),
        (0x0201, 1184, 1088, 32),
        (0x0202, 1568, 1568, 32),
        (0x11eb, 65 + 1184, 65 + 1088, 32 + 32),
        (0x11ed, 97 + 1568, 97 + 1568, 48 + 32),
    ];

    #[test]
    fn two_sides_share_a_secret() {
        for (group, (number, client, server, length)) in GROUPS.into_iter().zip(SIZES) {
            assert_eq!(u16::from(group.name()), number);
            let one = group.start().expect("start");
            assert_eq!(one.pub_key().len(), client);
            let done = group.start_and_complete(one.pub_key()).expect("answer");
            assert_eq!(done.pub_key.len(), server);
            let shared = one.complete(&done.pub_key).expect("shared");
            assert_eq!(shared.secret_bytes().len(), length);
            assert_eq!(shared.secret_bytes(), done.secret.secret_bytes());
        }
    }

    #[test]
    fn what_a_peer_may_get_wrong() {
        for group in GROUPS {
            let share = group.start().expect("start").pub_key().to_vec();
            assert!(group.start_and_complete(&share[1..]).is_err());
            assert!(
                group
                    .start_and_complete(&[&share[..], &[0]].concat())
                    .is_err()
            );
            // A coefficient of the key which is not below the modulus.
            let mut bad = share.clone();
            let at = bad.len() - 32 - 384;
            bad[at..at + 3].fill(0xff);
            assert!(group.start_and_complete(&bad).is_err());
            let answer = group.start_and_complete(&share).expect("answer").pub_key;
            let one = group.start().expect("start");
            assert!(one.complete(&answer[1..]).is_err());
        }
    }
}
