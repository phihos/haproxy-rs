//! Finite-field Diffie-Hellman: the DHE suites of TLS 1.2 with the parameters
//! of a certificate's context, and the groups of RFC 7919.
//! C: ssl_sock.c: ssl_sock_load_dh_params(), ssl_get_tmp_dh();
//! OpenSSL: statem_srvr.c, dh_key.c

use std::fmt;
use std::sync::{LazyLock, Mutex, PoisonError};

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::{FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192, FfdheGroup};
use rustls::{
    CipherSuite, CipherSuiteCommon, Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    SupportedCipherSuite, Tls12CipherSuite, crypto::KeyExchangeAlgorithm,
};
use zeroize::{Zeroize, Zeroizing};

use crate::algorithms::{DhParameters, dh_decode};
use crate::store::CertificateData;
use crate::store::security::{LEVELS, factoring_strength};
use crate::x509::{Algorithm, PublicKey};

/// `DH_MAX_MODULUS_BITS`
const MAX_BITS: u32 = 10_000;

/// The prime of `ssl_get_dh_1024()`, whose generator is 2.
const PRIME_1024: &str = "\
    faf92a222aa77fe1674e53f75613c3b1e3296b66316a7fb3c2686bcb1d57391d\
    1fff1cc9a6a49882315d25ff8ae0739681c88379c15a04f8370da83dae74bcdb\
    b6a475d9718aa0179e2dc8a8df2c5f8295f8929ba7335f8971c82d6b1886c494\
    22a5528df6f6d237920fa5ccdb7b1d3da131b7808f0b675e36a5600cf195338b";

/// The groups that have a number (RFC 7919).
const NAMED: [(NamedGroup, FfdheGroup<'static>); 5] = [
    (NamedGroup::FFDHE2048, FFDHE2048),
    (NamedGroup::FFDHE3072, FFDHE3072),
    (NamedGroup::FFDHE4096, FFDHE4096),
    (NamedGroup::FFDHE6144, FFDHE6144),
    (NamedGroup::FFDHE8192, FFDHE8192),
];

/// Parameters ready for use. There is one of each set for as long as the
/// process runs: rustls wants its groups to live so long.
pub struct Dh {
    p: &'static [u8],
    g: &'static [u8],
    /// None where no key can be made with the parameters: an even or a tiny
    /// prime, or a generator not below it.
    montgomery: Option<BoxedMontyParams>,
    /// As the parameters have it.
    length: u32,
    exponent_bits: u32,
    strength: u32,
}

impl fmt::Debug for Dh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Dh({} bits)", bits(self.p))
    }
}

fn bits(number: &[u8]) -> u32 {
    number.first().map_or(0, |&top| {
        u32::try_from(number.len()).map_or(u32::MAX, |n| n.saturating_mul(8)) - top.leading_zeros()
    })
}

/// `BN_security_bits()` of a prime of that many bits, with no order known.
fn prime_strength(bits: u32) -> u32 {
    match bits {
        15360.. => 256,
        7680.. => 192,
        3072.. => 128,
        2048.. => 112,
        1024.. => 80,
        _ => 0,
    }
}

/// What a level asks of parameters. Level 0 asks for 80 bits all the same.
fn wanted(level: u8) -> u32 {
    LEVELS[usize::from(level.min(5))].max(80)
}

fn number(bytes: &[u8], precision: u32) -> Option<BoxedUint> {
    BoxedUint::from_be_slice(bytes, precision).ok()
}

/// `number` at the length of `len` bytes.
fn padded(number: &BoxedUint, len: usize) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let mut out = vec![0; len.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes[bytes.len().saturating_sub(len)..]);
    out
}

impl Dh {
    fn new(parameters: &DhParameters) -> Dh {
        let p: &'static [u8] = parameters.p.clone().leak();
        let g: &'static [u8] = parameters.g.clone().leak();
        let size = bits(p);
        let precision = size.next_multiple_of(8);
        let montgomery = (5..=MAX_BITS)
            .contains(&size)
            .then(|| number(p, precision))
            .flatten()
            .and_then(|p| Option::<Odd<BoxedUint>>::from(p.to_odd()))
            .filter(|_| (bits(g), g) < (size, p) && g != [0] && !g.is_empty())
            .map(BoxedMontyParams::new);
        let known = g == [2] && NAMED.iter().any(|(_, group)| group.p == p);
        let exponent_bits = if known {
            2 * factoring_strength(size)
        } else if (1..size).contains(&parameters.length) {
            parameters.length
        } else {
            size.saturating_sub(1)
        };
        Dh {
            p,
            g,
            montgomery,
            length: parameters.length,
            exponent_bits,
            strength: prime_strength(size),
        }
    }

    fn of(parameters: &DhParameters) -> &'static Dh {
        static MADE: Mutex<Vec<&'static Dh>> = Mutex::new(Vec::new());
        let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
        let same =
            |d: &&&Dh| d.p == parameters.p && d.g == parameters.g && d.length == parameters.length;
        if let Some(found) = made.iter().find(same) {
            return found;
        }
        let new: &'static Dh = Box::leak(Box::new(Dh::new(parameters)));
        made.push(new);
        new
    }

    /// Whether a context of that level may use the parameters.
    pub(crate) fn allowed(&self, level: u8) -> bool {
        self.strength >= wanted(level)
    }

    /// A private value and what the other side is sent of it.
    fn generate(&self) -> Result<(Zeroizing<BoxedUint>, Vec<u8>), Error> {
        let montgomery = self
            .montgomery
            .as_ref()
            .ok_or_else(|| Error::General("unusable DH parameters".into()))?;
        let precision = bits(self.p).next_multiple_of(8);
        let exponent = self.exponent_bits.max(1);
        let mut random = Zeroizing::new(vec![0; exponent.div_ceil(8) as usize]);
        getrandom::fill(&mut random).map_err(|_| Error::FailedToGetRandomBytes)?;
        // Exactly that many bits.
        let top = (exponent - 1) % 8;
        if let Some(first) = random.first_mut() {
            *first &= 0xff >> (7 - top);
            *first |= 1 << top;
        }
        let private = Zeroizing::new(
            number(&random, precision).ok_or_else(|| Error::General("DH exponent".into()))?,
        );
        let base = number(self.g, precision).ok_or_else(|| Error::General("DH base".into()))?;
        let public = BoxedMontyForm::new(base, montgomery)
            .pow_bounded_exp(&private, exponent)
            .retrieve();
        Ok((private, padded(&public, self.p.len())))
    }

    /// What two sides share. The other's value must be above 1 and below the
    /// prime less one (`ossl_ffc_validate_public_key_partial()`).
    fn agree(&self, private: &BoxedUint, peer: &[u8]) -> Option<Vec<u8>> {
        let montgomery = self.montgomery.as_ref()?;
        let precision = bits(self.p).next_multiple_of(8);
        let start = peer.iter().position(|&b| b != 0)?;
        let peer = &peer[start..];
        let one = number(&[1], precision)?;
        let last = number(self.p, precision)?.wrapping_sub(&one);
        let peer = number(peer, precision)?;
        if peer <= one || peer >= last {
            return None;
        }
        let shared = BoxedMontyForm::new(peer, montgomery)
            .pow_bounded_exp(private, self.exponent_bits.max(1))
            .retrieve();
        let out = padded(&shared, self.p.len());
        Some(out)
    }
}

/// One set of parameters as a group of rustls, under one number and for one
/// version, or for none: a client accepts such a group from a server without
/// naming it.
#[derive(Debug)]
struct Group {
    name: NamedGroup,
    dh: &'static Dh,
    version: Option<ProtocolVersion>,
}

struct Exchange {
    name: NamedGroup,
    dh: &'static Dh,
    private: Zeroizing<BoxedUint>,
    public: Vec<u8>,
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (private, public) = self.dh.generate()?;
        Ok(Box::new(Exchange {
            name: self.name,
            dh: self.dh,
            private,
            public,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FfdheGroup {
            p: self.dh.p,
            g: self.dh.g,
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.version == Some(version)
    }
}

impl ActiveKeyExchange for Exchange {
    fn complete(mut self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let shared = self.dh.agree(&self.private, peer);
        self.private.zeroize();
        shared
            .map(SharedSecret::from)
            .ok_or_else(|| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FfdheGroup {
            p: self.dh.p,
            g: self.dh.g,
        })
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

/// The group of these three, made once. A peer chooses among the 256 numbers
/// of RFC 7919's range at most, for parameters of the configuration.
fn interned(dh: &'static Dh, name: NamedGroup, version: Option<ProtocolVersion>) -> &'static Group {
    static MADE: Mutex<Vec<&'static Group>> = Mutex::new(Vec::new());
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    let same = |g: &&&Group| std::ptr::eq(g.dh, dh) && g.name == name && g.version == version;
    if let Some(found) = made.iter().find(same) {
        return found;
    }
    let new: &'static Group = Box::leak(Box::new(Group { name, dh, version }));
    made.push(new);
    new
}

static KNOWN: LazyLock<[(NamedGroup, &'static Dh); 5]> = LazyLock::new(|| {
    NAMED.map(|(name, group)| {
        let parameters = DhParameters {
            p: group.p.to_vec(),
            g: group.g.to_vec(),
            length: 0,
        };
        (name, Dh::of(&parameters))
    })
});

/// The groups of RFC 7919 as TLS 1.3 negotiates them.
pub(crate) fn named() -> impl Iterator<Item = &'static dyn SupportedKxGroup> {
    // Made once: a provider is put together for each connection.
    static NEGOTIATED: LazyLock<[&Group; 5]> = LazyLock::new(|| {
        KNOWN.map(|(name, dh)| interned(dh, name, Some(ProtocolVersion::TLSv1_3)))
    });
    NEGOTIATED.iter().map(|&g| g as &dyn SupportedKxGroup)
}

/// The groups of RFC 7919 which a client of TLS 1.2 takes from a server.
/// Other parameters rustls does not let it take.
pub(crate) fn accepted(level: u8) -> impl Iterator<Item = &'static dyn SupportedKxGroup> {
    KNOWN
        .iter()
        .filter(move |(_, dh)| dh.allowed(level))
        .map(|&(name, dh)| interned(dh, name, None) as &dyn SupportedKxGroup)
}

/// The group a server of TLS 1.2 is to use. OpenSSL pays no heed to the groups
/// a client names; rustls wants the parameters under one of them, if the
/// client names any.
pub(crate) fn served(dh: &'static Dh, offered: &[NamedGroup]) -> &'static dyn SupportedKxGroup {
    let name = offered
        .iter()
        .copied()
        .find(|&g| g.key_exchange_algorithm() == KeyExchangeAlgorithm::DHE)
        .unwrap_or(NamedGroup::FFDHE2048);
    interned(dh, name, Some(ProtocolVersion::TLSv1_2))
}

/// Drops the suites whose kind of key exchange no group of `provider` is of,
/// which rustls refuses a configuration for.
pub(crate) fn retain_usable(provider: &mut CryptoProvider) {
    let has = |wanted| {
        provider
            .kx_groups
            .iter()
            .any(|g| g.name().key_exchange_algorithm() == wanted)
    };
    let (elliptic, finite) = (
        has(KeyExchangeAlgorithm::ECDHE),
        has(KeyExchangeAlgorithm::DHE),
    );
    provider.cipher_suites.retain(|suite| match suite {
        SupportedCipherSuite::Tls12(of) if of.kx == KeyExchangeAlgorithm::DHE => finite,
        SupportedCipherSuite::Tls12(_) => elliptic,
        // TLS 1.3 takes either.
        _ => true,
    });
}

/// The parameters of a certificate's context, `ssl_sock_load_dh_params()`:
/// those of its file, else those of `ssl-dh-param-file`, else ones for
/// `tune.ssl.default-dh-param`. The error is a warning, after which there are
/// none.
pub fn for_certificate(
    data: &CertificateData,
    path: &[u8],
    global: Option<&DhParameters>,
    default_size: u32,
    level: u8,
) -> Result<Option<&'static Dh>, Vec<u8>> {
    let refused = |before: &str, after: &str| {
        [
            b"unable to " as &[u8],
            before.as_bytes(),
            b" '",
            path,
            b"'",
            after.as_bytes(),
            b", DH ciphers won't be available.\n",
        ]
        .concat()
    };
    let usable = |dh: &'static Dh| dh.allowed(level).then_some(dh);
    if let Some(found) = data.dh_parameters.as_deref().and_then(dh_decode) {
        return usable(Dh::of(&found))
            .map(Some)
            .ok_or_else(|| refused("load the DH parameter specified in", ""));
    }
    if let Some(found) = global {
        return usable(Dh::of(found))
            .map(Some)
            .ok_or_else(|| refused("use the global DH parameter for certificate", ""));
    }
    if default_size == 0 {
        return Ok(None);
    }
    let of_1024 = || {
        Dh::of(&DhParameters {
            p: hex(PRIME_1024),
            g: vec![2],
            length: 0,
        })
    };
    if default_size <= 1024 {
        return usable(of_1024())
            .map(Some)
            .ok_or_else(|| refused("load default 1024 bits DH parameter for certificate", ".\n"));
    }
    let key = &data.certificate.public_key;
    let size = match key.algorithm {
        Algorithm::Rsa | Algorithm::Dsa => key.bits,
        Algorithm::Ec(_) => default_size,
        _ => 0,
    };
    let dh = match size.min(default_size) {
        4096.. => KNOWN[2].1,
        2048.. => KNOWN[0].1,
        _ => of_1024(),
    };
    Ok(usable(dh))
}

/// The parameters OpenSSL is given for a certificate made with this key,
/// `ssl_get_tmp_dh()`: 1024 bits where `tune.ssl.default-dh-param` says
/// nothing larger.
pub(crate) fn for_generated(key: &PublicKey, default_size: u32) -> &'static Dh {
    let size = match key.algorithm {
        Algorithm::Rsa | Algorithm::Dsa => key.bits,
        Algorithm::Ec(_) => default_size,
        _ => 0,
    };
    match size.min(default_size) {
        4096.. => KNOWN[2].1,
        2048.. => KNOWN[0].1,
        _ => Dh::of(&DhParameters {
            p: hex(PRIME_1024),
            g: vec![2],
            length: 0,
        }),
    }
}

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            pair.iter().fold(0, |byte, &digit| {
                byte << 4 | (digit as char).to_digit(16).unwrap_or(0) as u8
            })
        })
        .collect()
}

/// The DHE suites with AES-GCM and ChaCha20-Poly1305, made of the ECDHE ones:
/// they differ in the key exchange alone.
pub(crate) fn suites(known: &[SupportedCipherSuite]) -> Vec<SupportedCipherSuite> {
    const FROM: [(CipherSuite, CipherSuite); 3] = [
        (
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        ),
        (
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        ),
        (
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ),
    ];
    FROM.iter()
        .filter_map(|&(ecdhe, dhe)| {
            let SupportedCipherSuite::Tls12(of) = known.iter().find(|s| s.suite() == ecdhe)? else {
                return None;
            };
            // Called once: the provider is kept.
            let suite: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
                common: CipherSuiteCommon {
                    suite: dhe,
                    hash_provider: of.common.hash_provider,
                    confidentiality_limit: of.common.confidentiality_limit,
                },
                prf_provider: of.prf_provider,
                kx: KeyExchangeAlgorithm::DHE,
                sign: of.sign,
                aead_alg: of.aead_alg,
            }));
            Some(SupportedCipherSuite::Tls12(suite))
        })
        .collect()
}

#[cfg(test)]
mod tests;
