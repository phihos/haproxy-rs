//! `generate-certificates`: a certificate for a server name no certificate of
//! the line has, signed with the CA of `ca-sign-file` and with the key of the
//! line's default certificate. C: ssl_gencert.c

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use graviola::hashing::Sha256;
use graviola::signing::{ecdsa, rsa};
use rustls::SignatureScheme;
use rustls::pki_types::PrivateKeyDer;
use sha1::{Digest, Sha1};

use crate::crypto::{dhe, ecdsa as ecdsa_of};
use crate::store::{CertificateData, tlv, utc_time};
use crate::x509::der::{Der, DerError};
use crate::x509::{Algorithm, Certificate, Curve};

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;

/// What the start of the process gives the serial numbers: C's millisecond
/// ticks, which begin shortly before they wrap.
const FIRST_SERIAL: u32 = 0_u32.wrapping_sub(20_000);

enum Signer {
    Rsa(Box<rsa::SigningKey>),
    P256(ecdsa::SigningKey<ecdsa::P256>),
    P384(ecdsa::SigningKey<ecdsa::P384>),
    /// One on another curve, which the handshakes' own signer signs with.
    Ec(Box<dyn rustls::sign::Signer>),
    /// A kind of key OpenSSL has no default digest for: nothing is signed.
    Without,
}

impl Signer {
    fn new(data: &CertificateData) -> Option<Signer> {
        let key = data.key.der()?;
        Some(match data.key.algorithm {
            Algorithm::Ed25519 | Algorithm::MlDsa(_) => Signer::Without,
            Algorithm::Rsa => Signer::Rsa(Box::new(match &key {
                PrivateKeyDer::Pkcs8(der) => {
                    rsa::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()).ok()?
                }
                PrivateKeyDer::Pkcs1(der) => {
                    rsa::SigningKey::from_pkcs1_der(der.secret_pkcs1_der()).ok()?
                }
                _ => return None,
            })),
            Algorithm::Ec(Curve::P256) => Signer::P256(match &key {
                PrivateKeyDer::Pkcs8(der) => {
                    ecdsa::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()).ok()?
                }
                PrivateKeyDer::Sec1(der) => {
                    ecdsa::SigningKey::from_sec1_der(der.secret_sec1_der()).ok()?
                }
                _ => return None,
            }),
            Algorithm::Ec(Curve::P384) => Signer::P384(match &key {
                PrivateKeyDer::Pkcs8(der) => {
                    ecdsa::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()).ok()?
                }
                PrivateKeyDer::Sec1(der) => {
                    ecdsa::SigningKey::from_sec1_der(der.secret_sec1_der()).ok()?
                }
                _ => return None,
            }),
            Algorithm::Ec(curve) => Signer::Ec(
                ecdsa_of::signing_key(&data.key, curve, false)?
                    .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])?,
            ),
            _ => return None,
        })
    }

    /// The `AlgorithmIdentifier` of its signatures.
    fn algorithm(&self) -> Vec<u8> {
        // sha256WithRSAEncryption, and ecdsa-with-SHA256 whatever the curve.
        let content: &[u8] = match self {
            Signer::Rsa(_) => &[
                OID, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
            ],
            _ => &[OID, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        };
        tlv(SEQUENCE, &[content])
    }

    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![0; 1024];
        let length = match self {
            Signer::Rsa(key) => key.sign_pkcs1_sha256(&mut out, message).ok()?.len(),
            Signer::P256(key) => key.sign_asn1::<Sha256>(&[message], &mut out).ok()?.len(),
            Signer::P384(key) => key.sign_asn1::<Sha256>(&[message], &mut out).ok()?.len(),
            Signer::Ec(key) => return key.sign(message).ok(),
            Signer::Without => return None,
        };
        out.truncate(length);
        Some(out)
    }
}

/// The fields of a certificate as they are encoded, which others repeat.
struct Encoded<'a> {
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    public_key: &'a [u8],
}

fn encoded(certificate: &[u8]) -> Result<Encoded<'_>, DerError> {
    let mut tbs = Der::new(certificate).enter(SEQUENCE)?.enter(SEQUENCE)?;
    tbs.optional(0xa0)?;
    let serial = tbs.expect(INTEGER)?.content;
    tbs.expect(SEQUENCE)?;
    let issuer = tbs.field()?.whole;
    tbs.expect(SEQUENCE)?;
    let subject = tbs.field()?.whole;
    let public_key = tbs.field()?.whole;
    Ok(Encoded {
        serial,
        issuer,
        subject,
        public_key,
    })
}

/// The CA of `ca-sign-file`.
pub struct Authority {
    signer: Signer,
    /// Its certificate and chain, which follow a generated certificate.
    chain: Vec<Vec<u8>>,
    subject: Vec<u8>,
    /// The extension which names it to what it signs.
    identifier: Vec<u8>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority").finish_non_exhaustive()
    }
}

impl Authority {
    /// `None` for a key there is no code to sign with.
    pub fn new(data: &CertificateData) -> Option<Authority> {
        let certificate = &data.certificate;
        let fields = encoded(&certificate.der).ok()?;
        let mut identifier = Vec::new();
        if let Some(id) = &certificate.subject_key_id {
            identifier.extend(tlv(0x80, &[id]));
        }
        // `issuer:always`: the CA's own issuer and serial number.
        let directory = tlv(0xa4, &[fields.issuer]);
        identifier.extend(tlv(0xa1, &[&directory]));
        identifier.extend(tlv(0x82, &[fields.serial]));
        Some(Authority {
            signer: Signer::new(data)?,
            chain: std::iter::once(certificate)
                .chain(&data.chain)
                .map(|c| c.der.to_vec())
                .collect(),
            subject: fields.subject.to_vec(),
            identifier: tlv(SEQUENCE, &[&identifier]),
        })
    }

    /// A certificate for `name` with the public key of `base`:
    /// `ssl_sock_do_create_cert()`.
    fn certificate(
        &self,
        name: &[u8],
        base: &Certificate,
        serial: u32,
        now: i64,
    ) -> Option<Certificate> {
        let public_key = encoded(&base.der).ok()?.public_key;
        // The CA's name, with the server name as one more common name if it
        // is not too long for one.
        let mut subject = Der::new(&self.subject).enter(SEQUENCE).ok()?;
        let mut parts = Vec::new();
        while !subject.is_empty() {
            parts.extend_from_slice(subject.any().ok()?.whole);
        }
        if name.len() <= 64 {
            let attribute = tlv(
                SEQUENCE,
                &[&tlv(OID, &[&[0x55, 0x04, 0x03]]), &tlv(0x0c, &[name])],
            );
            parts.extend(tlv(0x31, &[&attribute]));
        }
        let extension =
            |oid: &[u8], value: &[u8]| tlv(SEQUENCE, &[&tlv(OID, &[oid]), &tlv(OCTETS, &[value])]);
        // The bits of the key, without the count of unused ones.
        let mut key = Der::new(public_key).enter(SEQUENCE).ok()?;
        key.expect(SEQUENCE).ok()?;
        let bits = key.expect(0x03).ok()?.content.get(1..)?;
        let extensions = [
            // basicConstraints: CA:FALSE
            extension(&[0x55, 0x1d, 0x13], &tlv(SEQUENCE, &[])),
            // nsComment, with its quotes
            extension(
                &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x0d],
                &tlv(0x16, &[b"\"OpenSSL Generated Certificate\""]),
            ),
            // subjectKeyIdentifier
            extension(&[0x55, 0x1d, 0x0e], &tlv(OCTETS, &[&Sha1::digest(bits)])),
            // authorityKeyIdentifier
            extension(&[0x55, 0x1d, 0x23], &self.identifier),
            // keyUsage: digitalSignature, nonRepudiation, keyEncipherment
            extension(&[0x55, 0x1d, 0x0f], &[0x03, 0x02, 0x05, 0xe0]),
            // subjectAltName
            extension(&[0x55, 0x1d, 0x11], &tlv(SEQUENCE, &[&tlv(0x82, &[name])])),
        ]
        .concat();
        let mut number = serial.to_be_bytes().to_vec();
        while number.len() > 1 && number.first() == Some(&0) {
            number.remove(0);
        }
        if number.first().is_some_and(|&b| b >= 0x80) {
            number.insert(0, 0);
        }
        let algorithm = self.signer.algorithm();
        let validity = tlv(
            SEQUENCE,
            &[&utc_time(now - 86_400), &utc_time(now + 365 * 86_400)],
        );
        let tbs = tlv(
            SEQUENCE,
            &[
                &tlv(0xa0, &[&tlv(INTEGER, &[&[2]])]),
                &tlv(INTEGER, &[&number]),
                &algorithm,
                &self.subject,
                &validity,
                &tlv(SEQUENCE, &[&parts]),
                public_key,
                &tlv(0xa3, &[&tlv(SEQUENCE, &[&extensions])]),
            ],
        );
        let signature = self.signer.sign(&tbs)?;
        let signature = tlv(0x03, &[&[0], &signature]);
        Certificate::parse(&tlv(SEQUENCE, &[&tbs, &algorithm, &signature])).ok()
    }
}

/// A certificate made for a name.
#[derive(Debug)]
pub struct Made {
    pub certificate: Arc<Certificate>,
    /// It and the CA's, as they are sent.
    pub chain: Vec<Vec<u8>>,
}

struct Entry {
    /// The line it is for, whose CA signed it.
    owner: u64,
    /// `None` for a name none could be made for, which takes a place too.
    made: Option<Arc<Made>>,
    used: u64,
}

#[derive(Default)]
struct Kept {
    entries: HashMap<Arc<[u8]>, Entry>,
    /// The names by when they were last asked for.
    order: BTreeMap<u64, Arc<[u8]>>,
    time: u64,
    serial: u32,
}

/// The certificates made last, by name, at most
/// `tune.ssl.ssl-ctx-cache-size` of them for all lines together. An entry
/// leaves it when another takes its place.
pub struct Generated {
    size: usize,
    kept: Mutex<Kept>,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Generated")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Generated {
    pub fn new(size: usize) -> Generated {
        Generated {
            size,
            kept: Mutex::default(),
        }
    }

    /// The certificate for `name`, made anew if there is none; true with it
    /// then.
    fn get(
        &self,
        name: &[u8],
        owner: u64,
        make: impl FnOnce(u32) -> Option<Made>,
    ) -> Option<(Arc<Made>, bool)> {
        // Held while one is made, so that there is one for each name.
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.time += 1;
        let (time, serial) = (kept.time, kept.serial.wrapping_add(1));
        let Kept { entries, order, .. } = &mut *kept;
        if let Some(entry) = entries.get_mut(name) {
            if let Some(name) = order.remove(&entry.used) {
                order.insert(time, name);
            }
            entry.used = time;
            if let Some(made) = entry.made.as_ref().filter(|_| entry.owner == owner) {
                return Some((made.clone(), false));
            }
        }
        let made = make(FIRST_SERIAL.wrapping_add(serial)).map(Arc::new);
        if self.size > 0 {
            let entry = Entry {
                owner,
                made: made.clone(),
                used: time,
            };
            if let Some(known) = entries.get_mut(name) {
                *known = entry;
            } else {
                if entries.len() >= self.size
                    && let Some((_, oldest)) = order.pop_first()
                {
                    entries.remove(&oldest);
                }
                let name: Arc<[u8]> = name.into();
                order.insert(time, name.clone());
                entries.insert(name, entry);
            }
        }
        made.map(|made| {
            kept.serial = serial;
            (made, true)
        })
    }
}

/// What a line with `generate-certificates` makes them with.
#[derive(Clone, Debug)]
pub struct Generator {
    authority: Arc<Authority>,
    cache: Arc<Generated>,
    /// Which line it is, in the cache.
    owner: u64,
    /// `tune.ssl.default-dh-param` and `ssl-security-level`
    default_dh_param: u32,
    level: u8,
}

impl Generator {
    pub fn new(
        authority: Arc<Authority>,
        cache: Arc<Generated>,
        default_dh_param: u32,
        level: u8,
    ) -> Generator {
        static LINES: AtomicU64 = AtomicU64::new(0);
        Generator {
            authority,
            cache,
            owner: LINES.fetch_add(1, Ordering::Relaxed),
            default_dh_param,
            level,
        }
    }

    /// Whether the handshake fails for which a certificate with the key of
    /// `base` is made.
    pub fn fails_when_made(&self, base: &Certificate) -> bool {
        !dhe::for_generated(&base.public_key, self.default_dh_param).allowed(self.level)
    }

    /// The certificate for `name`, in lower case, with the key of `base`, and
    /// whether it was made for this call. `None` for what is no name of a
    /// host: C keeps the characters which would separate several names out of
    /// the certificate.
    pub fn certificate(
        &self,
        name: &[u8],
        base: &Certificate,
        now: i64,
    ) -> Option<(Arc<Made>, bool)> {
        self.cache.get(name, self.owner, |serial| {
            let valid = !name.is_empty()
                && name
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"-.".contains(c));
            if !valid {
                return None;
            }
            let certificate = self.authority.certificate(name, base, serial, now)?;
            let chain = std::iter::once(certificate.der.to_vec())
                .chain(self.authority.chain.iter().cloned())
                .collect();
            Some(Made {
                certificate: Arc::new(certificate),
                chain,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made() -> Made {
        let data = include_bytes!("../store/testdata/leaf.crt");
        let block = crate::pem::Reader::new(data).next_block().expect("block");
        Made {
            certificate: Arc::new(Certificate::parse(&block.data).expect("certificate")),
            chain: Vec::new(),
        }
    }

    #[test]
    fn the_name_asked_for_longest_ago_makes_room() {
        let cache = Generated::new(2);
        let serials = std::cell::RefCell::new(Vec::new());
        let new = |name: &str, owner| {
            let got = cache.get(name.as_bytes(), owner, |serial| {
                serials.borrow_mut().push(serial);
                Some(made())
            });
            got.is_some_and(|(_, new)| new)
        };
        assert!(new("a", 1) && new("b", 1));
        assert!(!new("a", 1));
        assert!(new("c", 1));
        assert!(!new("a", 1));
        assert!(new("b", 1));
        // Another line has its own CA.
        assert!(new("b", 2) && new("b", 1));
        let serials = serials.borrow();
        assert_eq!(serials.first(), Some(&FIRST_SERIAL.wrapping_add(1)));
        assert!(serials.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));
    }

    #[test]
    fn nothing_grows_beyond_the_size() {
        let cache = Generated::new(3);
        for n in 0..100 {
            let name = format!("{n}");
            let none = cache.get(name.as_bytes(), 1, |_| (n % 2 == 0).then(made));
            assert_eq!(none.is_some(), n % 2 == 0);
        }
        let kept = cache.kept.lock().expect("lock");
        assert_eq!((kept.entries.len(), kept.order.len()), (3, 3));
    }

    #[test]
    fn a_ca_key_on_any_curve_which_handshakes_sign_with_signs() {
        struct None_;
        impl crate::store::key::PassPhrases for None_ {
            fn next(&mut self, _: usize) -> Option<Vec<u8>> {
                None
            }
        }
        // secp256k1, secp521r1 and the two Brainpool curves.
        for group in [22, 25, 26, 27] {
            let kind = crate::store::generate::KeyKind::Ec(group);
            let pem = crate::store::generate::private_key(kind).expect("a key");
            let key = crate::store::key::read(&pem, &mut None_).expect("read");
            let Algorithm::Ec(curve) = key.algorithm else {
                panic!("group {group}");
            };
            let signer = ecdsa_of::signing_key(&key, curve, false)
                .and_then(|k| k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256]))
                .expect("signs with SHA-256");
            let signature = signer.sign(b"to be signed").expect("signature");
            assert_eq!(signature.first(), Some(&0x30), "group {group}");
        }
    }

    #[test]
    fn without_a_cache_every_call_makes_one() {
        let cache = Generated::new(0);
        for _ in 0..2 {
            let got = cache.get(b"a", 1, |_| Some(made()));
            assert!(got.is_some_and(|(_, new)| new));
        }
    }
}
