//! What OpenSSL reads out of a certificate before it verifies with it, and
//! what makes it `EXFLAG_INVALID`: such a certificate issues nothing and was
//! issued by nothing.
//! C (OpenSSL 3.5): v3_purp.c: ossl_x509v3_cache_extensions(), check_ca(),
//! X509_check_akid(), check_sig_alg_match(); x509_set.c: x509_sig_info_init()

use super::constraints::Constraints;
use super::name;
use super::names::{self, GeneralName};
use super::resources::{Blocks, Numbers};
use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Algorithm, Certificate};

pub const DIGITAL_SIGNATURE: u16 = 0x80;
pub const KEY_ENCIPHERMENT: u16 = 0x20;
pub const KEY_AGREEMENT: u16 = 0x08;
pub const KEY_CERT_SIGN: u16 = 0x04;
pub const CRL_SIGN: u16 = 0x02;

pub const SERVER_AUTH: u8 = 1;
pub const CLIENT_AUTH: u8 = 2;
/// The Netscape and Microsoft server gated cryptography.
pub const GATED: u8 = 4;

/// `nsCertType`
pub const NS_SSL_CLIENT: u8 = 0x80;
pub const NS_SSL_SERVER: u8 = 0x40;
pub const NS_SSL_CA: u8 = 0x04;
const NS_ANY_CA: u8 = 0x07;

pub const OID_CLIENT_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 2];
pub const OID_SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
pub const OID_ANY_PURPOSE: &[u8] = &[0x55, 0x1d, 37, 0];
const OID_GATED: [&[u8]; 2] = [
    &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 3, 3],
    &[0x60, 0x86, 0x48, 1, 0x86, 0xf8, 0x42, 4, 1],
];

const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 14];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 15];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 17];
const ISSUER_ALT_NAME: &[u8] = &[0x55, 0x1d, 18];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 30];
const DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 31];
const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 35];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 37];
const NS_CERT_TYPE: &[u8] = &[0x60, 0x86, 0x48, 1, 0x86, 0xf8, 0x42, 1, 1];
const PROXY_CERT_INFO: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 14];
/// The address and AS number delegation of RFC 3779.
const IP_ADDRESS_BLOCKS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const AS_NUMBERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];
/// Those which may be critical without being looked at here:
/// certificatePolicies, policyMappings, policyConstraints, inhibitAnyPolicy
/// and OCSP noCheck.
const OTHERS: [&[u8]; 5] = [
    &[0x55, 0x1d, 32],
    &[0x55, 0x1d, 33],
    &[0x55, 0x1d, 36],
    &[0x55, 0x1d, 54],
    &[0x2b, 6, 1, 5, 5, 7, 48, 1, 5],
];

/// `authorityKeyIdentifier`
#[derive(Clone, Debug, Default)]
pub struct AuthorityKey {
    pub key_id: Option<Vec<u8>>,
    /// The first `directoryName`, canonical.
    pub issuer: Option<Vec<u8>>,
    pub serial: Option<Vec<u8>>,
}

/// The name of a distribution point.
#[derive(Clone, Debug)]
pub enum PointName {
    Full(Vec<GeneralName>),
    /// Relative to the issuer of the list: the canonical form of the set.
    Relative(Vec<u8>),
}

/// One of `cRLDistributionPoints`.
#[derive(Clone, Debug)]
pub struct Point {
    pub name: Option<PointName>,
    pub reasons: u16,
    pub list_issuer: Option<Vec<GeneralName>>,
}

/// `CRLDP_ALL_REASONS`
pub const ALL_REASONS: u16 = 0x807f;

/// The reason bits of a `BIT STRING`.
pub fn reasons(content: &[u8]) -> u16 {
    let byte = |at: usize| content.get(at).copied().unwrap_or(0);
    (u16::from(byte(1)) | u16::from(byte(2)) << 8) & ALL_REASONS
}

/// The algorithms a certificate or list was signed with.
#[derive(Clone, Debug)]
pub struct Signature {
    /// The content of the `AlgorithmIdentifier` next to the signature.
    pub algorithm: Vec<u8>,
    /// The one inside what is signed is the same, and the signature is of
    /// whole bytes, without which OpenSSL takes none.
    pub consistent: bool,
    pub body: Vec<u8>,
    pub bytes: Vec<u8>,
}

/// The hash and the kind of signature a certificate is signed with, as the
/// bytes of a handshake scheme number them: a hash from 1 (MD5) to 6
/// (SHA-512), and RSA 1, DSA 2, ECDSA 3, RSA-PSS 10, Ed25519 7, Ed448 8.
pub fn signature_scheme(certificate: &Certificate) -> Option<(u8, u8)> {
    let mut outer = Der::new(&certificate.der);
    let mut fields = Der::new(outer.expect(der::SEQUENCE).ok()?.content);
    // What is signed, then the algorithm of the signature.
    fields.expect(der::SEQUENCE).ok()?;
    let algorithm = fields.expect(der::SEQUENCE).ok()?.content;
    let (keys, bits) = signature_kind(algorithm)?;
    let signature = match keys {
        [Algorithm::Rsa] => 1,
        [Algorithm::Rsa, Algorithm::RsaPss] => 10,
        [Algorithm::Dsa] => 2,
        [Algorithm::Ec(_)] => 3,
        [Algorithm::Ed25519] => return Some((8, 7)),
        [Algorithm::Ed448] => return Some((8, 8)),
        [Algorithm::MlDsa(44)] => return Some((9, 4)),
        [Algorithm::MlDsa(65)] => return Some((9, 5)),
        [Algorithm::MlDsa(87)] => return Some((9, 6)),
        _ => return None,
    };
    let hash = match bits {
        39 => 1,
        63 => 2,
        112 => 3,
        128 => 4,
        192 => 5,
        256 => 6,
        _ => return None,
    };
    Some((hash, signature))
}

/// The kinds of keys that make a signature of an algorithm, and its security
/// bits. `None` when OpenSSL knows nothing of it.
pub fn signature_kind(algorithm: &[u8]) -> Option<(&'static [Algorithm], u32)> {
    const RSA: &[Algorithm] = &[Algorithm::Rsa];
    const ANY_RSA: &[Algorithm] = &[Algorithm::Rsa, Algorithm::RsaPss];
    const DSA: &[Algorithm] = &[Algorithm::Dsa];
    let mut fields = Der::new(algorithm);
    let oid = fields.expect(der::OID).ok()?.content;
    let ecdsa: &[Algorithm] = &[Algorithm::Ec(crate::x509::Curve::Other)];
    Some(match der::oid_text(oid).as_str() {
        "1.2.840.113549.1.1.4" => (RSA, 39),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => (RSA, 63),
        "1.2.840.113549.1.1.14" => (RSA, 112),
        "1.2.840.113549.1.1.11" => (RSA, 128),
        "1.2.840.113549.1.1.12" => (RSA, 192),
        "1.2.840.113549.1.1.13" => (RSA, 256),
        "1.2.840.113549.1.1.10" => {
            // The digest is among the parameters, SHA-1 without one.
            let has = |last: u8| {
                let sha = [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last];
                algorithm.windows(sha.len()).any(|w| w == sha)
            };
            let bits = if has(3) {
                256
            } else if has(2) {
                192
            } else if has(1) {
                128
            } else {
                63
            };
            (ANY_RSA, bits)
        }
        "1.2.840.10045.4.1" => (ecdsa, 63),
        "1.2.840.10045.4.3.1" => (ecdsa, 112),
        "1.2.840.10045.4.3.2" => (ecdsa, 128),
        "1.2.840.10045.4.3.3" => (ecdsa, 192),
        "1.2.840.10045.4.3.4" => (ecdsa, 256),
        "1.2.840.10040.4.3" => (DSA, 63),
        "2.16.840.1.101.3.4.3.1" => (DSA, 112),
        "2.16.840.1.101.3.4.3.2" => (DSA, 128),
        "2.16.840.1.101.3.4.3.17" => (&[Algorithm::MlDsa(44)], 128),
        "2.16.840.1.101.3.4.3.18" => (&[Algorithm::MlDsa(65)], 192),
        "2.16.840.1.101.3.4.3.19" => (&[Algorithm::MlDsa(87)], 256),
        "1.3.101.112" => (&[Algorithm::Ed25519], 128),
        "1.3.101.113" => (&[Algorithm::Ed448], 224),
        _ => return None,
    })
}

/// A certificate as verification sees it.
#[derive(Clone, Debug)]
pub struct Info {
    pub certificate: Certificate,
    /// The names, canonical.
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
    /// `EXFLAG_INVALID`
    pub invalid: bool,
    /// `basicConstraints`, and whether it says CA.
    pub constraints: Option<bool>,
    pub path_length: Option<u64>,
    /// The bits of `keyUsage` as `ex_kusage` has them.
    pub key_usage: Option<u16>,
    pub purposes: Option<u8>,
    pub netscape: Option<u8>,
    pub key_id: Option<Vec<u8>>,
    pub authority_key: Option<AuthorityKey>,
    pub alt_names: Vec<GeneralName>,
    pub name_constraints: Option<Constraints>,
    pub points: Vec<Point>,
    pub proxy: bool,
    pub blocks: Option<Blocks>,
    pub numbers: Option<Numbers>,
    pub unhandled_critical: bool,
    /// The content of the public key's `AlgorithmIdentifier`.
    pub key_algorithm: Vec<u8>,
    /// An elliptic curve given by its parameters.
    pub explicit_curve: bool,
    pub signature: Signature,
}

/// The parts of a certificate or revocation list a signature is over, and
/// the signature. `inner` gives the algorithm inside the signed part.
pub fn signed(
    bytes: &[u8],
    inner: impl FnOnce(&mut Der) -> Result<(), DerError>,
) -> Result<Signature, DerError> {
    let mut whole = Der::new(bytes).enter(der::SEQUENCE)?;
    let body = whole.expect(der::SEQUENCE)?;
    let algorithm = whole.expect(der::SEQUENCE)?.content.to_vec();
    let bits = whole.expect(der::BIT_STRING)?.content;
    let mut fields = Der::new(body.content);
    inner(&mut fields)?;
    let same = fields.expect(der::SEQUENCE)?.content == algorithm;
    let consistent = same && bits.first() == Some(&0);
    Ok(Signature {
        algorithm,
        consistent,
        body: body.whole.to_vec(),
        bytes: bits.get(1..).unwrap_or_default().to_vec(),
    })
}

/// The one value of an extension, with nothing after it.
fn only(value: &[u8], tag: u8) -> Result<&[u8], DerError> {
    let mut value = Der::new(value);
    let found = value.expect(tag)?.content;
    value.end()?;
    Ok(found)
}

fn number(content: &[u8]) -> Option<u64> {
    // Negative ones are refused.
    (content.first().is_some_and(|&b| b < 0x80)).then(|| {
        content.iter().fold(0_u64, |n, &b| {
            n.saturating_mul(256).saturating_add(u64::from(b))
        })
    })
}

pub fn authority_key(value: &[u8]) -> Result<AuthorityKey, DerError> {
    let mut fields = Der::new(only(value, der::SEQUENCE)?);
    let mut out = AuthorityKey {
        key_id: fields.optional(0x80)?.map(|v| v.content.to_vec()),
        ..AuthorityKey::default()
    };
    if let Some(issuer) = fields.optional(0xa1)? {
        out.issuer = names::list(issuer.content)?
            .into_iter()
            .find(|n| n.kind == names::DIRECTORY)
            .map(|n| n.value);
    }
    out.serial = fields.optional(0x82)?.map(|v| v.content.to_vec());
    fields.end()?;
    Ok(out)
}

/// `[0]` of a distribution point, which is explicit as its type is a choice.
pub fn point_name(content: &[u8]) -> Result<PointName, DerError> {
    let mut choice = Der::new(content);
    let name = choice.any()?;
    choice.end()?;
    match name.tag {
        0xa0 => Ok(PointName::Full(names::list(name.content)?)),
        0xa1 => Ok(PointName::Relative(names::set(name.content)?)),
        _ => Err(DerError::WrongTag),
    }
}

fn points(value: &[u8]) -> Result<Vec<Point>, DerError> {
    let mut list = Der::new(only(value, der::SEQUENCE)?);
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut fields = list.enter(der::SEQUENCE)?;
        let name = fields
            .optional(context(0))?
            .map(|v| point_name(v.content))
            .transpose()?;
        let reasons = fields
            .optional(0x81)?
            .map_or(ALL_REASONS, |v| reasons(v.content));
        let list_issuer = fields
            .optional(context(2))?
            .map(|v| names::list(v.content))
            .transpose()?;
        fields.end()?;
        // `setup_dp()`
        if name.is_none() && list_issuer.as_ref().is_none_or(Vec::is_empty) {
            return Err(DerError::FieldMissing);
        }
        out.push(Point {
            name,
            reasons,
            list_issuer,
        });
    }
    Ok(out)
}

impl Info {
    /// Reads one extension; an error makes the certificate invalid.
    fn extension(&mut self, oid: &[u8], value: &[u8]) -> Result<(), DerError> {
        match oid {
            BASIC_CONSTRAINTS => {
                let mut fields = Der::new(only(value, der::SEQUENCE)?);
                let ca = fields
                    .optional(der::BOOLEAN)?
                    .is_some_and(|v| v.content.iter().any(|&b| b != 0));
                if let Some(length) = fields.optional(der::INTEGER)? {
                    self.path_length = Some(number(length.content).ok_or(DerError::Padding)?);
                }
                fields.end()?;
                self.constraints = Some(ca);
            }
            KEY_USAGE => {
                let content = only(value, der::BIT_STRING)?;
                let byte = |at: usize| u16::from(content.get(at).copied().unwrap_or(0));
                let usage = byte(1) | byte(2) << 8;
                self.key_usage = Some(usage);
                if usage == 0 {
                    return Err(DerError::ZeroContent);
                }
            }
            EXT_KEY_USAGE => {
                let mut uses = Der::new(only(value, der::SEQUENCE)?);
                let mut found = 0;
                while !uses.is_empty() {
                    let oid = uses.expect(der::OID)?.content;
                    if oid == OID_SERVER_AUTH {
                        found |= SERVER_AUTH;
                    } else if oid == OID_CLIENT_AUTH {
                        found |= CLIENT_AUTH;
                    } else if OID_GATED.contains(&oid) {
                        found |= GATED;
                    }
                }
                self.purposes = Some(found);
            }
            NS_CERT_TYPE => {
                let content = only(value, der::BIT_STRING)?;
                self.netscape = Some(content.get(1).copied().unwrap_or(0));
            }
            SUBJECT_KEY_ID => {
                self.key_id = Some(only(value, der::OCTET_STRING)?.to_vec());
            }
            AUTHORITY_KEY_ID => self.authority_key = Some(authority_key(value)?),
            SUBJECT_ALT_NAME => self.alt_names = names::list(only(value, der::SEQUENCE)?)?,
            NAME_CONSTRAINTS => {
                self.name_constraints = Some(Constraints::parse(only(value, der::SEQUENCE)?)?);
            }
            DISTRIBUTION_POINTS => self.points = points(value)?,
            IP_ADDRESS_BLOCKS => self.blocks = Some(Blocks::parse(value)?),
            AS_NUMBERS => self.numbers = Some(Numbers::parse(value)?),
            PROXY_CERT_INFO => {
                only(value, der::SEQUENCE)?;
                self.proxy = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn extensions(&mut self, list: &[u8]) -> Result<(), DerError> {
        let mut list = Der::new(list).enter(der::SEQUENCE)?;
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut alternative_names = false;
        while !list.is_empty() {
            let mut extension = list.enter(der::SEQUENCE)?;
            let oid = extension.expect(der::OID)?.content;
            let critical = extension
                .optional(der::BOOLEAN)?
                .is_some_and(|v| v.content.iter().any(|&b| b != 0));
            let value = extension.expect(der::OCTET_STRING)?.content;
            extension.end()?;
            let read = [
                BASIC_CONSTRAINTS,
                KEY_USAGE,
                EXT_KEY_USAGE,
                NS_CERT_TYPE,
                SUBJECT_KEY_ID,
                AUTHORITY_KEY_ID,
                SUBJECT_ALT_NAME,
                NAME_CONSTRAINTS,
                DISTRIBUTION_POINTS,
                PROXY_CERT_INFO,
                IP_ADDRESS_BLOCKS,
                AS_NUMBERS,
            ];
            alternative_names |= oid == SUBJECT_ALT_NAME || oid == ISSUER_ALT_NAME;
            let known = read.contains(&oid);
            // Twice is as good as unreadable to OpenSSL.
            if known && (seen.contains(&oid) || self.extension(oid, value).is_err()) {
                self.invalid = true;
            }
            seen.push(oid);
            // Key identifiers may not be critical.
            let supported =
                OTHERS.contains(&oid) || known && oid != SUBJECT_KEY_ID && oid != AUTHORITY_KEY_ID;
            self.unhandled_critical |= critical && !supported;
        }
        if self.proxy && (self.constraints == Some(true) || alternative_names) {
            self.invalid = true;
        }
        Ok(())
    }

    pub fn new(certificate: Certificate) -> Result<Info, DerError> {
        let signature = signed(&certificate.der, |fields| {
            fields.optional(context(0))?;
            fields.expect(der::INTEGER)?;
            Ok(())
        })?;
        let mut out = Info {
            subject: name::canonical(&certificate.subject),
            issuer: name::canonical(&certificate.issuer),
            invalid: false,
            constraints: None,
            path_length: None,
            key_usage: None,
            purposes: None,
            netscape: None,
            key_id: None,
            authority_key: None,
            alt_names: Vec::new(),
            name_constraints: None,
            points: Vec::new(),
            proxy: false,
            blocks: None,
            numbers: None,
            unhandled_critical: false,
            key_algorithm: Vec::new(),
            explicit_curve: false,
            signature,
            certificate,
        };
        let der = out.certificate.der.clone();
        let mut tbs = Der::new(&der).enter(der::SEQUENCE)?.enter(der::SEQUENCE)?;
        tbs.optional(context(0))?;
        // Serial, signature algorithm, issuer, validity, subject.
        for _ in 0..5 {
            tbs.any()?;
        }
        let mut key = tbs.enter(der::SEQUENCE)?;
        out.key_algorithm = key.expect(der::SEQUENCE)?.content.to_vec();
        let mut algorithm = Der::new(&out.key_algorithm);
        algorithm.expect(der::OID)?;
        out.explicit_curve = matches!(out.certificate.public_key.algorithm, Algorithm::Ec(_))
            && algorithm.peek() == Some(der::SEQUENCE);
        for tag in [0x81, 0x82] {
            tbs.optional(tag)?;
        }
        if let Some(wrapper) = tbs.optional(context(3))? {
            out.extensions(wrapper.content)?;
        }
        Ok(out)
    }

    pub fn self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// `X509_check_akid()`
    pub fn has_key(&self, wanted: Option<&AuthorityKey>) -> bool {
        let Some(wanted) = wanted else {
            return true;
        };
        let differs = |a: &Option<Vec<u8>>, b: &Option<Vec<u8>>| {
            a.as_ref().zip(b.as_ref()).is_some_and(|(a, b)| a != b)
        };
        !differs(&wanted.key_id, &self.key_id)
            && wanted
                .serial
                .as_ref()
                .is_none_or(|s| *s == self.certificate.serial)
            && wanted.issuer.as_ref().is_none_or(|n| *n == self.issuer)
    }

    /// Whether this key can have made a signature of the subject's kind.
    fn signs_like(&self, subject: &Signature) -> bool {
        let own = self.certificate.public_key.algorithm;
        signature_kind(&subject.algorithm).is_some_and(|(kinds, _)| {
            kinds.iter().any(|&k| match (k, own) {
                (Algorithm::Ec(_), Algorithm::Ec(_)) => true,
                (a, b) => a == b,
            })
        })
    }

    /// `ossl_x509_likely_issued()`
    pub fn issued(&self, subject: &Info) -> bool {
        !self.invalid
            && !subject.invalid
            && self.subject == subject.issuer
            && self.has_key(subject.authority_key.as_ref())
            && self.signs_like(&subject.signature)
    }

    /// `EXFLAG_SS`
    pub fn self_signed(&self) -> bool {
        self.issued(self)
    }

    /// Whether `keyUsage`, if there is one, lacks all of `usage`.
    pub fn may_not(&self, usage: u16) -> bool {
        self.key_usage.is_some_and(|u| u & usage == 0)
    }

    /// `X509_check_ca()`: 0 for none, 1 for a CA, and the lesser kinds which
    /// only an anchor may be.
    pub fn authority(&self) -> u8 {
        if self.invalid || self.may_not(KEY_CERT_SIGN) {
            return 0;
        }
        match self.constraints {
            Some(ca) => u8::from(ca),
            None if self.certificate.version == 1 && self.self_signed() => 3,
            None if self.key_usage.is_some() => 4,
            None if self.netscape.is_some_and(|n| n & NS_ANY_CA != 0) => 5,
            None => 0,
        }
    }
}
