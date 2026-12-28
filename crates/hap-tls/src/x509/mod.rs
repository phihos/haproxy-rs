//! Certificates and revocation lists, as far as HAProxy looks into them. The
//! bytes come from files and later from the network: nothing here trusts them.
//! What OpenSSL's decoder lets pass, such as odd dates or strings, passes here.

pub mod der;
mod format;
mod list;
mod objects;
mod show;
mod tables;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::sync::Arc;

use der::{Der, DerError, Value, context};

pub(crate) use format::moment;
pub use format::*;
pub use list::{crl_identity, crl_text, integer_text};
pub use show::{
    cipher_name, key_algorithm_name, policies, signature_algorithm_name, subject_alt_names,
};
pub(crate) use show::{object as object_names, print_general_name, print_object};

/// `id-ce-*` of the extensions looked at.
const SUBJECT_KEY_ID: &str = "2.5.29.14";
const KEY_USAGE: &str = "2.5.29.15";
const SUBJECT_ALT_NAME: &str = "2.5.29.17";
const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const AUTHORITY_KEY_ID: &str = "2.5.29.35";

/// One attribute of a distinguished name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// The content of the OBJECT IDENTIFIER.
    pub oid: Vec<u8>,
    /// The string type.
    pub tag: u8,
    pub value: Vec<u8>,
    /// Which relative name it is part of.
    pub set: usize,
}

impl Attribute {
    /// The short name, `OBJ_nid2sn()`, of an attribute OpenSSL knows.
    pub fn short_name(&self) -> Option<&'static str> {
        show::object(&self.oid).map(|(short, _)| short)
    }

    /// The short name, or the dotted OID of an unknown attribute.
    pub fn name(&self) -> Cow<'static, str> {
        match self.short_name() {
            Some(name) => name.into(),
            None => der::oid_text(&self.oid).into(),
        }
    }

    /// What OpenSSL holds as the string: a BIT STRING without its first byte.
    pub fn data(&self) -> &[u8] {
        match self.tag {
            der::BIT_STRING => self.value.get(1..).unwrap_or_default(),
            _ => &self.value,
        }
    }

    pub fn is_common_name(&self) -> bool {
        self.oid == [0x55, 0x04, 0x03]
    }

    /// `ASN1_STRING_to_UTF8()`: none when the bytes do not fit the type.
    pub fn utf8(&self) -> Option<Vec<u8>> {
        let width = match self.tag {
            der::UTF8_STRING => return Some(self.value.clone()),
            der::BMP_STRING => 2,
            der::UNIVERSAL_STRING => 4,
            _ => 1,
        };
        if !self.value.len().is_multiple_of(width) {
            return None;
        }
        let mut out = String::new();
        for unit in self.value.chunks_exact(width) {
            let code = unit.iter().fold(0u32, |v, &b| v << 8 | u32::from(b));
            out.push(char::from_u32(code)?);
        }
        Some(out.into_bytes())
    }
}

/// A distinguished name, in the order of the certificate.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Name {
    pub attributes: Vec<Attribute>,
    /// The encoded name, for comparing and hashing.
    pub der: Vec<u8>,
}

impl Name {
    fn parse(value: Value) -> Result<Self, DerError> {
        let mut attributes = Vec::new();
        let mut sets = Der::new(value.content);
        let mut set = 0;
        while !sets.is_empty() {
            let mut members = sets.enter(der::SET)?;
            while !members.is_empty() {
                let mut pair = members.enter(der::SEQUENCE)?;
                let oid = pair.expect(der::OID)?.content.to_vec();
                let value = pair.field()?;
                if value.tag & 0xc0 != 0 {
                    return Err(DerError::NotUniversal);
                }
                // The types of `ASN1_PRINTABLE`, unknown ones included: by
                // the number of the tag, whether constructed or not.
                let tag = value.tag & 0x1f;
                if matches!(tag, 0..=2 | 4..=6 | 10 | 17 | 21 | 23..=27 | 31) {
                    return Err(DerError::OtherType);
                }
                let content = if tag == der::SEQUENCE & 0x1f {
                    if value.tag == tag {
                        return Err(DerError::TypeNotConstructed);
                    }
                    value.content.to_vec()
                } else {
                    let content = der::string(value, 5)?;
                    der::primitive(der::Value {
                        tag,
                        content: &content,
                        whole: value.whole,
                    })?;
                    content
                };
                pair.end()?;
                let attribute = Attribute {
                    oid,
                    tag,
                    value: content,
                    set,
                };
                // OpenSSL converts the strings of a name to compare them.
                if tag == der::UTF8_STRING && std::str::from_utf8(&attribute.value).is_err() {
                    return Err(DerError::Utf8);
                }
                if matches!(tag, der::BMP_STRING | der::UNIVERSAL_STRING)
                    && attribute.utf8().is_none()
                {
                    return Err(DerError::Characters);
                }
                attributes.push(attribute);
            }
            set += 1;
        }
        Ok(Self {
            attributes,
            der: value.whole.to_vec(),
        })
    }
}

/// A date as it is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Time {
    pub tag: u8,
    pub text: Vec<u8>,
}

/// The public key of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub algorithm: Algorithm,
    /// `EVP_PKEY_bits()`; 0 when unknown.
    pub bits: u32,
    /// The key itself: the content of the BIT STRING.
    pub key: Vec<u8>,
    /// The parameters of an `rsassaPss` key which has some: the content of
    /// their SEQUENCE.
    pub pss: Option<Vec<u8>>,
    /// OpenSSL cannot make a key of it: its curve is unknown.
    pub unknown_curve: bool,
}

/// The kinds of keys OpenSSL takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rsa,
    RsaPss,
    Ec(Curve),
    Dsa,
    Ed25519,
    Ed448,
    /// By the parameter set: 44, 65 or 87.
    MlDsa(u8),
    /// Keys that do not sign handshakes here: X25519, DH and so on.
    Other,
    /// An algorithm nothing is known of.
    Unknown,
}

/// Named curves of EC keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P224,
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256,
    BrainpoolP384,
    /// Another curve, or one given by its parameters.
    Other,
}

impl Curve {
    pub(crate) fn from_parameters(parameters: Option<Value>) -> Self {
        let oid = parameters
            .filter(|v| v.tag == der::OID)
            .map(|v| der::oid_text(v.content))
            .unwrap_or_default();
        match oid.as_str() {
            "1.3.132.0.33" => Self::P224,
            "1.2.840.10045.3.1.7" => Self::P256,
            "1.3.132.0.34" => Self::P384,
            "1.3.132.0.35" => Self::P521,
            "1.3.132.0.10" => Self::Secp256k1,
            "1.3.36.3.3.2.8.1.1.7" => Self::BrainpoolP256,
            "1.3.36.3.3.2.8.1.1.11" => Self::BrainpoolP384,
            _ => Self::Other,
        }
    }

    /// Whether OpenSSL has a group for these parameters. Ones that are not an
    /// object identifier are a group written out.
    pub(crate) fn known(parameters: Option<Value>) -> bool {
        let Some(oid) = parameters.filter(|v| v.tag == der::OID) else {
            return true;
        };
        let oid = der::oid_text(oid.content);
        [
            ("1.3.132.0.", &[1..=10, 15..=17, 22..=39][..]),
            ("1.2.840.10045.3.0.", &[1..=7, 10..=13, 16..=20]),
            ("1.2.840.10045.3.1.", &[1..=7]),
            ("2.23.43.1.4.", &[1..=1, 3..=12]),
            ("1.3.36.3.3.2.8.1.1.", &[1..=14]),
            ("1.2.156.10197.1.", &[301..=301]),
        ]
        .iter()
        .any(|(arc, numbers)| {
            let last = oid.strip_prefix(arc).and_then(|n| n.parse::<u32>().ok());
            last.is_some_and(|n| numbers.iter().any(|r| r.contains(&n)))
        })
    }

    pub fn bits(self) -> u32 {
        match self {
            Self::P224 => 224,
            Self::P256 | Self::Secp256k1 | Self::BrainpoolP256 => 256,
            Self::P384 | Self::BrainpoolP384 => 384,
            Self::P521 => 521,
            Self::Other => 0,
        }
    }
}

impl Algorithm {
    /// From an `AlgorithmIdentifier`, its content.
    pub(crate) fn parse(mut identifier: Der) -> Result<(Self, Option<Value>), DerError> {
        let oid = der::oid_text(identifier.expect(der::OID)?.content);
        let parameters = if identifier.is_empty() {
            None
        } else {
            Some(identifier.any()?)
        };
        let algorithm = match oid.as_str() {
            "1.2.840.113549.1.1.1" => Self::Rsa,
            "1.2.840.113549.1.1.10" => Self::RsaPss,
            "1.2.840.10045.2.1" => Self::Ec(Curve::from_parameters(parameters)),
            "1.2.840.10040.4.1" => Self::Dsa,
            "1.3.101.112" => Self::Ed25519,
            "1.3.101.113" => Self::Ed448,
            "2.16.840.1.101.3.4.3.17" => Self::MlDsa(44),
            "2.16.840.1.101.3.4.3.18" => Self::MlDsa(65),
            "2.16.840.1.101.3.4.3.19" => Self::MlDsa(87),
            // X25519, X448, DH, DHX.
            "1.3.101.110"
            | "1.3.101.111"
            | "1.2.840.113549.1.3.1"
            | "1.2.840.10046.2.1" => Self::Other,
            _ => Self::Unknown,
        };
        Ok((algorithm, parameters))
    }
}

impl PublicKey {
    fn parse(info: Value) -> Result<Self, DerError> {
        let mut info = Der::new(info.content);
        let mut identifier = info;
        algorithm_identifier(&mut identifier)?;
        let (algorithm, parameters) = Algorithm::parse(info.enter(der::SEQUENCE)?)?;
        let key = info.expect(der::BIT_STRING)?.content;
        info.end()?;
        let key = key.get(1..).unwrap_or_default();
        let bits = match algorithm {
            Algorithm::Rsa | Algorithm::RsaPss => rsa_public(key).map_or(0, |(n, _)| der::bits(n)),
            Algorithm::Ec(curve) => curve.bits(),
            Algorithm::Dsa => parameters
                .and_then(|p| Der::new(p.content).expect(der::INTEGER).ok())
                .map_or(0, |p| der::bits(p.content)),
            Algorithm::Ed25519 => 256,
            Algorithm::Ed448 => 456,
            // `EVP_PKEY_bits()`: those of the public key.
            Algorithm::MlDsa(_) => u32::try_from(key.len() * 8).unwrap_or(0),
            Algorithm::Other | Algorithm::Unknown => 0,
        };
        Ok(Self {
            algorithm,
            bits,
            key: key.to_vec(),
            unknown_curve: matches!(algorithm, Algorithm::Ec(_)) && !Curve::known(parameters),
            pss: (algorithm == Algorithm::RsaPss)
                .then(|| parameters.map(|p| p.content.to_vec()))
                .flatten(),
        })
    }
}

/// The modulus and the exponent of an `RSAPublicKey`, without leading zeros.
pub(crate) fn rsa_public(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut sequence = Der::new(key).enter(der::SEQUENCE).ok()?;
    let n = sequence.expect(der::INTEGER).ok()?.content;
    let e = sequence.expect(der::INTEGER).ok()?.content;
    Some((der::magnitude(n), der::magnitude(e)))
}

/// Who may sign a certificate, as its extension says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorityKeyId {
    pub key_id: Option<Vec<u8>>,
    /// The first directory name of `authorityCertIssuer`.
    pub issuer: Option<Vec<u8>>,
    pub serial: Option<Vec<u8>>,
}

/// An entry of the subject alternative names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AltName {
    Dns(Vec<u8>),
    /// Any other kind: its tag number and content.
    Other(u8, Vec<u8>),
}

/// A certificate that has been taken apart.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Arc<[u8]>,
    /// 1, 2 or 3.
    pub version: u8,
    /// The content of the serial number's INTEGER.
    pub serial: Vec<u8>,
    /// The OID of the signature algorithm, dotted.
    pub signature: String,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: Time,
    pub not_after: Time,
    pub public_key: PublicKey,
    pub alt_names: Vec<AltName>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<AuthorityKeyId>,
    /// The bits of `keyUsage`, the first one the lowest.
    pub key_usage: Option<u16>,
    pub ca: bool,
    /// What a `TRUSTED CERTIFICATE` says it may be used for.
    pub trust_settings: Option<TrustSettings>,
}

/// The uses of `X509_CERT_AUX`, as the contents of their OIDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustSettings {
    /// `addtrust`; `None` when no list is there.
    pub trusted: Option<Vec<Vec<u8>>>,
    /// `addreject`
    pub rejected: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("subject", &self.subject.attributes)
            .finish_non_exhaustive()
    }
}

/// `keyCertSign` in [`Certificate::key_usage`].
const KEY_CERT_SIGN: u16 = 1 << 5;

impl Certificate {
    /// Takes the certificate at the start of `der`; what follows it, such as
    /// the trust settings of a `TRUSTED CERTIFICATE`, is left alone. The
    /// fields are read and checked in the order OpenSSL does it, so that the
    /// first complaint is the same.
    pub fn parse(der: &[u8]) -> Result<Self, DerError> {
        Self::parse_as_written(der).map_err(|error| {
            der::relaxed(der, error, |copy| Self::parse_as_written(copy).map(drop))
        })
    }

    fn parse_as_written(der: &[u8]) -> Result<Self, DerError> {
        let der = &*der::definite(der);
        let (content, indefinite) = der::outer(der)?;
        let mut certificate = Der::new(content);
        der::more(&certificate, indefinite)?;
        let mut tbs = certificate.enter(der::SEQUENCE)?;
        let version = match tbs.optional(context(0))? {
            Some(wrapper) => {
                let mut inner = der::explicit(wrapper.content)?;
                let version = inner.expect(der::INTEGER)?.content;
                inner.end_explicit()?;
                version.last().map_or(1, |v| v.saturating_add(1))
            }
            None => 1,
        };
        let serial = tbs.expect(der::INTEGER)?.content.to_vec();
        algorithm_identifier(&mut tbs)?;
        let issuer = Name::parse(tbs.expect(der::SEQUENCE)?)?;
        let mut validity = tbs.enter(der::SEQUENCE)?;
        let not_before = time(&mut validity)?;
        let not_after = time(&mut validity)?;
        validity.end()?;
        let subject = Name::parse(tbs.expect(der::SEQUENCE)?)?;
        let public_key = PublicKey::parse(tbs.expect(der::SEQUENCE)?)?;
        // The unique identifiers, bit strings under tags of their own.
        for tag in [0x81, 0x82] {
            if let Some(value) = tbs.optional(tag)? {
                der::primitive(der::Value {
                    tag: der::BIT_STRING,
                    ..value
                })?;
            }
        }
        let mut extensions = Vec::new();
        if let Some(wrapper) = tbs.last(context(3))? {
            let mut inner = der::explicit(wrapper.content)?;
            extensions = extension_list(inner.enter(der::SEQUENCE)?)?;
            inner.end_explicit()?;
        }
        tbs.end()?;
        der::more(&certificate, indefinite)?;
        let signature = algorithm_identifier(&mut certificate)?;
        der::more(&certificate, indefinite)?;
        der::primitive(certificate.expect(der::BIT_STRING)?)?;
        if indefinite {
            return Err(DerError::MissingEoc);
        }
        certificate.end()?;

        let mut out = Self {
            // Nothing may follow the SEQUENCE but trust settings.
            der: Der::new(der).top(der::SEQUENCE)?.whole.into(),
            version,
            serial,
            signature,
            issuer,
            subject,
            not_before,
            not_after,
            public_key,
            alt_names: Vec::new(),
            subject_key_id: None,
            authority_key_id: None,
            key_usage: None,
            ca: false,
            trust_settings: None,
        };
        for (oid, value) in extensions {
            // OpenSSL only decodes an extension when it is asked for, and
            // one that does not decode is as if it were not there.
            let _ = out.extension(&oid, value);
        }
        Ok(out)
    }

    /// `d2i_X509_AUX()`: what follows the certificate, if anything, is its
    /// trust settings, `X509_CERT_AUX`.
    pub fn parse_with_trust(der: &[u8]) -> Result<Self, DerError> {
        let der = &*der::definite(der);
        let mut certificate = Self::parse(der)?;
        let rest = &der[certificate.der.len()..];
        if !rest.is_empty() {
            let mut settings = Der::new(Der::new(rest).top(der::SEQUENCE)?.content);
            let mut found = TrustSettings::default();
            for tag in [der::SEQUENCE, context(0)] {
                if let Some(uses) = settings.optional(tag)? {
                    let mut uses = Der::new(uses.content);
                    let mut list = Vec::new();
                    while !uses.is_empty() {
                        list.push(uses.expect(der::OID)?.content.to_vec());
                    }
                    if tag == der::SEQUENCE {
                        found.trusted = Some(list);
                    } else {
                        found.rejected = list;
                    }
                }
            }
            certificate.trust_settings = Some(found);
            settings.optional(der::UTF8_STRING)?;
            settings.optional(der::OCTET_STRING)?;
            if let Some(others) = settings.last(context(1))? {
                let mut others = Der::new(others.content);
                while !others.is_empty() {
                    algorithm_identifier(&mut others)?;
                }
            }
            settings.end()?;
        }
        Ok(certificate)
    }

    fn extension(&mut self, oid: &str, value: &[u8]) -> Result<(), DerError> {
        let mut value = Der::new(value);
        match oid {
            SUBJECT_ALT_NAME => {
                let mut names = value.enter(der::SEQUENCE)?;
                let mut out = Vec::new();
                while !names.is_empty() {
                    let name = names.any()?;
                    out.push(match name.tag {
                        0x82 => AltName::Dns(name.content.to_vec()),
                        tag => AltName::Other(tag & 0x1f, name.content.to_vec()),
                    });
                }
                self.alt_names = out;
            }
            SUBJECT_KEY_ID => {
                self.subject_key_id = Some(value.expect(der::OCTET_STRING)?.content.to_vec());
            }
            AUTHORITY_KEY_ID => {
                let mut fields = value.enter(der::SEQUENCE)?;
                let key_id = fields.optional(0x80)?.map(|v| v.content.to_vec());
                let mut issuer = None;
                if let Some(names) = fields.optional(0xa1)? {
                    let mut names = Der::new(names.content);
                    while !names.is_empty() {
                        let name = names.any()?;
                        if name.tag == 0xa4 {
                            issuer = Some(name.content.to_vec());
                            break;
                        }
                    }
                }
                let serial = fields.optional(0x82)?.map(|v| v.content.to_vec());
                self.authority_key_id = Some(AuthorityKeyId {
                    key_id,
                    issuer,
                    serial,
                });
            }
            KEY_USAGE => {
                let content = value.expect(der::BIT_STRING)?.content;
                let mut usage = 0;
                for (i, &byte) in content.iter().skip(1).take(2).enumerate() {
                    usage |= u16::from(byte.reverse_bits()) << (8 * i);
                }
                self.key_usage = Some(usage);
            }
            BASIC_CONSTRAINTS => {
                let mut fields = value.enter(der::SEQUENCE)?;
                self.ca = fields
                    .optional(der::BOOLEAN)?
                    .is_some_and(|v| v.content.iter().any(|&b| b != 0));
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether `self` could have signed `subject`, `X509_check_issued()`: by
    /// names, key identifiers and key usage, not by the signature.
    pub fn issued(&self, subject: &Certificate) -> bool {
        if subject.issuer.der != self.subject.der {
            return false;
        }
        if let Some(akid) = &subject.authority_key_id {
            if let (Some(wanted), Some(own)) = (&akid.key_id, &self.subject_key_id)
                && wanted != own
            {
                return false;
            }
            if let Some(serial) = &akid.serial
                && *serial != self.serial
            {
                return false;
            }
            if let Some(name) = &akid.issuer
                && *name != self.issuer.der
            {
                return false;
            }
        }
        self.key_usage
            .is_none_or(|usage| usage & KEY_CERT_SIGN != 0)
    }

    pub fn self_signed(&self) -> bool {
        self.issued(self)
    }
}

/// An `AlgorithmIdentifier`; the result is the dotted OID. The parameters may
/// be of any type.
pub(crate) fn algorithm_identifier(from: &mut Der) -> Result<String, DerError> {
    let mut fields = from.enter(der::SEQUENCE)?;
    let oid = der::oid_text(fields.expect(der::OID)?.content);
    if !fields.is_empty() {
        der::any_type(fields.field()?)?;
    }
    fields.end()?;
    Ok(oid)
}

/// The OIDs and values of `Extensions`.
fn extension_list(mut list: Der<'_>) -> Result<Vec<(String, &[u8])>, DerError> {
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE)?;
        let oid = der::oid_text(extension.expect(der::OID)?.content);
        extension.optional(der::BOOLEAN)?;
        let value = extension.expect(der::OCTET_STRING)?.content;
        extension.end()?;
        out.push((oid, value));
    }
    Ok(out)
}

/// A `Time`, which is one of two types.
fn time(from: &mut Der) -> Result<Time, DerError> {
    let value = from.field()?;
    if value.tag & 0xc0 != 0 {
        return Err(DerError::NotUniversal);
    }
    let tag = value.tag & 0x1f;
    if tag != der::UTC_TIME && tag != der::GENERALIZED_TIME {
        return Err(DerError::OtherType);
    }
    // OpenSSL looks at the length here, and at the digits only when the date
    // is used.
    let text = der::string(value, 5)?;
    der::primitive(der::Value {
        tag,
        content: &text,
        whole: value.whole,
    })?;
    Ok(Time { tag, text })
}

/// Checks that `der` is a revocation list, `d2i_X509_CRL()`.
pub fn check_crl(der: &[u8]) -> Result<(), DerError> {
    crl_as_written(der).map_err(|error| der::relaxed(der, error, crl_as_written))
}

fn crl_as_written(der: &[u8]) -> Result<(), DerError> {
    let der = &*der::definite(der);
    let (content, indefinite) = der::outer(der)?;
    let mut list = Der::new(content);
    der::more(&list, indefinite)?;
    let mut tbs = list.enter(der::SEQUENCE)?;
    tbs.optional(der::INTEGER)?;
    algorithm_identifier(&mut tbs)?;
    Name::parse(tbs.expect(der::SEQUENCE)?)?;
    time(&mut tbs)?;
    let another = tbs.peek().filter(|t| t & 0xc0 == 0).map(|t| t & 0x1f);
    if matches!(another, Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
        time(&mut tbs)?;
    }
    if let Some(revoked) = tbs.optional(der::SEQUENCE)? {
        let mut revoked = Der::new(revoked.content);
        while !revoked.is_empty() {
            let mut entry = revoked.enter(der::SEQUENCE)?;
            entry.expect(der::INTEGER)?;
            time(&mut entry)?;
            if let Some(extensions) = entry.last(der::SEQUENCE)? {
                extension_list(Der::new(extensions.content))?;
            }
            entry.end()?;
        }
    }
    if let Some(wrapper) = tbs.last(context(0))? {
        let mut inner = der::explicit(wrapper.content)?;
        extension_list(inner.enter(der::SEQUENCE)?)?;
        inner.end_explicit()?;
    }
    tbs.end()?;
    der::more(&list, indefinite)?;
    algorithm_identifier(&mut list)?;
    der::more(&list, indefinite)?;
    der::primitive(list.expect(der::BIT_STRING)?)?;
    if indefinite {
        return Err(DerError::MissingEoc);
    }
    list.end()
}
