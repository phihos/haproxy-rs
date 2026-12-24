//! Verifying a client's certificate as `X509_verify_cert()` does, with its
//! error numbers in the order it reports them, since `ca-ignore-err` and
//! `crt-ignore-err` go by number and depth.
//! C: ssl_sock.c: ssl_sock_bind_verifycbk()
//! C (OpenSSL 3.5): x509_vfy.c: build_chain(), check_extensions(),
//! check_auth_level(), check_revocation(), internal_verify()

use rustls_pki_types::SignatureVerificationAlgorithm;

use crate::store::security::weak;
use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Certificate, Time, unix_time};

pub const UNABLE_TO_GET_ISSUER_CERT: u32 = 2;
pub const UNABLE_TO_GET_CRL: u32 = 3;
pub const CERT_SIGNATURE_FAILURE: u32 = 7;
pub const CRL_SIGNATURE_FAILURE: u32 = 8;
pub const CERT_NOT_YET_VALID: u32 = 9;
pub const CERT_HAS_EXPIRED: u32 = 10;
pub const CRL_NOT_YET_VALID: u32 = 11;
pub const CRL_HAS_EXPIRED: u32 = 12;
pub const DEPTH_ZERO_SELF_SIGNED_CERT: u32 = 18;
pub const SELF_SIGNED_CERT_IN_CHAIN: u32 = 19;
pub const UNABLE_TO_GET_ISSUER_CERT_LOCALLY: u32 = 20;
pub const UNABLE_TO_VERIFY_LEAF_SIGNATURE: u32 = 21;
pub const CERT_CHAIN_TOO_LONG: u32 = 22;
pub const CERT_REVOKED: u32 = 23;
pub const PATH_LENGTH_EXCEEDED: u32 = 25;
pub const INVALID_PURPOSE: u32 = 26;
pub const UNHANDLED_CRITICAL_EXTENSION: u32 = 34;
pub const KEYUSAGE_NO_CRL_SIGN: u32 = 35;
pub const UNSUPPORTED_CONSTRAINT_TYPE: u32 = 51;
pub const EE_KEY_TOO_SMALL: u32 = 66;
pub const CA_KEY_TOO_SMALL: u32 = 67;
pub const CA_MD_TOO_WEAK: u32 = 68;
pub const INVALID_CA: u32 = 79;

/// The depth OpenSSL stops at.
const MAX_DEPTH: usize = 100;
/// What a client may send and still be looked at.
const MAX_SENT: usize = 100;

const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 1;
const KEY_USAGE_KEY_AGREEMENT: u16 = 1 << 4;
const KEY_USAGE_CERT_SIGN: u16 = 1 << 5;
const KEY_USAGE_CRL_SIGN: u16 = 1 << 6;

/// `id-kp-clientAuth`
const CLIENT_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 2];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 37];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 30];
/// The other extensions OpenSSL does not mind being critical.
const HANDLED: &[&[u8]] = &[
    &[0x55, 0x1d, 15],                                  // keyUsage
    &[0x55, 0x1d, 17],                                  // subjectAltName
    &[0x55, 0x1d, 32],                                  // certificatePolicies
    &[0x55, 0x1d, 33],                                  // policyMappings
    &[0x55, 0x1d, 36],                                  // policyConstraints
    &[0x55, 0x1d, 54],                                  // inhibitAnyPolicy
    &[0x60, 0x86, 0x48, 1, 0x86, 0xf8, 0x42, 1, 1],     // nsCertType
    &[0x2b, 6, 1, 5, 5, 7, 1, 14],                      // proxyCertInfo
];
/// The signature algorithms over SHA-1, which no level above 0 takes.
const SHA1_SIGNATURES: &[&[u8]] = &[
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1],
    &[0x2b, 0x0e, 3, 2, 29],
];

/// The parts of a certificate or revocation list that a signature is over.
struct Signed<'a> {
    /// The `tbs` structure as signed.
    body: &'a [u8],
    /// The content of the `AlgorithmIdentifier`.
    algorithm: &'a [u8],
    signature: &'a [u8],
}

fn signed(der: &[u8]) -> Result<Signed<'_>, DerError> {
    let mut whole = Der::new(der).enter(der::SEQUENCE)?;
    let body = whole.expect(der::SEQUENCE)?.whole;
    let algorithm = whole.expect(der::SEQUENCE)?.content;
    let bits = whole.expect(der::BIT_STRING)?.content;
    Ok(Signed {
        body,
        algorithm,
        signature: bits.get(1..).unwrap_or_default(),
    })
}

/// What a certificate says beyond what [`Certificate`] keeps.
#[derive(Default)]
struct Details<'a> {
    /// `extendedKeyUsage` is there and has `clientAuth`.
    client_auth: Option<bool>,
    basic_constraints: bool,
    path_length: Option<u64>,
    name_constraints: bool,
    unhandled_critical: bool,
    /// The content of the public key's `AlgorithmIdentifier`.
    key_algorithm: &'a [u8],
}

fn details(der: &[u8]) -> Result<Details<'_>, DerError> {
    let mut out = Details::default();
    let mut tbs = Der::new(der)
        .enter(der::SEQUENCE)?
        .enter(der::SEQUENCE)?;
    tbs.optional(context(0))?;
    // Serial, signature algorithm, issuer, validity, subject.
    for _ in 0..5 {
        tbs.any()?;
    }
    let mut key = tbs.enter(der::SEQUENCE)?;
    out.key_algorithm = key.expect(der::SEQUENCE)?.content;
    for tag in [0x81, 0x82] {
        tbs.optional(tag)?;
    }
    let Some(wrapper) = tbs.optional(context(3))? else {
        return Ok(out);
    };
    let mut list = Der::new(wrapper.content).enter(der::SEQUENCE)?;
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE)?;
        let oid = extension.expect(der::OID)?.content;
        let critical = extension
            .optional(der::BOOLEAN)?
            .is_some_and(|v| v.content.iter().any(|&b| b != 0));
        let value = extension.expect(der::OCTET_STRING)?.content;
        match oid {
            EXT_KEY_USAGE => {
                let mut uses = Der::new(value).enter(der::SEQUENCE)?;
                let mut found = false;
                while !uses.is_empty() {
                    found |= uses.expect(der::OID)?.content == CLIENT_AUTH;
                }
                out.client_auth = Some(found);
            }
            BASIC_CONSTRAINTS => {
                out.basic_constraints = true;
                let mut fields = Der::new(value).enter(der::SEQUENCE)?;
                fields.optional(der::BOOLEAN)?;
                out.path_length = fields.optional(der::INTEGER)?.map(|v| {
                    v.content
                        .iter()
                        .fold(0_u64, |n, &b| n.saturating_mul(256) + u64::from(b))
                });
            }
            NAME_CONSTRAINTS => out.name_constraints = true,
            oid => out.unhandled_critical |= critical && !HANDLED.contains(&oid),
        }
    }
    Ok(out)
}

/// A revocation list.
#[derive(Debug)]
pub struct Crl {
    der: Vec<u8>,
    issuer: Vec<u8>,
    last_update: Time,
    next_update: Option<Time>,
    /// The serial numbers, sorted.
    revoked: Vec<Vec<u8>>,
}

impl Crl {
    pub fn parse(bytes: &[u8]) -> Result<Crl, DerError> {
        let mut tbs = Der::new(bytes)
            .enter(der::SEQUENCE)?
            .enter(der::SEQUENCE)?;
        tbs.optional(der::INTEGER)?;
        tbs.expect(der::SEQUENCE)?;
        let issuer = tbs.expect(der::SEQUENCE)?.whole.to_vec();
        let time = |v: der::Value| Time {
            tag: v.tag,
            text: v.content.to_vec(),
        };
        let last_update = time(tbs.any()?);
        let mut next_update = None;
        if matches!(tbs.peek(), Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
            next_update = Some(time(tbs.any()?));
        }
        let mut revoked = Vec::new();
        if let Some(entries) = tbs.optional(der::SEQUENCE)? {
            let mut entries = Der::new(entries.content);
            while !entries.is_empty() {
                let mut entry = entries.enter(der::SEQUENCE)?;
                revoked.push(entry.expect(der::INTEGER)?.content.to_vec());
            }
        }
        revoked.sort();
        Ok(Crl {
            der: bytes.to_vec(),
            issuer,
            last_update,
            next_update,
            revoked,
        })
    }
}

/// What certificates are verified against.
#[derive(Debug)]
pub struct Trust {
    /// Of `ca-file` and `ca-verify-file`.
    pub certificates: Vec<Certificate>,
    /// Of `crl-file`; checked for every certificate of a chain when there is
    /// one.
    pub revocation_lists: Option<Vec<Crl>>,
    pub algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    /// `ssl-security-level`
    pub level: u8,
}

impl Trust {
    /// Whether `issuer`'s key made the signature of `der`.
    fn signed_by(&self, der: &[u8], issuer: &Certificate) -> bool {
        let (Ok(signed), Ok(issuer_details)) = (signed(der), details(&issuer.der)) else {
            return false;
        };
        self.algorithms
            .iter()
            .filter(|a| {
                a.signature_alg_id().as_ref() == signed.algorithm
                    && a.public_key_alg_id().as_ref() == issuer_details.key_algorithm
            })
            .any(|a| {
                a.verify_signature(&issuer.public_key.key, signed.body, signed.signature)
                    .is_ok()
            })
    }
}

/// The candidate that signed, a valid one before an expired one.
fn issuer_of<'a>(
    candidates: impl Iterator<Item = &'a Certificate>,
    subject: &Certificate,
    now: i64,
) -> Option<&'a Certificate> {
    let mut fallback = None;
    for candidate in candidates.filter(|c| c.issued(subject)) {
        if time_error(candidate, now).is_none() {
            return Some(candidate);
        }
        fallback.get_or_insert(candidate);
    }
    fallback
}

fn time_error(certificate: &Certificate, now: i64) -> Option<u32> {
    if unix_time(&certificate.not_before).is_none_or(|at| at > now) {
        return Some(CERT_NOT_YET_VALID);
    }
    unix_time(&certificate.not_after)
        .is_none_or(|at| at < now)
        .then_some(CERT_HAS_EXPIRED)
}

/// Verifies `leaf` with what else was `sent`. `report` is told of each error
/// with its depth and says whether to go on; false ends the verification,
/// which then has failed.
pub fn verify(
    trust: &Trust,
    leaf: &Certificate,
    sent: &[Certificate],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> bool {
    let sent = &sent[..sent.len().min(MAX_SENT)];
    let mut chain: Vec<&Certificate> = vec![leaf];
    // How many of the chain did not come from the trust store.
    let mut untrusted = 1;
    let trusted = |c: &Certificate| trust.certificates.iter().any(|t| t.der == c.der);
    let anchored = loop {
        let last = chain[chain.len() - 1];
        if last.self_signed() {
            break trusted(last);
        }
        if chain.len() > MAX_DEPTH {
            if !report(chain.len() - 1, CERT_CHAIN_TOO_LONG) {
                return false;
            }
            break false;
        }
        let fresh = |c: &&Certificate| chain.iter().all(|have| have.der != c.der);
        if let Some(issuer) = issuer_of(trust.certificates.iter().filter(fresh), last, now) {
            chain.push(issuer);
        } else if untrusted == chain.len()
            && let Some(issuer) = issuer_of(sent.iter().filter(fresh), last, now)
        {
            chain.push(issuer);
            untrusted += 1;
        } else {
            break false;
        }
    };
    let top = chain.len() - 1;
    if !anchored {
        let code = if chain[top].self_signed() {
            if top == 0 {
                DEPTH_ZERO_SELF_SIGNED_CERT
            } else {
                SELF_SIGNED_CERT_IN_CHAIN
            }
        } else if untrusted < chain.len() {
            UNABLE_TO_GET_ISSUER_CERT
        } else {
            UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        };
        if !report(top, code) {
            return false;
        }
    }
    check_extensions(&chain, report)
        && check_strength(trust, &chain, report)
        && check_revocation(trust, &chain, now, report)
        && check_signatures(trust, &chain, now, report)
}

/// The purpose (an SSL client), the CA bits and the path lengths.
fn check_extensions(chain: &[&Certificate], report: &mut dyn FnMut(usize, u32) -> bool) -> bool {
    // Certificates below, not counting self-issued ones.
    let mut below = 0;
    for (depth, certificate) in chain.iter().enumerate() {
        let Ok(details) = details(&certificate.der) else {
            return false;
        };
        if details.unhandled_critical && !report(depth, UNHANDLED_CRITICAL_EXTENSION) {
            return false;
        }
        // Name constraints are not evaluated, so they may not be relied on.
        if details.name_constraints && !report(depth, UNSUPPORTED_CONSTRAINT_TYPE) {
            return false;
        }
        let usage = certificate.key_usage;
        let wrong_purpose = details.client_auth == Some(false)
            || depth == 0
                && usage.is_some_and(|u| {
                    u & (KEY_USAGE_DIGITAL_SIGNATURE | KEY_USAGE_KEY_AGREEMENT) == 0
                });
        if wrong_purpose && !report(depth, INVALID_PURPOSE) {
            return false;
        }
        let self_issued = certificate.issuer.der == certificate.subject.der;
        if depth > 0 {
            let authority = if usage.is_some_and(|u| u & KEY_USAGE_CERT_SIGN == 0) {
                false
            } else if details.basic_constraints {
                certificate.ca
            } else {
                certificate.version == 1 && self_issued || usage.is_some()
            };
            if !authority && !report(depth, INVALID_CA) {
                return false;
            }
        }
        if depth > 1
            && details.path_length.is_some_and(|most| below > most + 1)
            && !report(depth, PATH_LENGTH_EXCEEDED)
        {
            return false;
        }
        below += u64::from(!self_issued);
    }
    true
}

fn check_strength(
    trust: &Trust,
    chain: &[&Certificate],
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> bool {
    if trust.level == 0 {
        return true;
    }
    for (depth, certificate) in chain.iter().enumerate() {
        let small = if depth == 0 {
            EE_KEY_TOO_SMALL
        } else {
            CA_KEY_TOO_SMALL
        };
        if weak(certificate, trust.level) && !report(depth, small) {
            return false;
        }
        // The signature of the anchor is not relied on.
        if depth + 1 < chain.len()
            && signed(&certificate.der).is_ok_and(|s| {
                let mut algorithm = Der::new(s.algorithm);
                algorithm
                    .expect(der::OID)
                    .is_ok_and(|oid| SHA1_SIGNATURES.contains(&oid.content))
            })
            && !report(depth, CA_MD_TOO_WEAK)
        {
            return false;
        }
    }
    true
}

fn check_revocation(
    trust: &Trust,
    chain: &[&Certificate],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> bool {
    let Some(lists) = &trust.revocation_lists else {
        return true;
    };
    for (depth, certificate) in chain.iter().enumerate() {
        let Some(list) = lists.iter().find(|l| l.issuer == certificate.issuer.der) else {
            if !report(depth, UNABLE_TO_GET_CRL) {
                return false;
            }
            continue;
        };
        let issuer = chain.get(depth + 1).copied().unwrap_or(certificate);
        let mut errors = Vec::new();
        if issuer
            .key_usage
            .is_some_and(|u| u & KEY_USAGE_CRL_SIGN == 0)
        {
            errors.push(KEYUSAGE_NO_CRL_SIGN);
        }
        if unix_time(&list.last_update).is_none_or(|at| at > now) {
            errors.push(CRL_NOT_YET_VALID);
        }
        if list
            .next_update
            .as_ref()
            .is_some_and(|t| unix_time(t).is_none_or(|at| at < now))
        {
            errors.push(CRL_HAS_EXPIRED);
        }
        if !trust.signed_by(&list.der, issuer) {
            errors.push(CRL_SIGNATURE_FAILURE);
        }
        if list.revoked.binary_search(&certificate.serial).is_ok() {
            errors.push(CERT_REVOKED);
        }
        for code in errors {
            if !report(depth, code) {
                return false;
            }
        }
    }
    true
}

/// Signatures and dates, from the top down.
fn check_signatures(
    trust: &Trust,
    chain: &[&Certificate],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> bool {
    let mut depth = chain.len() - 1;
    let mut issuer = chain[depth];
    // Whether the signature of the certificate at `depth` is to be checked.
    let mut check = false;
    if issuer.issuer.der != issuer.subject.der {
        if depth > 0 {
            depth -= 1;
            check = true;
        } else if !report(0, UNABLE_TO_VERIFY_LEAF_SIGNATURE) {
            return false;
        }
    }
    loop {
        let subject = chain[depth];
        if check && !trust.signed_by(&subject.der, issuer) && !report(depth, CERT_SIGNATURE_FAILURE)
        {
            return false;
        }
        if let Some(code) = time_error(subject, now)
            && !report(depth, code)
        {
            return false;
        }
        if depth == 0 {
            return true;
        }
        issuer = subject;
        depth -= 1;
        check = true;
    }
}
