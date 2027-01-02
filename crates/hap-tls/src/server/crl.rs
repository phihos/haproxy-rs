//! Revocation lists: what is read of one, which of those of an issuer counts
//! for a certificate, and what is wrong with it.
//! C (OpenSSL 3.5): x_crl.c: crl_cb(), setup_idp(), crl_set_issuers(),
//! def_crl_lookup(); x509_vfy.c: check_cert(), get_crl_sk(),
//! get_crl_score(), crl_akid_check(), crl_crldp_check(), check_crl()

use std::sync::Arc;

use super::info::{self, ALL_REASONS, AuthorityKey, Info, PointName, Signature};
use super::names::{self, GeneralName};
use crate::x509::der::{self, Der, DerError, Value, context};
use crate::x509::{Time, unix_time};

const REASON: &[u8] = &[0x55, 0x1d, 21];
const DELTA: &[u8] = &[0x55, 0x1d, 27];
/// `crlNumber`
const NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
const ISSUING_POINT: &[u8] = &[0x55, 0x1d, 28];
const CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1d, 29];
const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 35];
const ENUMERATED: u8 = 0x0a;
/// `removeFromCRL`
const REMOVE: u8 = 8;

/// `issuingDistributionPoint`
#[derive(Clone, Debug, Default)]
struct IssuingPoint {
    name: Option<PointName>,
    only_users: bool,
    only_authorities: bool,
    only_attributes: bool,
    indirect: bool,
    reasons: Option<u16>,
    /// `IDP_INVALID`
    invalid: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    serial: Vec<u8>,
    removed: bool,
    /// Of `certificateIssuer`, which holds until the next one.
    issuers: Option<Vec<Vec<u8>>>,
}

/// What a list is told from others by in the context of a session: its issuer
/// as it is encoded, and the content of its number, if it has just one which
/// can be read.
pub fn identity(list: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let mut list = Der::new(list).enter(der::SEQUENCE).ok()?;
    let mut tbs = list.enter(der::SEQUENCE).ok()?;
    tbs.optional(der::INTEGER).ok()?;
    tbs.expect(der::SEQUENCE).ok()?;
    let issuer = tbs.expect(der::SEQUENCE).ok()?.whole.to_vec();
    tbs.any().ok()?;
    if matches!(tbs.peek(), Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
        tbs.any().ok()?;
    }
    tbs.optional(der::SEQUENCE).ok()?;
    let number = tbs.optional(context(0)).ok()?.and_then(|wrapper| {
        let list = Der::new(wrapper.content).expect(der::SEQUENCE).ok()?;
        let extensions = extensions(list.content).ok()?;
        let mut found = extensions.iter().filter(|e| e.oid == NUMBER);
        let only = found.next().filter(|_| found.next().is_none())?;
        let number = Der::new(only.value).expect(der::INTEGER).ok()?;
        Some(number.content.to_vec())
    });
    Some((issuer, number))
}

/// A revocation list.
#[derive(Clone, Debug)]
pub struct Crl {
    pub issuer: Vec<u8>,
    pub last_update: Time,
    pub next_update: Option<Time>,
    revoked: Vec<Entry>,
    point: Option<IssuingPoint>,
    authority_key: Option<AuthorityKey>,
    delta: bool,
    /// Some critical extension, of the list or of an entry, is not handled.
    pub critical: bool,
    pub signature: Signature,
}

struct Extension<'a> {
    oid: &'a [u8],
    critical: bool,
    value: &'a [u8],
}

/// The extensions of a list or entry.
fn extensions(list: &[u8]) -> Result<Vec<Extension<'_>>, DerError> {
    let mut list = Der::new(list);
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE)?;
        let oid = extension.expect(der::OID)?.content;
        let critical = extension
            .optional(der::BOOLEAN)?
            .is_some_and(|v| v.content.iter().any(|&b| b != 0));
        let value = extension.expect(der::OCTET_STRING)?.content;
        extension.end()?;
        out.push(Extension {
            oid,
            critical,
            value,
        });
    }
    Ok(out)
}

fn issuing_point(value: &[u8], issuer: &[u8]) -> Result<IssuingPoint, DerError> {
    let mut outer = Der::new(value);
    let mut fields = Der::new(outer.expect(der::SEQUENCE)?.content);
    outer.end()?;
    let mut out = IssuingPoint::default();
    if let Some(wrapped) = fields.optional(context(0))? {
        // A relative name is put under the issuer's.
        out.name = Some(match info::point_name(wrapped.content)? {
            PointName::Relative(set) => PointName::Relative([issuer, &set].concat()),
            full => full,
        });
    }
    let set = |v: Value| v.content.iter().any(|&b| b != 0);
    out.only_users = fields.optional(0x81)?.is_some_and(set);
    out.only_authorities = fields.optional(0x82)?.is_some_and(set);
    out.reasons = fields.optional(0x83)?.map(|v| info::reasons(v.content));
    out.indirect = fields.optional(0x84)?.is_some_and(set);
    out.only_attributes = fields.optional(0x85)?.is_some_and(set);
    fields.end()?;
    let kinds = [out.only_users, out.only_authorities, out.only_attributes]
        .iter()
        .filter(|&&b| b)
        .count();
    // Nothing but the extension itself needs a name.
    let nothing = kinds == 0 && !out.indirect && out.reasons.is_none();
    out.invalid = kinds > 1 || nothing && out.name.is_none();
    Ok(out)
}

impl Crl {
    pub fn parse(bytes: &[u8]) -> Result<Crl, DerError> {
        let signature = info::signed(bytes, |fields| {
            fields.optional(der::INTEGER)?;
            Ok(())
        })?;
        let mut tbs = Der::new(&signature.body).enter(der::SEQUENCE)?;
        tbs.optional(der::INTEGER)?;
        tbs.expect(der::SEQUENCE)?;
        let issuer = names::directory(tbs.expect(der::SEQUENCE)?.whole)?;
        let time = |v: Value| Time {
            tag: v.tag,
            text: v.content.to_vec(),
        };
        let last_update = time(tbs.any()?);
        let mut next_update = None;
        if matches!(tbs.peek(), Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
            next_update = Some(time(tbs.any()?));
        }
        let mut entries = None;
        if let Some(list) = tbs.optional(der::SEQUENCE)? {
            entries = Some(list.content);
        }
        let mut out = Crl {
            issuer,
            last_update,
            next_update,
            revoked: Vec::new(),
            point: None,
            authority_key: None,
            delta: false,
            critical: false,
            signature: signature.clone(),
        };
        if let Some(wrapper) = tbs.optional(context(0))? {
            out.read_extensions(Der::new(wrapper.content).expect(der::SEQUENCE)?.content)?;
        }
        if let Some(entries) = entries {
            out.read_entries(entries)?;
        }
        Ok(out)
    }

    /// One that cannot be read, or that is there twice, counts as absent.
    fn read_extensions(&mut self, list: &[u8]) -> Result<(), DerError> {
        let extensions = extensions(list)?;
        let only = |wanted: &[u8]| {
            let mut found = extensions.iter().filter(|e| e.oid == wanted);
            found.next().filter(|_| found.next().is_none())
        };
        self.point = only(ISSUING_POINT).and_then(|e| issuing_point(e.value, &self.issuer).ok());
        self.authority_key = only(AUTHORITY_KEY_ID).and_then(|e| info::authority_key(e.value).ok());
        self.delta = only(DELTA).is_some_and(|e| Der::new(e.value).expect(der::INTEGER).is_ok());
        // The number of a list is not handled when it is critical.
        self.critical |= extensions
            .iter()
            .any(|e| e.critical && ![ISSUING_POINT, AUTHORITY_KEY_ID, DELTA].contains(&e.oid));
        Ok(())
    }

    fn read_entries(&mut self, content: &[u8]) -> Result<(), DerError> {
        let mut entries = Der::new(content);
        let mut issuers = None;
        // Past an extension that cannot be read, no entry's are looked at.
        let mut unreadable = false;
        while !entries.is_empty() {
            let mut entry = entries.enter(der::SEQUENCE)?;
            let serial = entry.expect(der::INTEGER)?.content.to_vec();
            entry.any()?;
            let mut removed = false;
            if unreadable {
                issuers = None;
            }
            if let Some(list) = entry.optional(der::SEQUENCE)?
                && !unreadable
            {
                let extensions = extensions(list.content)?;
                let only = |wanted: &[u8]| {
                    let mut found = extensions.iter().filter(|e| e.oid == wanted);
                    let first = found.next();
                    match (first, found.next()) {
                        (first, None) => Ok(first),
                        _ => Err(()),
                    }
                };
                let named = only(CERTIFICATE_ISSUER).and_then(|e| {
                    e.map(|e| {
                        Der::new(e.value)
                            .expect(der::SEQUENCE)
                            .and_then(|v| names::list(v.content))
                            .map_err(drop)
                    })
                    .transpose()
                });
                match named {
                    Ok(None) => {}
                    Ok(Some(found)) => {
                        let found = found.into_iter().filter(|n| n.kind == names::DIRECTORY);
                        issuers = Some(found.map(|n| n.value).collect());
                    }
                    Err(()) => {
                        issuers = None;
                        unreadable = true;
                    }
                }
                let reason = only(REASON).and_then(|e| {
                    e.map(|e| Der::new(e.value).expect(ENUMERATED).map_err(drop))
                        .transpose()
                });
                match reason {
                    Ok(reason) if !unreadable => {
                        removed = reason.is_some_and(|r| r.content == [REMOVE]);
                    }
                    _ => unreadable = true,
                }
                if !unreadable {
                    self.critical |= extensions
                        .iter()
                        .any(|e| e.critical && e.oid != CERTIFICATE_ISSUER);
                }
            }
            self.revoked.push(Entry {
                serial,
                removed,
                issuers: issuers.clone(),
            });
        }
        self.revoked.sort_by(|a, b| a.serial.cmp(&b.serial));
        Ok(())
    }

    /// Whether the list revokes the certificate, `def_crl_lookup()`.
    pub fn revokes(&self, certificate: &Info) -> bool {
        let serial = &certificate.certificate.serial;
        let from = self.revoked.partition_point(|e| e.serial < *serial);
        self.revoked[from..]
            .iter()
            .take_while(|e| e.serial == *serial)
            .find(|e| match &e.issuers {
                Some(issuers) => issuers.contains(&certificate.issuer),
                None => certificate.issuer == self.issuer,
            })
            .is_some_and(|e| !e.removed)
    }
}

const NOCRITICAL: u32 = 0x100;
pub const SCOPE: u32 = 0x080;
pub const TIME: u32 = 0x040;
const ISSUER_NAME: u32 = 0x020;
const ISSUER_CERT: u32 = 0x018;
const SAME_PATH: u32 = 0x008;
const AKID: u32 = 0x004;

/// Whether `lastUpdate` and `nextUpdate` bracket `now`, `check_crl_time()`
/// without its messages.
fn in_time(list: &Crl, now: i64) -> bool {
    moment(&list.last_update).is_some_and(|at| at <= now)
        && list
            .next_update
            .as_ref()
            .is_none_or(|t| moment(t).is_some_and(|at| at > now))
}

/// The time of a certificate or list, `None` for what `X509_cmp_time()` does
/// not take: it wants the seconds and `Z`.
pub fn moment(time: &Time) -> Option<i64> {
    let digits = match time.tag {
        der::UTC_TIME => 12,
        der::GENERALIZED_TIME => 14,
        _ => return None,
    };
    let strict = time.text.len() == digits + 1
        && time.text.last() == Some(&b'Z')
        && time.text[..digits].iter().all(u8::is_ascii_digit);
    strict.then(|| unix_time(time)).flatten()
}

/// Whether two distribution point names have something in common,
/// `idp_check_dp()`. A relative name of a certificate stands under `issuer`.
fn same_point(
    of_certificate: Option<&PointName>,
    of_list: Option<&PointName>,
    issuer: &[u8],
) -> bool {
    let (Some(a), Some(b)) = (of_certificate, of_list) else {
        return true;
    };
    let named = |names: &[GeneralName], wanted: &[u8]| {
        names
            .iter()
            .any(|n| n.kind == names::DIRECTORY && n.value == wanted)
    };
    match (a, b) {
        (PointName::Relative(set), PointName::Relative(full)) => [issuer, set].concat() == *full,
        (PointName::Relative(set), PointName::Full(names)) => named(names, &[issuer, set].concat()),
        (PointName::Full(names), PointName::Relative(full)) => named(names, full),
        (PointName::Full(a), PointName::Full(b)) => a.iter().any(|n| b.contains(n)),
    }
}

/// Whether the certificate is in the scope of the list, and for which
/// reasons (`crl_crldp_check()`).
fn scope(certificate: &Info, list: &Crl, score: u32) -> Option<u16> {
    let point = list.point.as_ref();
    let authority = certificate.constraints == Some(true);
    if point.is_some_and(|p| {
        p.only_attributes || authority && p.only_users || !authority && p.only_authorities
    }) {
        return None;
    }
    let reasons = point.and_then(|p| p.reasons).unwrap_or(ALL_REASONS);
    for distribution in &certificate.points {
        let ours = match &distribution.list_issuer {
            None => score & ISSUER_NAME != 0,
            Some(names) => names
                .iter()
                .any(|n| n.kind == names::DIRECTORY && n.value == list.issuer),
        };
        if !ours {
            continue;
        }
        // `crldp_full_name()`
        let named = distribution
            .list_issuer
            .iter()
            .flatten()
            .find(|n| n.kind == names::DIRECTORY);
        let under = named.map_or(&certificate.issuer, |n| &n.value);
        let matches =
            point.is_none_or(|p| same_point(distribution.name.as_ref(), p.name.as_ref(), under));
        if matches {
            return Some(reasons & distribution.reasons);
        }
    }
    let unnamed = point.is_none_or(|p| p.name.is_none());
    (unnamed && score & ISSUER_NAME != 0).then_some(reasons)
}

/// A list with its score for a certificate of a chain.
pub struct Scored<'a> {
    pub list: &'a Crl,
    pub score: u32,
    /// The certificate of the chain that signed it.
    pub issuer: usize,
    /// The reasons covered with it.
    pub reasons: u16,
}

/// `get_crl_score()`, `None` for a list that cannot be used for the
/// certificate at `depth`.
fn score<'a>(
    list: &'a Crl,
    chain: &[&Info],
    depth: usize,
    covered: u16,
    now: i64,
) -> Option<Scored<'a>> {
    let certificate = chain[depth];
    let point = list.point.as_ref();
    if point.is_some_and(|p| p.invalid || p.indirect || p.reasons.is_some())
        || list.delta
        || certificate.issuer != list.issuer
    {
        return None;
    }
    let mut score = ISSUER_NAME;
    if !list.critical {
        score |= NOCRITICAL;
    }
    if in_time(list, now) {
        score |= TIME;
    }
    // `crl_akid_check()`
    let next = (depth + 1).min(chain.len() - 1);
    let key = list.authority_key.as_ref();
    let issuer = if chain[next].has_key(key) {
        score |= AKID | ISSUER_CERT;
        next
    } else {
        let above = (next + 1..chain.len())
            .find(|&at| chain[at].subject == list.issuer && chain[at].has_key(key))?;
        score |= AKID | SAME_PATH;
        above
    };
    let mut reasons = covered;
    if let Some(found) = scope(certificate, list, score) {
        if found & !covered == 0 {
            return None;
        }
        reasons |= found;
        score |= SCOPE;
    }
    Some(Scored {
        list,
        score,
        issuer,
        reasons,
    })
}

/// The list to check the certificate at `depth` with: the highest score, and
/// of equal ones the newest (`get_crl_sk()`).
pub fn choose<'a>(
    lists: &'a [Arc<Crl>],
    chain: &[&Info],
    depth: usize,
    covered: u16,
    now: i64,
) -> Option<Scored<'a>> {
    let mut best: Option<Scored<'a>> = None;
    for list in lists {
        let Some(found) = score(list, chain, depth, covered, now) else {
            continue;
        };
        let better = best.as_ref().is_none_or(|best| {
            found.score > best.score
                || found.score == best.score
                    && moment(&found.list.last_update)
                        .zip(moment(&best.list.last_update))
                        .is_some_and(|(new, old)| new > old)
        });
        if better {
            best = Some(found);
        }
    }
    best
}
