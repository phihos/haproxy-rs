//! Verifying a peer's certificate as `X509_verify_cert()` does, with its
//! error numbers in the order it reports them, since `ca-ignore-err` and
//! `crt-ignore-err` go by number and depth.
//! C: ssl_sock.c: ssl_sock_bind_verifycbk()
//! C (OpenSSL 3.5): x509_vfy.c: build_chain(), check_trust(),
//! check_extensions(), check_auth_level(), check_revocation(),
//! internal_verify(), check_name_constraints(); x509_trust.c: obj_trust()

use std::sync::Arc;

use rustls_pki_types::SignatureVerificationAlgorithm;

use super::crl::{self, Crl};
use super::info::{self, ALL_REASONS, Info, Signature, signature_kind};
use super::resources::{self, Fault};
use crate::crypto::signed;
use crate::store::security::weak;
use crate::x509::{Algorithm, Certificate};

pub const UNSPECIFIED: u32 = 1;
pub const UNABLE_TO_GET_ISSUER_CERT: u32 = 2;
pub const UNABLE_TO_GET_CRL: u32 = 3;
pub const UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY: u32 = 6;
pub const CERT_SIGNATURE_FAILURE: u32 = 7;
pub const CRL_SIGNATURE_FAILURE: u32 = 8;
pub const CERT_NOT_YET_VALID: u32 = 9;
pub const CERT_HAS_EXPIRED: u32 = 10;
pub const CRL_NOT_YET_VALID: u32 = 11;
pub const CRL_HAS_EXPIRED: u32 = 12;
pub const ERROR_IN_CERT_NOT_BEFORE_FIELD: u32 = 13;
pub const ERROR_IN_CERT_NOT_AFTER_FIELD: u32 = 14;
pub const ERROR_IN_CRL_LAST_UPDATE_FIELD: u32 = 15;
pub const ERROR_IN_CRL_NEXT_UPDATE_FIELD: u32 = 16;
pub const DEPTH_ZERO_SELF_SIGNED_CERT: u32 = 18;
pub const SELF_SIGNED_CERT_IN_CHAIN: u32 = 19;
pub const UNABLE_TO_GET_ISSUER_CERT_LOCALLY: u32 = 20;
pub const UNABLE_TO_VERIFY_LEAF_SIGNATURE: u32 = 21;
pub const CERT_CHAIN_TOO_LONG: u32 = 22;
pub const CERT_REVOKED: u32 = 23;
pub const PATH_LENGTH_EXCEEDED: u32 = 25;
pub const INVALID_PURPOSE: u32 = 26;
pub const CERT_REJECTED: u32 = 28;
pub const KEYUSAGE_NO_CERTSIGN: u32 = 32;
pub const UNHANDLED_CRITICAL_EXTENSION: u32 = 34;
pub const KEYUSAGE_NO_CRL_SIGN: u32 = 35;
pub const UNHANDLED_CRITICAL_CRL_EXTENSION: u32 = 36;
pub const PROXY_CERTIFICATES_NOT_ALLOWED: u32 = 40;
pub const INVALID_EXTENSION: u32 = 41;
pub const DIFFERENT_CRL_SCOPE: u32 = 44;
pub const UNNESTED_RESOURCE: u32 = 46;
pub const EE_KEY_TOO_SMALL: u32 = 66;
pub const CA_KEY_TOO_SMALL: u32 = 67;
pub const CA_MD_TOO_WEAK: u32 = 68;
pub const INVALID_CA: u32 = 79;
pub const EC_KEY_EXPLICIT_PARAMS: u32 = 94;

/// The depth OpenSSL stops at.
const MAX_DEPTH: usize = 100;
/// What a peer may send and still be looked at.
pub const MAX_SENT: usize = 100;
/// The bits each security level asks of a signature.
const LEVELS: [u32; 5] = [80, 112, 128, 192, 256];

/// What the certificate is presented for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Client,
    Server,
    /// The signer of an OCSP response (`X509_PURPOSE_OCSP_HELPER`), which
    /// asks nothing of the certificate itself and trusts no settings.
    Responder,
}

impl Purpose {
    fn oid(self) -> &'static [u8] {
        match self {
            Purpose::Client => info::OID_CLIENT_AUTH,
            Purpose::Server => info::OID_SERVER_AUTH,
            Purpose::Responder => info::OID_ANY_PURPOSE,
        }
    }

    /// `check_purpose_ssl_client()` and `check_purpose_ssl_server()`
    fn allows(self, certificate: &Info, leaf: bool) -> bool {
        if self == Purpose::Responder {
            return leaf || certificate.authority() != 0;
        }
        let extended = match self {
            Purpose::Client => info::CLIENT_AUTH,
            _ => info::SERVER_AUTH | info::GATED,
        };
        if certificate.purposes.is_some_and(|p| p & extended == 0) {
            return false;
        }
        if !leaf {
            let authority = certificate.authority();
            let netscape = certificate.netscape.unwrap_or(0);
            return authority != 0 && (authority != 5 || netscape & info::NS_SSL_CA != 0);
        }
        let (usage, netscape) = match self {
            Purpose::Client => (
                info::DIGITAL_SIGNATURE | info::KEY_AGREEMENT,
                info::NS_SSL_CLIENT,
            ),
            _ => (
                info::DIGITAL_SIGNATURE | info::KEY_ENCIPHERMENT | info::KEY_AGREEMENT,
                info::NS_SSL_SERVER,
            ),
        };
        !certificate.may_not(usage) && certificate.netscape.is_none_or(|n| n & netscape != 0)
    }
}

/// What certificates are verified against.
#[derive(Debug)]
pub struct Trust {
    /// Of `ca-file`, `ca-verify-file` and `crl-file`.
    pub certificates: Arc<[Arc<Info>]>,
    /// Their revocation lists, when there is a `crl-file`; every certificate
    /// of a chain is then checked.
    pub revocation_lists: Option<Arc<[Arc<Crl>]>>,
    pub algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    /// `ssl-security-level`
    pub level: u8,
    pub purpose: Purpose,
}

/// What the auxiliary settings of an anchor say.
#[derive(PartialEq, Eq)]
enum Trusted {
    Yes,
    Rejected,
    Untrusted,
}

impl Trust {
    /// Whether `issuer`'s key made `signature`.
    fn signed_by(&self, signature: &Signature, issuer: &Info) -> bool {
        let listed = || {
            self.algorithms
                .iter()
                .filter(|a| {
                    a.signature_alg_id().as_ref() == signature.algorithm
                        && a.public_key_alg_id().as_ref() == issuer.key_algorithm
                })
                .any(|a| {
                    a.verify_signature(
                        &issuer.certificate.public_key.key,
                        &signature.body,
                        &signature.bytes,
                    )
                    .is_ok()
                })
        };
        // `X509_verify()` wants the same algorithm inside and outside.
        signature.consistent
            && (listed()
                || signed(
                    &signature.algorithm,
                    &issuer.key_algorithm,
                    &issuer.certificate.public_key.key,
                    &signature.body,
                    &signature.bytes,
                ))
    }

    /// `obj_trust()`, `compatible` saying whether a self-signed certificate
    /// without settings is trusted for itself.
    fn settings(&self, certificate: &Info, compatible: bool) -> Trusted {
        let wanted = |uses: &[Vec<u8>]| {
            uses.iter()
                .any(|u| u == self.purpose.oid() || u == info::OID_ANY_PURPOSE)
        };
        if let Some(settings) = &certificate.certificate.trust_settings
            && self.purpose != Purpose::Responder
        {
            if wanted(&settings.rejected) {
                return Trusted::Rejected;
            }
            if let Some(trusted) = &settings.trusted {
                return if wanted(trusted) {
                    Trusted::Yes
                } else {
                    Trusted::Rejected
                };
            }
        }
        if compatible && certificate.self_signed() {
            Trusted::Yes
        } else {
            Trusted::Untrusted
        }
    }
}

/// `X509_cmp_time()` of the two dates: what is wrong at `now`, both of
/// which are reported.
fn time_errors(certificate: &Info, now: i64) -> impl Iterator<Item = u32> {
    let certificate = &certificate.certificate;
    let before = match crl::moment(&certificate.not_before) {
        None => Some(ERROR_IN_CERT_NOT_BEFORE_FIELD),
        Some(at) => (at > now).then_some(CERT_NOT_YET_VALID),
    };
    let after = match crl::moment(&certificate.not_after) {
        None => Some(ERROR_IN_CERT_NOT_AFTER_FIELD),
        Some(at) => (at <= now).then_some(CERT_HAS_EXPIRED),
    };
    before.into_iter().chain(after)
}

/// The candidate that signed: a valid one, else the one that expires last
/// (`get0_best_issuer_sk()`).
fn issuer_of<'a>(
    candidates: impl Iterator<Item = &'a Info>,
    subject: &Info,
    now: i64,
) -> Option<&'a Info> {
    let mut fallback: Option<&Info> = None;
    for candidate in candidates.filter(|c| c.issued(subject)) {
        if time_errors(candidate, now).next().is_none() {
            return Some(candidate);
        }
        let end = |c: &Info| crl::moment(&c.certificate.not_after);
        if fallback.is_none_or(|f| end(candidate) > end(f)) {
            fallback = Some(candidate);
        }
    }
    fallback
}

/// One verification.
struct Run<'a, 'r> {
    trust: &'a Trust,
    now: i64,
    report: &'r mut dyn FnMut(usize, u32) -> bool,
    /// `ctx->error`: the last one reported.
    last: u32,
    chain: Vec<&'a Info>,
    /// How many of the chain did not come from the trust store.
    untrusted: usize,
}

impl<'a> Run<'a, '_> {
    /// `verify_cb_cert()`: true to go on.
    fn fail(&mut self, depth: usize, code: u32) -> bool {
        self.last = code;
        (self.report)(depth, code)
    }

    fn fail_if(&mut self, wrong: bool, depth: usize, code: u32) -> bool {
        !wrong || self.fail(depth, code)
    }

    /// `check_trust()` of what the store has added from `from` on. `None`
    /// ends it.
    fn check_trust(&mut self, from: usize) -> Option<bool> {
        for depth in from..self.chain.len() {
            match self.trust.settings(self.chain[depth], true) {
                Trusted::Yes => return Some(true),
                Trusted::Rejected => {
                    return self.fail(depth, CERT_REJECTED).then_some(false);
                }
                Trusted::Untrusted => {}
            }
        }
        Some(false)
    }

    fn build(&mut self, sent: &'a [Info]) -> bool {
        let trust = self.trust;
        let mut from_peer = !sent.is_empty();
        let mut anchored = false;
        loop {
            let current = self.chain[self.chain.len() - 1];
            // Trusted first.
            let found = (self.chain.len() <= MAX_DEPTH + 1)
                .then(|| {
                    issuer_of(
                        trust.certificates.iter().map(AsRef::as_ref),
                        current,
                        self.now,
                    )
                })
                .flatten();
            if let Some(issuer) = found {
                let mut added = None;
                if !current.self_signed() {
                    added = Some(self.chain.len());
                    self.chain.push(issuer);
                } else if current.certificate.der == issuer.certificate.der {
                    // The trusted copy takes its place.
                    self.untrusted = self.chain.len() - 1;
                    self.chain[self.untrusted] = issuer;
                    added = Some(self.untrusted);
                }
                if let Some(from) = added {
                    from_peer = false;
                    match self.check_trust(from) {
                        None => return false,
                        Some(true) => {
                            anchored = true;
                            break;
                        }
                        Some(false) if !issuer.self_signed() => continue,
                        Some(false) => {}
                    }
                }
            }
            if !from_peer {
                break;
            }
            let current = self.chain[self.chain.len() - 1];
            let fresh = |c: &&Info| {
                current.self_issued() && self.chain.len() == 1
                    || self
                        .chain
                        .iter()
                        .all(|have| have.certificate.der != c.certificate.der)
            };
            let next = (!current.self_signed() && self.chain.len() <= MAX_DEPTH + 1)
                .then(|| issuer_of(sent.iter().filter(fresh), current, self.now))
                .flatten();
            match next {
                Some(issuer) => {
                    self.chain.push(issuer);
                    self.untrusted += 1;
                }
                None => from_peer = false,
            }
        }
        if anchored {
            return true;
        }
        let top = self.chain.len() - 1;
        let code = match self.last {
            // A preliminary error has become final.
            0 if top > MAX_DEPTH => CERT_CHAIN_TOO_LONG,
            0 if self.chain[top].self_signed() => {
                if top == 0 {
                    DEPTH_ZERO_SELF_SIGNED_CERT
                } else {
                    SELF_SIGNED_CERT_IN_CHAIN
                }
            }
            0 if self.untrusted < self.chain.len() => UNABLE_TO_GET_ISSUER_CERT,
            0 => UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
            earlier => earlier,
        };
        self.fail(top, code)
    }

    /// The extensions, the purpose and the path lengths.
    fn check_extensions(&mut self) -> bool {
        // Intermediates below, not counting self-issued ones.
        let mut below = 0;
        let count = self.chain.len();
        for depth in 0..count {
            let certificate = self.chain[depth];
            let leaf = depth == 0;
            let authority = certificate.authority();
            let not_ca = !leaf && (authority == 0 || depth + 1 < count && authority != 1);
            let key = certificate.certificate.public_key.algorithm;
            let good = self.fail_if(
                certificate.unhandled_critical,
                depth,
                UNHANDLED_CRITICAL_EXTENSION,
            ) && self.fail_if(certificate.proxy, depth, PROXY_CERTIFICATES_NOT_ALLOWED)
                && self.fail_if(not_ca, depth, INVALID_CA)
                && self.fail_if(count > 1 && key == Algorithm::Unknown, depth, UNSPECIFIED)
                && self.fail_if(
                    count > 1 && certificate.explicit_curve,
                    depth,
                    EC_KEY_EXPLICIT_PARAMS,
                );
            if !good {
                return false;
            }
            // For what came from the store its settings come first.
            let said = if depth >= self.untrusted {
                self.trust.settings(certificate, false)
            } else {
                Trusted::Untrusted
            };
            let wrong_purpose = match said {
                Trusted::Yes => false,
                Trusted::Rejected => true,
                // OpenSSL lets an invalid certificate through here.
                Trusted::Untrusted => {
                    !certificate.invalid && !self.trust.purpose.allows(certificate, leaf)
                }
            };
            let too_long = depth > 1 && certificate.path_length.is_some_and(|most| below > most);
            if !self.fail_if(wrong_purpose, depth, INVALID_PURPOSE)
                || !self.fail_if(too_long, depth, PATH_LENGTH_EXCEEDED)
            {
                return false;
            }
            below += u64::from(!leaf && !certificate.self_issued());
        }
        true
    }

    fn check_auth_level(&mut self) -> bool {
        let level = usize::from(self.trust.level.min(5));
        if level == 0 {
            return true;
        }
        for depth in 0..self.chain.len() {
            let certificate = self.chain[depth];
            let weak_key = depth > 0 && key_too_small(certificate, self.trust.level);
            // The signature of the anchor is not relied on.
            let weak_signature = depth + 1 < self.chain.len()
                && signature_kind(&certificate.signature.algorithm)
                    .is_none_or(|(_, bits)| bits < LEVELS[level - 1]);
            if !self.fail_if(weak_key, depth, CA_KEY_TOO_SMALL)
                || !self.fail_if(weak_signature, depth, CA_MD_TOO_WEAK)
            {
                return false;
            }
        }
        true
    }

    fn check_revocation(&mut self) -> bool {
        let Some(lists) = &self.trust.revocation_lists else {
            return true;
        };
        (0..self.chain.len()).all(|depth| self.check_certificate(lists, depth))
    }

    /// `check_cert()`: false to end.
    fn check_certificate(&mut self, lists: &[Arc<Crl>], depth: usize) -> bool {
        let certificate = self.chain[depth];
        if certificate.self_signed() || certificate.proxy {
            return true;
        }
        let mut covered = 0;
        while covered != ALL_REASONS {
            let Some(found) = crl::choose(lists, &self.chain, depth, covered, self.now) else {
                return self.fail(depth, UNABLE_TO_GET_CRL);
            };
            let before = covered;
            covered = found.reasons;
            if !self.check_list(&found, depth) {
                return false;
            }
            // `cert_crl()`
            let list = found.list;
            if !self.fail_if(list.critical, depth, UNHANDLED_CRITICAL_CRL_EXTENSION)
                || !self.fail_if(list.revokes(certificate), depth, CERT_REVOKED)
            {
                return false;
            }
            if covered == before {
                return self.fail(depth, UNABLE_TO_GET_CRL);
            }
        }
        true
    }

    /// `check_crl()`
    fn check_list(&mut self, found: &crl::Scored, depth: usize) -> bool {
        let list = found.list;
        let issuer = self.chain[found.issuer];
        let good = self.fail_if(issuer.may_not(info::CRL_SIGN), depth, KEYUSAGE_NO_CRL_SIGN)
            && self.fail_if(found.score & crl::SCOPE == 0, depth, DIFFERENT_CRL_SCOPE);
        if !good {
            return false;
        }
        if found.score & crl::TIME == 0 {
            let last = match crl::moment(&list.last_update) {
                None => Some(ERROR_IN_CRL_LAST_UPDATE_FIELD),
                Some(at) => (at > self.now).then_some(CRL_NOT_YET_VALID),
            };
            if let Some(code) = last
                && !self.fail(depth, code)
            {
                return false;
            }
            let next = list
                .next_update
                .as_ref()
                .and_then(|t| match crl::moment(t) {
                    None => Some(ERROR_IN_CRL_NEXT_UPDATE_FIELD),
                    Some(at) => (at <= self.now).then_some(CRL_HAS_EXPIRED),
                });
            if let Some(code) = next
                && !self.fail(depth, code)
            {
                return false;
            }
        }
        let unknown = issuer.certificate.public_key.algorithm == Algorithm::Unknown;
        if unknown {
            return self.fail(depth, UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY);
        }
        let forged = !self.trust.signed_by(&list.signature, issuer);
        self.fail_if(forged, depth, CRL_SIGNATURE_FAILURE)
    }

    /// Signatures and dates, from the top down (`internal_verify()`).
    fn check_signatures(&mut self) -> bool {
        let mut depth = self.chain.len() - 1;
        let mut issuer = self.chain[depth];
        // Whether the certificate at `depth` is not its own issuer.
        let mut below = false;
        if !issuer.issued(issuer) {
            if depth > 0 {
                depth -= 1;
                below = true;
            } else if !self.fail(0, UNABLE_TO_VERIFY_LEAF_SIGNATURE) {
                return false;
            }
        }
        loop {
            let subject = self.chain[depth];
            if below {
                let at = depth + 1;
                if !self.fail_if(
                    issuer.may_not(info::KEY_CERT_SIGN),
                    at,
                    KEYUSAGE_NO_CERTSIGN,
                ) {
                    return false;
                }
                let good = if issuer.certificate.public_key.algorithm == Algorithm::Unknown {
                    self.fail(at, UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY)
                } else {
                    let forged = !self.trust.signed_by(&subject.signature, issuer);
                    self.fail_if(forged, depth, CERT_SIGNATURE_FAILURE)
                };
                if !good {
                    return false;
                }
            }
            for code in time_errors(subject, self.now) {
                if !self.fail(depth, code) {
                    return false;
                }
            }
            if depth == 0 {
                return true;
            }
            issuer = subject;
            depth -= 1;
            below = true;
        }
    }

    fn check_name_constraints(&mut self) -> bool {
        let count = self.chain.len();
        for depth in (0..count).rev() {
            let certificate = self.chain[depth];
            if depth != 0 && certificate.self_issued() {
                continue;
            }
            for above in (depth + 1..count).rev() {
                let Some(rules) = &self.chain[above].name_constraints else {
                    continue;
                };
                let mut found = rules.check(certificate);
                let host_named = certificate
                    .alt_names
                    .iter()
                    .any(|n| n.kind == super::names::DNS);
                if found.is_ok() && depth == 0 && !host_named {
                    found = rules.check_common_names(certificate);
                }
                if let Err(code) = found
                    && !self.fail(depth, code)
                {
                    return false;
                }
            }
        }
        true
    }

    /// The delegations of RFC 3779, `X509v3_asid_validate_path()` and then
    /// `X509v3_addr_validate_path()`.
    fn check_resources(&mut self) -> bool {
        let numbers: Vec<_> = self.chain.iter().map(|c| c.numbers.as_ref()).collect();
        let blocks: Vec<_> = self.chain.iter().map(|c| c.blocks.as_ref()).collect();
        let mut complain = |depth, fault| {
            let code = match fault {
                Fault::Form => INVALID_EXTENSION,
                Fault::Unnested => UNNESTED_RESOURCE,
            };
            self.fail(depth, code)
        };
        resources::check_numbers(&numbers, &mut complain)
            && resources::check_blocks(&blocks, &mut complain)
    }
}

/// `check_key_level()`: a key nothing is known of is too small.
fn key_too_small(certificate: &Info, level: u8) -> bool {
    let key = certificate.certificate.public_key.algorithm;
    matches!(key, Algorithm::Unknown | Algorithm::Other) || weak(&certificate.certificate, level)
}

/// Verifies `leaf` with what else was `sent`. `report` is told of each error
/// with its depth and says whether to go on; false ends the verification,
/// which then has failed.
pub fn verify(
    trust: &Trust,
    leaf: &Info,
    sent: &[Info],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> bool {
    verify_chain(trust, leaf, sent, now, report).0
}

/// [`verify`], with the end of the chain which was built whatever came of it:
/// the first certificate which issued itself, else the last
/// (`ssl_sock_get_verified_chain_root()`).
pub fn verify_chain<'a>(
    trust: &'a Trust,
    leaf: &'a Info,
    sent: &'a [Info],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> (bool, &'a Info) {
    let (good, chain) = run(trust, leaf, sent, now, report);
    let root = chain.iter().find(|c| c.self_signed());
    (good, root.or(chain.last()).copied().unwrap_or(leaf))
}

/// The chain that [`verify_chain`] builds for `leaf`, from it upwards, if
/// there is nothing wrong with it (`X509_STORE_CTX_get1_chain()`).
pub fn verified_chain<'a>(
    trust: &'a Trust,
    leaf: &'a Info,
    sent: &'a [Info],
    now: i64,
) -> Option<Vec<&'a Info>> {
    let (good, chain) = run(trust, leaf, sent, now, &mut |_, _| false);
    good.then_some(chain)
}

fn run<'a>(
    trust: &'a Trust,
    leaf: &'a Info,
    sent: &'a [Info],
    now: i64,
    report: &mut dyn FnMut(usize, u32) -> bool,
) -> (bool, Vec<&'a Info>) {
    let mut run = Run {
        trust,
        now,
        report,
        last: 0,
        chain: vec![leaf],
        untrusted: 1,
    };
    let small = trust.level > 0 && key_too_small(leaf, trust.level);
    let good = run.fail_if(small, 0, EE_KEY_TOO_SMALL)
        && run.build(sent)
        && run.check_extensions()
        && run.check_auth_level()
        && run.check_revocation()
        && run.check_signatures()
        && run.check_name_constraints()
        && run.check_resources();
    (good, run.chain)
}

/// A certificate which OpenSSL would have decoded.
pub fn info(der: &[u8]) -> Option<Info> {
    Info::new(Certificate::parse(der).ok()?).ok()
}
