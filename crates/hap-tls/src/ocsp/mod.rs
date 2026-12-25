//! OCSP responses, as far as loading a certificate reads them: the ID of the
//! certificate, the checks of a response, and whether a certificate is one to
//! be updated.
//! C: ssl_ocsp.c, ssl_sock.c: ssl_sock_load_ocsp()

mod ber;
mod response;
#[cfg(test)]
mod tests;

use sha1::{Digest, Sha1};

use crate::server::info::{DIGITAL_SIGNATURE, Info, KEY_CERT_SIGN};
use crate::server::names;
use crate::store::{CertificateData, Store};
use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Certificate, Time, moment};
use response::{Response, Status};

/// `id-sha1`, the only hash a certificate ID is made with here.
const SHA1: &[u8] = &[0x2b, 14, 3, 2, 26];
/// `OCSP_MAX_CERTID_ASN1_LENGTH`
const MAX_ID: usize = 128;
/// `OCSP_MAX_RESPONSE_TIME_SKEW`
const SKEW: i64 = 300;
/// `id-pe-authorityInfoAccess`
const AUTHORITY_INFORMATION: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
/// `id-ad-ocsp`
const ACCESS_OCSP: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];

/// `OCSP_CERTID` of a certificate and its issuer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CertId {
    name_hash: [u8; 20],
    key_hash: [u8; 20],
    /// The content of the serial number's INTEGER.
    serial: Vec<u8>,
}

impl CertId {
    /// `OCSP_cert_to_id()`; `None` when the encoding is longer than HAProxy
    /// keeps.
    pub fn new(certificate: &Certificate, issuer: &Certificate) -> Option<CertId> {
        // The fixed parts take 56 bytes, the serial two more than its digits.
        let length = certificate.serial.len() + 2 + 55;
        let length = length + if length < 128 { 2 } else { 3 };
        (length <= MAX_ID).then(|| CertId {
            name_hash: Sha1::digest(&certificate.issuer.der).into(),
            key_hash: Sha1::digest(&issuer.public_key.key).into(),
            serial: certificate.serial.clone(),
        })
    }
}

/// Whether `issuer` issued `subject` as `X509_check_issued()` sees it: by
/// names, key identifiers, kind of signature and key usage.
pub fn check_issued(issuer: &Certificate, subject: &Certificate) -> bool {
    let (Ok(issuer), Ok(subject)) = (Info::new(issuer.clone()), Info::new(subject.clone())) else {
        return false;
    };
    let usage = if subject.proxy {
        DIGITAL_SIGNATURE
    } else {
        KEY_CERT_SIGN
    };
    issuer.issued(&subject) && !issuer.may_not(usage)
}

/// `ssl_sock_load_ocsp_response()`: the checks of a response before it is
/// kept, in the order of C. `id` is the certificate it has to be about; `now`
/// is in seconds since 1970. The result is when it is no longer of use.
pub fn check_response(bytes: &[u8], id: &CertId, now: i64) -> Result<i64, String> {
    let response = Response::parse(bytes).map_err(|_| "Unable to parse OCSP response")?;
    if !response.successful {
        return Err("OCSP response status not successful".into());
    }
    let singles = response
        .singles()
        .map_err(|_| "Failed to get basic response from OCSP Response")?;
    let single = match &singles[..] {
        [single] => single,
        [] => return Err("Failed to get OCSP single response".into()),
        more => {
            return Err(format!(
                "OCSP response ignored because contains multiple single responses ({})",
                more.len()
            ));
        }
    };
    if single.status == Status::Unknown {
        return Err("OCSP single response: certificate status is unknown".into());
    }
    let Some(next_update) = &single.next_update else {
        return Err("OCSP single response: missing nextupdate".into());
    };
    let expires = current(&single.this_update, next_update, now)
        .ok_or("OCSP single response: no longer valid.")?;
    let read = &single.id;
    if read.algorithm != SHA1
        || read.name_hash != id.name_hash
        || read.key_hash != id.key_hash
        || read.serial != id.serial
    {
        return Err(
            "OCSP single response: Certificate ID does not match certificate and issuer".into(),
        );
    }
    let expires = expires - SKEW;
    if expires < now {
        return Err(
            "OCSP single response: no longer valid. Must be valid during at least 300s.".into(),
        );
    }
    Ok(expires)
}

/// `OCSP_check_validity()` with a tolerance of five minutes: `next_update` in
/// seconds since 1970 when the times are in order.
fn current(this_update: &[u8], next_update: &[u8], now: i64) -> Option<i64> {
    // `X509_cmp_time()` takes one form alone.
    let time = |text: &[u8]| {
        let strict = text.len() == 15
            && text.last() == Some(&b'Z')
            && text[..14].iter().all(u8::is_ascii_digit);
        strict
            .then(|| {
                let time = Time {
                    tag: der::GENERALIZED_TIME,
                    text: text.to_vec(),
                };
                moment(&time).map(|(seconds, _)| seconds)
            })
            .flatten()
    };
    let this = time(this_update)?;
    let next = time(next_update)?;
    (this <= now + SKEW && next > now - SKEW && next_update >= this_update).then_some(next)
}

/// The first address of an OCSP responder that a certificate names,
/// `X509_get1_ocsp()`; `None` without one.
pub fn responder(certificate: &Certificate) -> Option<Vec<u8>> {
    let mut found = None;
    for (oid, value) in extensions(certificate).ok()? {
        if oid != AUTHORITY_INFORMATION {
            continue;
        }
        // Twice is as good as unreadable to OpenSSL.
        if found.is_some() {
            return None;
        }
        found = Some(value);
    }
    let addresses = access(&found?).ok()?;
    addresses.into_iter().next()
}

/// The identifier and the value of an extension.
type Extension = (Vec<u8>, Vec<u8>);

/// Those of a certificate.
fn extensions(certificate: &Certificate) -> Result<Vec<Extension>, DerError> {
    let mut tbs = Der::new(&certificate.der)
        .enter(der::SEQUENCE)?
        .enter(der::SEQUENCE)?;
    let mut out = Vec::new();
    while !tbs.is_empty() {
        let field = tbs.any()?;
        if field.tag != context(3) {
            continue;
        }
        let mut list = Der::new(field.content).enter(der::SEQUENCE)?;
        while !list.is_empty() {
            let mut extension = list.enter(der::SEQUENCE)?;
            let oid = extension.expect(der::OID)?.content.to_vec();
            extension.optional(der::BOOLEAN)?;
            let value = extension.expect(der::OCTET_STRING)?.content.to_vec();
            out.push((oid, value));
        }
    }
    Ok(out)
}

/// The OCSP addresses of an authority information access.
fn access(value: &[u8]) -> Result<Vec<Vec<u8>>, DerError> {
    let mut descriptions = Der::new(value).enter(der::SEQUENCE)?;
    let mut out = Vec::new();
    while !descriptions.is_empty() {
        let mut description = descriptions.enter(der::SEQUENCE)?;
        let method = description.expect(der::OID)?.content;
        let location = description.any()?;
        description.end()?;
        let location = names::list(location.whole)?.pop();
        if method == ACCESS_OCSP
            && let Some(name) = location.filter(|n| n.kind == names::URI)
            && !name.value.is_empty()
            && !name.value.contains(&0)
        {
            out.push(name.value);
        }
    }
    Ok(out)
}

/// What loading a certificate into a TLS context does about OCSP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instance {
    /// No response and nothing to fetch one with.
    Nothing,
    /// The certificate has an entry, by this ID.
    Entry(CertId),
    /// There is something to do and no ID to do it with.
    Impossible,
}

/// The start of `ssl_sock_load_ocsp()`. `update` is whether responses are to
/// be fetched for this certificate; `loaded` whether one has been read for it
/// before; an address of `limit` bytes or more is as good as none.
pub fn instance(data: &CertificateData, update: bool, loaded: bool, limit: usize) -> Instance {
    let certificate = &data.certificate;
    if data.ocsp_response.is_none() && !loaded {
        let address = responder(certificate).filter(|a| a.len() < limit);
        if !update || address.is_none() {
            return Instance::Nothing;
        }
    }
    let issuer = data
        .chain
        .iter()
        .find(|c| check_issued(c, certificate))
        .or(data.ocsp_issuer.as_ref());
    match issuer.and_then(|issuer| CertId::new(certificate, issuer)) {
        Some(id) => Instance::Entry(id),
        None => Instance::Impossible,
    }
}

/// What putting a certificate into the context of a `bind` line says and does
/// about OCSP.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Why the response of the file is ignored: a warning of its own.
    pub ignored: Option<String>,
    /// What the line that loads the certificate is warned about.
    pub warning: Option<Vec<u8>>,
    /// Responses are to be fetched for it.
    pub update: bool,
}

impl Store {
    /// `ssl_sock_load_ocsp()` for the certificate kept under `path`, with the
    /// `ocsp-update` of its line. A response is read once: C frees it after
    /// an instance has its entry, and says no more about it.
    pub fn load_ocsp(
        &mut self,
        path: &[u8],
        data: &CertificateData,
        update: Option<bool>,
        now: i64,
    ) -> Outcome {
        let update = update.unwrap_or(self.options.ocsp_update);
        let loaded = self.ocsp_loaded.contains(path);
        let mut out = Outcome::default();
        match instance(data, update, loaded, self.options.buffer_size) {
            Instance::Nothing => {}
            Instance::Entry(id) => {
                if !loaded {
                    out.ignored = data
                        .ocsp_response
                        .as_ref()
                        .and_then(|response| check_response(response, &id, now).err());
                    self.ocsp_loaded.insert(path.to_vec());
                }
                out.update = update && !self.options.ocsp_update_disabled;
            }
            Instance::Impossible => {
                let what: [&[u8]; 3] = if data.ocsp_response.is_some() {
                    [
                        b" '",
                        path,
                        b".ocsp' is present and activates OCSP but it is impossible to compute \
                          the OCSP certificate ID (maybe the issuer could not be found)'.\n",
                    ]
                } else {
                    [
                        b" '",
                        path,
                        b"' has an OCSP auto-update set to 'on' but an error occurred (maybe the \
                          OCSP URI or the issuer could not be found)'.\n",
                    ]
                };
                out.warning = Some(what.concat());
            }
        }
        out
    }
}

/// The response that a handshake staples for a certificate, when the checks
/// let it be kept, and the time after which it is stapled no more.
pub fn staple(data: &CertificateData, now: i64) -> Option<(&[u8], i64)> {
    let response = data.ocsp_response.as_deref()?;
    let Instance::Entry(id) = instance(data, false, false, usize::MAX) else {
        return None;
    };
    let expires = check_response(response, &id, now).ok()?;
    Some((response, expires))
}
