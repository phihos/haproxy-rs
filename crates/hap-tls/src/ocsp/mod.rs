//! OCSP responses, as far as loading a certificate reads them: the ID of the
//! certificate, the checks of a response, and whether a certificate is one to
//! be updated.
//! C: ssl_ocsp.c, ssl_sock.c: ssl_sock_load_ocsp()

mod ber;
mod certificate;
mod print;
mod response;
mod table;
#[cfg(test)]
mod tests;
mod verify;

use sha1::{Digest, Sha1};

use crate::server::info::{DIGITAL_SIGNATURE, Info, KEY_CERT_SIGN};
use crate::server::names;
use crate::store::{CertificateData, Options, Store};
use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Certificate, Time, moment};
pub use print::{certid_text, response_text};
use response::Response;
pub use response::Status;
pub use table::{
    Due, Held, Job, KEY_LENGTH, Key, ServeRef, Source, StoreRef, Table, UpdateInfo, key,
};
pub use verify::verify_response;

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
    /// `OCSP_cert_to_id()`, whatever the length.
    pub fn of(certificate: &Certificate, issuer: &Certificate) -> CertId {
        CertId {
            name_hash: Sha1::digest(&certificate.issuer.der).into(),
            key_hash: Sha1::digest(&issuer.public_key.key).into(),
            serial: certificate.serial.clone(),
        }
    }

    /// `OCSP_cert_to_id()`; `None` when the encoding is longer than HAProxy
    /// keeps.
    pub fn new(certificate: &Certificate, issuer: &Certificate) -> Option<CertId> {
        // The fixed parts take 56 bytes, the serial two more than its digits.
        let length = certificate.serial.len() + 2 + 55;
        let length = length + if length < 128 { 2 } else { 3 };
        (length <= MAX_ID).then(|| CertId::of(certificate, issuer))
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

/// `ocsp_check_error`, as far as the checks of a response give one.
pub mod code {
    pub const VERIFY_FAILED: u32 = 1;
    pub const CERT_UNKNOWN: u32 = 2;
    pub const RESPONSE_INVALID: u32 = 3;
    pub const SIGNATURE_FAILURE: u32 = 4;
    pub const HAS_EXPIRED: u32 = 6;
    pub const NO_RESPONSE: u32 = 7;
    pub const NO_ISSUER: u32 = 8;
    pub const WRONG_ID: u32 = 9;
    pub const MEMORY: u32 = 10;
    pub const TIMEOUT: u32 = 11;
}

/// Why a response is refused.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub message: String,
    pub code: u32,
}

impl Refused {
    fn new(message: impl Into<String>, code: u32) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }
}

/// A response which has passed the first checks of
/// `ssl_sock_load_ocsp_response()`.
pub(crate) struct Checked {
    /// The identifier it is about, as `i2d_OCSP_CERTID()` writes it.
    pub id: Vec<u8>,
    /// When it is no longer of use, in seconds since 1970; it is kept even
    /// when that has passed, see [`late`].
    pub expires: i64,
}

/// `ssl_sock_load_ocsp_response()` up to where the response is copied. `id`
/// is the certificate it has to be about, `now` seconds since 1970. `status`
/// is told what the response says as soon as that is known.
pub(crate) fn read(
    bytes: &[u8],
    id: Option<&CertId>,
    now: i64,
    status: &mut Option<Status>,
) -> Result<Checked, Refused> {
    use code::{CERT_UNKNOWN, HAS_EXPIRED, RESPONSE_INVALID, VERIFY_FAILED, WRONG_ID};
    let response = Response::parse(bytes)
        .map_err(|_| Refused::new("Unable to parse OCSP response", VERIFY_FAILED))?;
    if response.status() != 0 {
        return Err(Refused::new(
            "OCSP response status not successful",
            CERT_UNKNOWN,
        ));
    }
    let basic = response.basic().map_err(|_| {
        Refused::new(
            "Failed to get basic response from OCSP Response",
            CERT_UNKNOWN,
        )
    })?;
    let single = match &basic.singles[..] {
        [single] => single,
        [] => {
            return Err(Refused::new(
                "Failed to get OCSP single response",
                CERT_UNKNOWN,
            ));
        }
        more => {
            return Err(Refused::new(
                format!(
                    "OCSP response ignored because contains multiple single responses ({})",
                    more.len()
                ),
                VERIFY_FAILED,
            ));
        }
    };
    *status = Some(single.status);
    if single.status == Status::Unknown {
        return Err(Refused::new(
            "OCSP single response: certificate status is unknown",
            CERT_UNKNOWN,
        ));
    }
    let Some(next_update) = &single.next_update else {
        return Err(Refused::new(
            "OCSP single response: missing nextupdate",
            RESPONSE_INVALID,
        ));
    };
    let expires = current(&single.this_update, next_update, now)
        .ok_or_else(|| Refused::new("OCSP single response: no longer valid.", HAS_EXPIRED))?;
    let read = &single.id;
    if let Some(id) = id
        && (read.algorithm != SHA1
            || read.name_hash != id.name_hash
            || read.key_hash != id.key_hash
            || read.serial != id.serial)
    {
        return Err(Refused::new(
            "OCSP single response: Certificate ID does not match certificate and issuer",
            WRONG_ID,
        ));
    }
    Ok(Checked {
        id: read.encode(),
        expires: expires - SKEW,
    })
}

/// The checks of what a responder answers about a client's certificate:
/// `ssl_ocsp_check_response()` with its issuer alone, and what loading it
/// checks. `status` is told what it says as soon as that is known; the error
/// is an `ocsp_check_error`.
pub fn check_client_response(
    bytes: &[u8],
    issuer: &Certificate,
    id: &CertId,
    now: i64,
    status: &mut Option<Status>,
) -> Result<(), u32> {
    verify_response(bytes, &[], Some(issuer), now).map_err(|why| why.code)?;
    let checked = read(bytes, Some(id), now, status).map_err(|why| why.code)?;
    late(checked.expires, now).map_err(|why| why.code)
}

/// The last check, which a response fails after it has been kept.
pub(crate) fn late(expires: i64, now: i64) -> Result<(), Refused> {
    if expires < now {
        return Err(Refused::new(
            "OCSP single response: no longer valid. Must be valid during at least 300s.",
            code::HAS_EXPIRED,
        ));
    }
    Ok(())
}

/// All the checks of a response about `id`: when it is no longer of use.
pub fn check_response(bytes: &[u8], id: &CertId, now: i64) -> Result<i64, String> {
    let checked = read(bytes, Some(id), now, &mut None).map_err(|why| why.message)?;
    late(checked.expires, now).map_err(|why| why.message)?;
    Ok(checked.expires)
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

/// What putting a certificate into the context of a `bind` line says and does
/// about OCSP.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Why the response of the file is ignored: a warning of its own.
    pub ignored: Option<String>,
    /// What the line that loads the certificate is warned about.
    pub warning: Option<Vec<u8>>,
    /// The order of updates may have changed.
    pub scheduled: bool,
}

impl Store {
    /// `ssl_sock_load_ocsp()` for the certificate kept under `path`, with the
    /// `ocsp-update` of its line. A response is loaded once: C frees it after
    /// an instance has its entry, and says no more about it.
    pub fn load_ocsp(
        &self,
        path: &[u8],
        data: &CertificateData,
        update: Option<bool>,
        now: i64,
    ) -> Outcome {
        load(&self.ocsp, &self.options, path, data, update, now)
    }
}

/// See [`Store::load_ocsp`].
fn load(
    table: &Table,
    options: &Options,
    path: &[u8],
    data: &CertificateData,
    update: Option<bool>,
    now: i64,
) -> Outcome {
    let update = update.unwrap_or(options.ocsp_update);
    // The first `ocsp-update on` makes the task (`ocsp_update_init()`), also
    // for a certificate which cannot be asked about.
    if update && !options.ocsp_update_disabled {
        table.enable();
    }
    let certificate = &data.certificate;
    let response = data.ocsp.response();
    let mut held = data.ocsp.key();
    // An address which does not fit in a buffer is as good as none.
    let uri = responder(certificate)
        .filter(|a| a.len() < options.buffer_size)
        .unwrap_or_default();
    let mut out = Outcome::default();
    if response.is_none() && held.is_none() && (!update || uri.is_empty()) {
        return out;
    }
    let from_chain = data.chain.iter().find(|c| check_issued(c, certificate));
    let issuer = from_chain.or(data.ocsp_issuer.as_ref());
    let id = issuer.and_then(|issuer| CertId::new(certificate, issuer));
    let mut new = false;
    if held.is_none()
        && let Some(id) = &id
    {
        let source = Source {
            path: path.to_vec(),
            uri,
            issuer: from_chain.is_none().then(|| issuer.cloned()).flatten(),
            chain: data.chain.clone(),
        };
        if let Some((entry, created)) = table.attach(&id.encode(), source) {
            new = created;
            held = Some(*entry.key());
            data.ocsp.set_entry(entry);
        }
    }
    let (Some(key), Some(id)) = (held, id) else {
        let what: [&[u8]; 3] = if response.is_some() {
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
        return out;
    };
    if let Some(response) = response {
        let loaded = table.load(&response, Some(&key), Some(&id), now, &mut None);
        out.ignored = loaded.err().map(|why| why.message);
        data.ocsp.consumed();
    }
    if update {
        table.schedule(&key, new, now);
        out.scheduled = true;
    }
    out
}

impl CertId {
    /// `i2d_OCSP_CERTID()` of what `OCSP_cert_to_id()` makes with SHA-1.
    pub fn encode(&self) -> Vec<u8> {
        response::CertIdRead {
            algorithm: SHA1.to_vec(),
            parameters: Some(vec![0x05, 0]),
            name_hash: self.name_hash.to_vec(),
            key_hash: self.key_hash.to_vec(),
            serial: self.serial.clone(),
        }
        .encode()
    }
}

/// An `OCSP_REQUEST` for the one certificate that `id`, DER, names.
pub fn request_der(id: &[u8]) -> Vec<u8> {
    let list = response::tlv(0x30, &response::tlv(0x30, id));
    response::tlv(0x30, &response::tlv(0x30, &list))
}
