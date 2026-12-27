//! What ACME does with the certificates which the commands change too.
//! C: acme.c: acme_update_certificate(), and its walks through `ckchs_tree`

use std::sync::Arc;

use hap_tls::store::{Parts, PayloadKind, Report, Stored};
use hap_tls::x509::Certificate as X509;
use parking_lot::MutexGuard;

use super::commit::{self, What};
use super::state::{Lock, State};
use crate::runtime::Shared;

/// The lock on the certificates, to look at those of `acme`.
pub(crate) struct Certificates {
    lock: Lock,
}

/// One certificate which names an `acme` section.
pub(crate) struct Renewed<'a> {
    pub name: &'a [u8],
    pub described: &'a Stored,
    pub parts: &'a Parts,
    pub certificate: &'a X509,
}

/// `None` while a command is at work with the certificates.
pub(crate) fn certificates(shared: &Arc<Shared>) -> Option<Certificates> {
    Lock::take(shared).map(|lock| Certificates { lock })
}

/// Takes the lock and never gives it back.
pub(crate) fn keep_locked(shared: &Arc<Shared>) {
    std::mem::forget(Lock::take(shared));
}

pub(crate) struct List<'a>(MutexGuard<'a, State>);

impl Certificates {
    pub fn state(&self) -> List<'_> {
        List(self.lock.state())
    }
}

impl List<'_> {
    /// By name.
    pub fn renewed(&self) -> impl Iterator<Item = Renewed<'_>> {
        self.0.certificates.iter().filter_map(|(name, c)| {
            c.described.acme.as_ref()?;
            Some(Renewed {
                name,
                described: &c.described,
                parts: &c.parts,
                certificate: c.parts.certificate.as_ref()?,
            })
        })
    }

    /// The description and parts of a certificate, whether it names an `acme`
    /// section or not.
    pub fn certificate(&self, name: &[u8]) -> Option<(&Stored, &Parts)> {
        let found = self.0.certificates.get(name)?;
        Some((&found.described, &found.parts))
    }
}

/// Takes the certificate the CA sent, `pem`, into `parts`, which have the key,
/// and puts them in the place of the certificate `name`, everywhere it is
/// used or nowhere. The error is what C says.
pub(crate) fn install(
    shared: &Arc<Shared>,
    name: &[u8],
    pem: &[u8],
    parts: &mut Parts,
) -> Result<(), Vec<u8>> {
    let locked = Lock::take(shared);
    let mut loaded = parts.clone();
    let mut reports: Vec<Report> = Vec::new();
    {
        // Without the lock C loads all the same, and finds that out next.
        let mut state = shared.tls.certificates.state();
        let files = state.files.clone();
        state.store.load_payload(
            &*files,
            name,
            PayloadKind::Pem,
            pem,
            &mut loaded,
            &mut reports,
        )?;
    }
    for report in reports {
        let text = report.message.strip_suffix(b"\n");
        commit::warn(shared, text.unwrap_or(&report.message));
    }
    // The key is ours, whatever came along with the certificate.
    loaded.key = parts.key.take();
    *parts = loaded;
    let Some(lock) = locked else {
        return Err(b"couldn't get the certificate lock!".to_vec());
    };
    if !lock.state().certificates.contains_key(name) {
        return Err(b"couldn't find the previous certificate to update".to_vec());
    }
    let data = parts.complete().map(Arc::new);
    let what = What::Certificate {
        path: name.to_vec(),
        parts: Box::new(parts.clone()),
        data,
    };
    commit::now(lock, what)
}
