//! Certificates on demand (`acme` sections, RFC 8555). C: acme.c
//!
//! One task, on the first thread, renews what is about to expire and runs the
//! tasks that `acme renew` asks for, one for a certificate at most. A task
//! works on a copy of the certificate, with a key of its own; only a
//! certificate which every `bind` line that uses it can serve takes the place
//! of the old one.
//!
//! For `http-01` the token goes into the map of the section, from which a
//! rule of the configuration serves it. For `dns-01` and `dns-persist-01` the
//! task says which record it wants, and waits for the operator, a delay or the
//! record itself ([`dns`]).
//!
//! # What bounds memory
//!
//! The registry has one entry for a certificate at most, which is removed when
//! its task ends ([`Running`]), as are the tokens it put into the map. A task
//! holds at most a buffer of each answer, and at most a thousand
//! authorizations for each of five tries. Its lookups leave the resolver when
//! they have all ended, or with the task.
//!
//! A task waits as long as C's does, for instance for `acme challenge_ready`.
//! That is one task and one stream at most for a certificate. A soft stop waits for the streams and not for the tasks.

mod challenge;
mod dns;
mod fits;
mod jws;
mod messages;
mod progress;
pub(crate) mod schedule;
mod task;

use std::collections::btree_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use hap_config::sections::acme::{AcmeSection, new_key};
use hap_tls::jose::{SigningKey, certificate_request};
use hap_tls::store::key::{self, PassPhrases};
use hap_tls::store::{Parts, Stored};
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::spawn_local;

use crate::cli::acme_store;
use crate::runtime::Shared;

/// `LOG_NOTICE`
const NOTICE: u8 = 5;

/// How often the certificates are looked at.
const PERIOD: Duration = Duration::from_secs(12 * 60 * 60);

pub(crate) use progress::NotReady;
use progress::{Progress, Registry, Section};

/// A certificate's place in the registry, given up when its task ends.
struct Running {
    tasks: Registry,
    name: Vec<u8>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.tasks.lock().remove(&self.name);
    }
}

/// What the runtime keeps for ACME.
pub(crate) struct Acme {
    /// The sections of the configuration.
    sections: Vec<Arc<Section>>,
    /// `acme.scheduler auto`
    pub(crate) scheduler: bool,
    tasks: Registry,
    /// Tasks on their way to the first thread.
    start: mpsc::UnboundedSender<task::Task>,
    started: Mutex<Option<mpsc::UnboundedReceiver<task::Task>>>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Acme")
    }
}

impl Acme {
    pub fn new(sections: &[AcmeSection], scheduler: bool) -> Acme {
        let (start, started) = mpsc::unbounded_channel();
        Acme {
            sections: sections
                .iter()
                .map(|s| Arc::new(Section::new(s.clone())))
                .collect(),
            scheduler,
            tasks: Registry::default(),
            start,
            started: Mutex::new(Some(started)),
        }
    }

    /// Whether something renews the certificates on its own.
    pub(crate) fn has_scheduler(&self) -> bool {
        self.scheduler && !self.sections.is_empty()
    }

    pub fn running(&self, certificate: &[u8]) -> bool {
        self.tasks.lock().contains_key(certificate)
    }

    /// `acme challenge_ready`: how many challenges are still to be.
    pub fn challenge_ready(&self, certificate: &[u8], domain: &[u8]) -> Result<usize, NotReady> {
        progress::challenge_ready(&self.tasks, certificate, domain)
    }
}

/// `send_log()` of no proxy.
fn log(shared: &Shared, level: u8, parts: &[&[u8]]) {
    let mut line = parts.concat();
    line.push(b'\n');
    shared.logs.send_global(level, &line, shared.local_time);
}

/// Starts what runs on the first thread.
pub(crate) fn start(shared: &Arc<Shared>) {
    if shared.acme.sections.is_empty() {
        return;
    }
    let Some(mut started) = shared.acme.started.lock().take() else {
        return;
    };
    let tasks = shared.clone();
    spawn_local(async move {
        while let Some(task) = started.recv().await {
            spawn_local(task.run(tasks.clone()));
        }
    });
    if shared.acme.scheduler {
        spawn_local(scheduler(shared.clone()));
    }
}

/// Renews every certificate that is about to expire, now and every twelve
/// hours. C: `acme_scheduler()`
async fn scheduler(shared: Arc<Shared>) {
    loop {
        let Some(certificates) = acme_store::certificates(&shared) else {
            crate::runtime::timer::sleep(Duration::from_millis(10)).await;
            continue;
        };
        for certificate in certificates.state().renewed() {
            if schedule::will_expire(certificate.certificate) {
                crate::trace::acme::scheduled(&shared);
                if let Err(why) = start_task(
                    &shared,
                    certificate.name,
                    certificate.described,
                    certificate.parts,
                ) {
                    let parts = [b"acme: ", certificate.name, b": ", &why, b" Aborting."];
                    log(&shared, NOTICE, &parts);
                }
            }
        }
        drop(certificates);
        crate::runtime::timer::sleep(PERIOD).await;
    }
}

struct NoPhrase;

impl PassPhrases for NoPhrase {
    fn next(&mut self, _: usize) -> Option<Vec<u8>> {
        None
    }
}

/// `domains` or `ips` as C splits them: at commas, without the blanks after
/// them, and with nothing after a comma at the end.
fn names(list: Option<&[u8]>) -> Vec<Vec<u8>> {
    let Some(mut rest) = list else {
        return Vec::new();
    };
    let mut names = Vec::new();
    loop {
        let end = rest.iter().position(|&c| c == b',').unwrap_or(rest.len());
        names.push(rest[..end].to_vec());
        rest = rest.get(end + 1..).unwrap_or_default();
        let blanks = rest.iter().take_while(|&&c| c == b' ').count();
        rest = &rest[blanks..];
        if rest.is_empty() {
            return names;
        }
    }
}

/// Starts the task that renews the certificate `name`. The error is what C
/// says. C: `acme_start_task()`
pub(crate) fn start_task(
    shared: &Arc<Shared>,
    name: &[u8],
    described: &Stored,
    parts: &Parts,
) -> Result<(), Vec<u8>> {
    let failed = |why: &[u8]| Err([why, b"Can't start the ACME client."].concat());
    if described.domains.is_none() && described.ips.is_none() {
        return failed(b"No 'domains' or 'ips' were configured for certificate. ");
    }
    let section = shared
        .acme
        .sections
        .iter()
        .find(|s| Some(&s.config.name[..]) == described.acme.as_deref());
    let Some(section) = section else {
        let why = [b"No ACME configuration found for file '", name, b"'."].concat();
        return failed(&why);
    };
    let progress = Arc::new(Progress::new(section.clone()));
    match shared.acme.tasks.lock().entry(name.to_vec()) {
        Entry::Occupied(_) => {
            let why = [b"Task already exists for '", name, b"' certificate.\n"].concat();
            return failed(&why);
        }
        Entry::Vacant(free) => free.insert(progress.clone()),
    };
    let running = Running {
        tasks: shared.acme.tasks.clone(),
        name: name.to_vec(),
    };
    let mut parts = parts.clone();
    let config = &section.config;
    if !config.reuse_key {
        let pem = new_key(config.key).map_err(|why| [why.as_bytes(), b"\n"].concat());
        let pem = match pem {
            Ok(pem) => pem,
            Err(why) => return failed(&why),
        };
        let key = pem.and_then(|pem| key::read(&pem, &mut NoPhrase).ok());
        let Some(key) = key else {
            return failed(b"Can't generate a private key.\n");
        };
        parts.key = Some(key);
    }
    let domains = names(described.domains.as_deref());
    let ips = names(described.ips.as_deref());
    let request = parts.key.as_ref().and_then(|key| {
        let domains: Vec<&[u8]> = domains.iter().map(|n| &n[..]).collect();
        let ips: Vec<&[u8]> = ips.iter().map(|n| &n[..]).collect();
        certificate_request(&SigningKey::new(key), &domains, &ips)
    });
    let Some(request) = request else {
        return failed(b"Can't generate a CSR.");
    };
    let Some(account) = config.account.as_ref().map(SigningKey::new) else {
        return failed(b"");
    };
    log(
        shared,
        NOTICE,
        &[b"acme: ", name, b": Starting update of the certificate."],
    );
    let task = task::Task::new(running, progress, account, parts, request, domains, ips);
    crate::trace::acme::started(shared, task.traced(task::State::Resources, false), name);
    let _ = shared.acme.start.send(task);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_split_as_c_splits_them() {
        let split = |text: &[u8]| names(Some(text));
        assert_eq!(split(b"a, b"), [b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(split(b"a,"), [b"a".to_vec()]);
        assert_eq!(split(b"a,,"), [b"a".to_vec(), Vec::new()]);
        assert_eq!(split(b""), [Vec::<u8>::new()]);
        assert!(names(None).is_empty());
    }
}
