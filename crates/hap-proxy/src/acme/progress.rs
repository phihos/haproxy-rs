//! What of a running task the command line and scripts see and change: the
//! readiness of its challenges.
//! C: acme.c: acme_challenge_ready()

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use hap_config::sections::acme::{AcmeSection, ready};
use parking_lot::Mutex;
use tokio::sync::Notify;

/// An `acme` section at run time.
pub(super) struct Section {
    pub config: AcmeSection,
    /// `cond_ready`: what a challenge waits for. The checks of
    /// `dns-persist-01` change it for every later task of the section, as C
    /// does.
    cond: AtomicU8,
}

impl Section {
    pub fn new(config: AcmeSection) -> Section {
        let cond = AtomicU8::new(config.challenge_ready);
        Section { config, cond }
    }

    pub fn cond(&self) -> u8 {
        self.cond.load(Ordering::Relaxed)
    }

    pub fn set_cond(&self, cond: u8) {
        self.cond.store(cond, Ordering::Relaxed);
    }
}

/// The readiness of one authorization.
#[derive(Debug, Default)]
pub(super) struct Readiness {
    /// The name it is for, empty until the server has said it.
    pub dns: Vec<u8>,
    pub wildcard: bool,
    /// [`ready`] bits.
    pub ready: u8,
}

#[derive(Debug, Default)]
pub(super) struct State {
    /// As the task's authorizations.
    pub list: Vec<Readiness>,
    /// The task waits for the command line.
    pub cli_wait: bool,
}

pub(super) struct Progress {
    pub section: Arc<Section>,
    pub state: Mutex<State>,
    pub wake: Notify,
}

impl Progress {
    pub fn new(section: Arc<Section>) -> Progress {
        Progress {
            section,
            state: Mutex::default(),
            wake: Notify::new(),
        }
    }

    /// Whether every condition holds for every authorization.
    pub fn all_ready(&self) -> bool {
        let cond = self.section.cond();
        let state = self.state.lock();
        state.list.iter().fold(cond, |all, a| all & a.ready) == cond
    }

    /// Whether the command line has to say more.
    pub fn wants_cli(&self) -> bool {
        let cond = self.section.cond();
        let state = self.state.lock();
        let all = state.list.iter().fold(cond, |all, a| all & a.ready);
        cond & ready::CLI != 0 && all & ready::CLI == 0
    }
}

/// The running tasks, by certificate (`acme_tasks`).
pub(super) type Registry = Arc<Mutex<BTreeMap<Vec<u8>, Arc<Progress>>>>;

/// Why there is nothing to say ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotReady {
    /// No task runs for the certificate.
    Certificate,
    /// It waits for no such name.
    Domain,
}

/// Says that the challenges of `domain` are in place: how many of the task's
/// are still to be.
pub(super) fn challenge_ready(
    tasks: &Registry,
    certificate: &[u8],
    domain: &[u8],
) -> Result<usize, NotReady> {
    let tasks = tasks.lock();
    let progress = tasks.get(certificate).ok_or(NotReady::Certificate)?;
    let wildcard = domain.starts_with(b"*.");
    let domain = if wildcard { &domain[2..] } else { domain };
    let mut state = progress.state.lock();
    let (mut found, mut remain) = (false, 0);
    if progress.section.cond() & ready::CLI != 0 {
        for one in &mut state.list {
            let named = one.wildcard == wildcard && one.dns == domain;
            if named && one.ready & ready::CLI == 0 {
                one.ready |= ready::CLI;
                found = true;
            }
            if one.ready & ready::CLI == 0 {
                remain += 1;
            }
        }
    }
    // Only a task which waits for this is woken.
    if remain == 0 && state.cli_wait {
        progress.wake.notify_one();
    }
    if found {
        Ok(remain)
    } else {
        Err(NotReady::Domain)
    }
}
