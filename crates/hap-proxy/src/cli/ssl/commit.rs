//! The long commands, which make something anew a few at a time and answer
//! as they go: the commits and `add ssl crt-list`. The lock is held until the
//! end; a client that leaves before it takes the transaction with it.
//! C: cli_io_handler_commit_cert(), cli_io_handler_commit_cafile_crlfile(),
//! cli_io_handler_add_crtlist()

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_tls::server::Instance as Served;
use hap_tls::store::{CertificateData, Parts};

use super::build::{self, Change};
use super::state::{Certificate, Lock, State};
use crate::cli::command::{Dump, Reply};
use crate::runtime::Shared;
use crate::server::tls::Remade;

/// How many are made before others get their turn.
const BATCH: usize = 10;

/// An instance of a line by its number, made if the line serves.
type Made = (usize, Option<Arc<Served>>);

/// What a commit replaces.
pub(super) enum What {
    Certificate {
        path: Vec<u8>,
        parts: Box<Parts>,
        data: Option<Arc<CertificateData>>,
    },
    /// A CA file, or with the flag a CRL file.
    Ca { path: Vec<u8>, revocations: bool },
}

#[derive(Clone, Copy)]
enum Task {
    /// A place in [`State::binds`] and one among its instances.
    ///
    /// [`State::binds`]: super::state::State::binds
    Instance(usize, usize),
    Server(usize),
}

struct Commit {
    lock: Lock,
    what: What,
    tasks: Vec<Task>,
    next: Option<usize>,
    instances: BTreeMap<(usize, usize), Option<Arc<Served>>>,
    servers: Vec<(usize, Remade)>,
    over: bool,
}

/// A warning of a command, said as `ha_warning()` says it.
pub(super) fn warn(shared: &Shared, text: &[u8]) {
    crate::usermsgs::say("WARNING", b"", text, false);
    shared.warnings.fetch_add(1, Ordering::Relaxed);
}

/// What entering the names of an instance says, after the place of its line.
pub(super) fn about_line(shared: &Shared, proxy: usize, bind: usize, warning: &[u8]) -> Vec<u8> {
    let line = &shared.proxies[proxy].binds[bind];
    let number = line.line.to_string();
    [
        b"parsing [",
        &line.file[..],
        b":",
        number.as_bytes(),
        b"]: ",
        warning,
    ]
    .concat()
}

impl Commit {
    /// What is replaced, with the CA file of the transaction.
    fn change<'a>(what: &'a What, state: &'a State) -> Change<'a> {
        match what {
            What::Certificate { path, parts, data } => Change {
                certificate: Some((path, parts, data.as_deref())),
                ca: None,
                update: None,
            },
            What::Ca { path, revocations } => {
                let pending = if *revocations {
                    &state.crl_change
                } else {
                    &state.ca_change
                };
                Change {
                    certificate: None,
                    ca: pending.as_ref().map(|(_, file)| (&path[..], &**file)),
                    update: None,
                }
            }
        }
    }

    /// Makes what one task needs.
    fn make(&mut self, task: Task) -> Result<(), Vec<u8>> {
        let state = self.lock.state();
        let change = Self::change(&self.what, &state);
        let shared = self.lock.0.clone();
        match task {
            Task::Instance(bind, number) => {
                let line = &state.binds[bind];
                if let Some(instance) = &line.instances[number] {
                    let made = build::instance(&shared, &state, change, line, instance)?;
                    self.instances.insert((bind, number), made);
                }
            }
            Task::Server(at) => {
                let made = build::server(&shared, &state, change, at)?;
                self.servers.push((at, made));
            }
        }
        Ok(())
    }

    /// Ends the transaction, whether it has been applied or not.
    fn forget(&self) {
        let mut state = self.lock.state();
        match &self.what {
            What::Certificate { .. } => state.certificate_change = None,
            What::Ca {
                revocations: false, ..
            } => state.ca_change = None,
            What::Ca {
                revocations: true, ..
            } => state.crl_change = None,
        }
    }

    /// Puts everything in place; the result is what is to be said of it.
    fn apply(&mut self) -> Vec<u8> {
        let shared = self.lock.0.clone();
        let mut state = self.lock.state();
        let mut said: Vec<Vec<u8>> = Vec::new();
        match &self.what {
            What::Certificate { path, parts, data } => {
                if let Some(certificate) = state.certificates.get_mut(path) {
                    certificate.parts = Parts::clone(parts);
                    certificate.data.clone_from(data);
                    // One `ckch_data` for both.
                    if let Some(data) = data {
                        certificate.parts.ocsp = data.ocsp.share();
                    }
                    let (public, private) = certificate.jwt_keys();
                    shared.jwt.change(|tree| tree.update(path, public, private));
                } else {
                    let new = Certificate::new(Parts::clone(parts), Default::default());
                    state.certificates.insert(path.clone(), new);
                }
            }
            What::Ca { path, revocations } => {
                let pending = if *revocations {
                    state.crl_change.clone()
                } else {
                    state.ca_change.clone()
                };
                if let (Some(entry), Some((_, file))) = (state.ca_files.get_mut(path), pending) {
                    entry.file = Some(file);
                }
            }
        }
        // One new server for each line, with every instance of it at once.
        let mut lines: BTreeMap<usize, Vec<Made>> = BTreeMap::new();
        for ((bind, number), made) in std::mem::take(&mut self.instances) {
            lines.entry(bind).or_default().push((number, made));
        }
        for (bind, made) in lines {
            let state = &mut *state;
            let line = &mut state.binds[bind];
            let changed: HashSet<usize> = made.iter().map(|&(number, _)| number).collect();
            line.names.remove(|number| changed.contains(number));
            for &(number, _) in &made {
                let Some(instance) = &line.instances[number] else {
                    continue;
                };
                let certificate = state.certificates.get(&instance.certificate);
                let Some(data) = certificate.and_then(|c| c.data.as_ref()) else {
                    continue;
                };
                let warnings = line.names.add(
                    &number,
                    &data.certificate,
                    &instance.filters,
                    instance.default,
                    &instance.certificate,
                );
                let place = |w: &[u8]| about_line(&shared, line.proxy, line.bind, w);
                said.extend(warnings.iter().map(|w| place(w)));
            }
            if let Some(served) = shared.tls.line(line.proxy, line.bind) {
                let changes = made.into_iter().filter_map(|(n, m)| Some((n, Some(m?))));
                let new = served.replaced(line.names.clone(), changes);
                shared.tls.replace(line.proxy, line.bind, Arc::new(new));
            }
        }
        for (at, made) in std::mem::take(&mut self.servers) {
            let used = &state.servers[at];
            shared.tls.servers.replace(used.backend, used.server, made);
        }
        // C says what is wrong with a filter as it makes the contexts, and
        // that negative ones have no effect only as it enters them.
        let late = |w: &[u8]| w.windows(16).any(|w| w == b"negative filters");
        said.sort_by_key(|w| late(w));
        for warning in &said {
            warn(&shared, warning);
        }
        said.iter().flat_map(|w| [w, &b"\n"[..]].concat()).collect()
    }

    fn step(&mut self, out: &mut Vec<u8>) -> bool {
        let Some(mut next) = self.next else {
            let path = match &self.what {
                What::Certificate { path, .. } | What::Ca { path, .. } => path,
            };
            out.extend_from_slice(&[b"Committing ", &path[..]].concat());
            self.next = Some(0);
            return true;
        };
        // C shows a dot for each certificate of a batch once it is made, and
        // for each of a CA file before.
        let early = matches!(self.what, What::Ca { .. });
        let end = self.tasks.len().min(next + BATCH);
        let mut dots = 0;
        while next < end {
            if early {
                out.push(b'.');
            }
            if let Err(why) = self.make(self.tasks[next]) {
                out.extend_from_slice(&[b"\n", &why[..], b"Failed!\n"].concat());
                self.finish();
                return false;
            }
            dots += 1;
            next += 1;
        }
        if !early {
            out.extend(std::iter::repeat_n(b'.', dots));
        }
        self.next = Some(next);
        if next < self.tasks.len() {
            return true;
        }
        let said = self.apply();
        let said = match self.what {
            What::Certificate { .. } => said,
            What::Ca { .. } => Vec::new(),
        };
        out.extend_from_slice(&[b"\n", &said[..], b"Success!\n"].concat());
        self.finish();
        false
    }

    fn finish(&mut self) {
        self.over = true;
        self.forget();
    }
}

impl Drop for Commit {
    fn drop(&mut self) {
        if !self.over {
            self.forget();
        }
    }
}

/// A commit with all it has to make, before the first is made.
fn prepared(lock: Lock, what: What) -> Commit {
    let tasks = {
        let state = lock.state();
        let proxies = &lock.0.proxies;
        let (instances, servers) = match &what {
            What::Certificate { path, .. } => (
                state.instances_of_certificate(path),
                state.servers_of_certificate(path),
            ),
            What::Ca { path, .. } => (
                state.instances_of_ca(proxies, path),
                state.servers_of_ca(path),
            ),
        };
        let instances = instances.into_iter().map(|(b, i)| Task::Instance(b, i));
        instances
            .chain(servers.into_iter().map(Task::Server))
            .collect()
    };
    Commit {
        lock,
        what,
        tasks,
        next: None,
        instances: BTreeMap::new(),
        servers: Vec::new(),
        over: false,
    }
}

/// Replaces a certificate at once, without a transaction of the command line.
pub(super) fn now(lock: Lock, what: What) -> Result<(), Vec<u8>> {
    let mut commit = prepared(lock, what);
    // What a command is in the middle of stays.
    commit.over = true;
    crate::usermsgs::clear(true);
    let made = commit
        .tasks
        .clone()
        .into_iter()
        .try_for_each(|task| commit.make(task));
    if made.is_ok() {
        commit.apply();
    }
    crate::usermsgs::clear(false);
    made
}

/// Puts a certificate in place of which no context can be made: the lines which served it answer to
/// its names no more. Servers keep what they have.
pub(super) fn withdraw(lock: Lock, what: What) {
    let mut commit = prepared(lock, what);
    commit.over = true;
    for task in &commit.tasks {
        if let &Task::Instance(bind, number) = task {
            commit.instances.insert((bind, number), None);
        }
    }
    commit.apply();
}

/// The answer of a commit, which holds the lock. The certificate or CA file
/// is that of the transaction.
pub(super) fn run(lock: Lock, what: What) -> Reply {
    let mut commit = prepared(lock, what);
    Reply::Dump(Dump::new(move |out| {
        crate::usermsgs::clear(true);
        let more = commit.step(out);
        crate::usermsgs::clear(false);
        more
    }))
}
