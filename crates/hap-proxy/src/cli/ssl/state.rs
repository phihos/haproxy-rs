//! What the command line knows of the certificates, CA files and lists, and
//! which `bind` and `server` lines use them. Nothing here is read by a
//! connection: what they use is in [`crate::tls::Tls`], which a commit
//! replaces.
//! C: the trees of ssl_ckch.c and ssl_crtlist.c, and `ckch_lock`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hap_config::bind::{BindLine, BindTls, ClientVerify};
use hap_config::global::{Global, ServerVerify};
use hap_config::proxy::Proxy;
use hap_config::proxy::server::Verify;
use hap_tls::jose::{DecryptKey, VerifyKey};
use hap_tls::store::{
    CaFile, CaKind, CertificateData, Environment, Parts, SniNames, Store, Stored, system_ca_file,
};
use parking_lot::{Mutex, MutexGuard};

use crate::runtime::Shared;

/// One certificate, by the path it is known by.
pub(crate) struct Certificate {
    pub parts: Parts,
    /// What `parts` make, when nothing is missing.
    pub data: Option<Arc<CertificateData>>,
    /// The files it was described with.
    pub described: Stored,
    /// `jwt on`, or `add ssl jwt`.
    pub jwt: bool,
    /// The configuration loaded it, rather than `new ssl cert`.
    pub configured: bool,
}

impl Certificate {
    /// The keys it gives to the converters of tokens.
    pub fn jwt_keys(&self) -> (Option<Arc<VerifyKey>>, Option<Arc<DecryptKey>>) {
        let parts = self.jwt.then_some(&self.parts);
        hap_tls::store::jwt_keys(
            parts.and_then(|p| p.certificate.as_ref()),
            parts.and_then(|p| p.key.as_ref()),
        )
    }

    pub fn new(parts: Parts, described: Stored) -> Certificate {
        Certificate {
            data: parts.complete().map(Arc::new),
            jwt: described.jwt,
            parts,
            described,
            configured: false,
        }
    }
}

pub(crate) struct CaEntry {
    pub kind: CaKind,
    /// `None` for one that `new` made and nothing was put into.
    pub file: Option<Arc<CaFile>>,
}

/// One certificate as a `bind` line serves it (`ckch_inst`).
pub(crate) struct Instance {
    pub certificate: Vec<u8>,
    /// The options of its `crt-list` line.
    pub settings: Option<Arc<BindTls>>,
    pub filters: Vec<Vec<u8>>,
    /// It is there for names nothing else has.
    pub default: bool,
    /// The list and the entry it comes from.
    pub entry: Option<(Vec<u8>, u64)>,
}

/// A `bind` line with certificates.
pub(crate) struct Bind {
    pub proxy: usize,
    pub bind: usize,
    pub names: SniNames<usize>,
    /// What is taken out leaves its place empty.
    pub instances: Vec<Option<Instance>>,
}

#[derive(Clone)]
pub(crate) struct ListEntry {
    pub id: u64,
    pub certificate: Vec<u8>,
    pub line: u32,
    pub settings: Option<Arc<BindTls>>,
    pub filters: Vec<Vec<u8>>,
}

/// A `crt-list` file or a directory.
pub(crate) struct CrtList {
    pub directory: bool,
    /// The last line number given out.
    pub lines: u32,
    pub entries: Vec<ListEntry>,
    /// The places in [`State::binds`] of the lines that use it, one for each
    /// time it is named.
    pub binds: Vec<usize>,
}

/// A `server` line with a certificate or files to verify with.
pub(crate) struct Server {
    pub backend: usize,
    pub server: usize,
    pub certificate: Option<Vec<u8>>,
    /// Its `ca-file` and `crl-file`, as far as it verifies.
    pub files: Vec<Vec<u8>>,
    /// The server has been removed. The entry stays, as a commit under way
    /// knows entries by their place.
    pub gone: bool,
}

#[derive(Default)]
pub(crate) struct State {
    /// For what a payload needs: the pass phrase command and
    /// `issuers-chain-path`.
    pub store: Store,
    /// `ssl-load-extra-del-ext`
    pub noext: bool,
    pub certificates: BTreeMap<Vec<u8>, Certificate>,
    pub ca_files: BTreeMap<Vec<u8>, CaEntry>,
    pub lists: BTreeMap<Vec<u8>, CrtList>,
    pub binds: Vec<Bind>,
    pub files: Arc<Files>,
    pub servers: Vec<Server>,
    /// The transactions, one of each kind at a time.
    pub certificate_change: Option<(Vec<u8>, Parts)>,
    pub ca_change: Option<(Vec<u8>, Arc<CaFile>)>,
    pub crl_change: Option<(Vec<u8>, Arc<CaFile>)>,
    pub next_entry: u64,
}

/// The files an instance verifies against, if it verifies.
pub(crate) fn bind_files<'a>(line: &'a BindTls, entry: Option<&'a BindTls>) -> Vec<&'a [u8]> {
    let verify = entry
        .filter(|e| e.verify_given)
        .map_or(line.verify, |e| e.verify);
    if verify == ClientVerify::None {
        return Vec::new();
    }
    let given = |of: fn(&BindTls) -> &Option<Vec<u8>>| {
        entry
            .and_then(|e| of(e).as_deref())
            .or_else(|| of(line).as_deref())
    };
    [
        given(|t| &t.ca_file),
        given(|t| &t.ca_verify_file),
        given(|t| &t.crl_file),
    ]
    .into_iter()
    .flatten()
    .collect()
}

impl State {
    /// The CA file, with what a commit is about to put in its place.
    pub fn ca_file<'a>(
        &'a self,
        changed: Option<(&'a [u8], &'a CaFile)>,
        path: &[u8],
    ) -> Option<&'a CaFile> {
        match changed {
            Some((name, file)) if name == path => Some(file),
            _ => self.ca_files.get(path)?.file.as_deref(),
        }
    }

    /// The instances that verify against `path`, by bind and number.
    pub fn instances_of_ca(&self, shared: &Shared, path: &[u8]) -> Vec<(usize, usize)> {
        let mut found = self.instances_where(|bind, instance| {
            let proxy = shared.proxies.get(bind.proxy);
            let line = &bind_line(&shared.global, proxy, bind.bind).1.tls;
            bind_files(line, instance.settings.as_deref()).contains(&path)
        });
        // An instance under no name is one C never prepares a context for,
        // so it is not tied to the files of that context.
        let mut named: HashMap<usize, HashSet<usize>> = HashMap::new();
        found.retain(|&(at, number)| {
            let targets = named.entry(at).or_insert_with(|| {
                let entries = self.binds[at].names.entries();
                entries.map(|(_, _, e)| e.target).collect()
            });
            targets.contains(&number)
        });
        found
    }

    pub fn instances_of_certificate(&self, path: &[u8]) -> Vec<(usize, usize)> {
        self.instances_where(|_, instance| instance.certificate == path)
    }

    fn instances_where(&self, wanted: impl Fn(&Bind, &Instance) -> bool) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        for (at, bind) in self.binds.iter().enumerate() {
            for (number, instance) in bind.instances.iter().enumerate() {
                if instance.as_ref().is_some_and(|i| wanted(bind, i)) {
                    found.push((at, number));
                }
            }
        }
        found
    }

    pub fn servers_of_certificate(&self, path: &[u8]) -> Vec<usize> {
        let uses = |s: &Server| !s.gone && s.certificate.as_deref() == Some(path);
        (0..self.servers.len())
            .filter(|&at| uses(&self.servers[at]))
            .collect()
    }

    /// The servers to make anew for a CA file: those C has an instance for.
    pub fn servers_of_ca(&self, path: &[u8]) -> Vec<usize> {
        let uses =
            |s: &Server| !s.gone && s.certificate.is_some() && s.files.iter().any(|f| f == path);
        (0..self.servers.len())
            .filter(|&at| uses(&self.servers[at]))
            .collect()
    }

    /// Whether `del ssl ca-file` and `crl-file` have to leave it.
    pub fn ca_used(&self, shared: &Shared, path: &[u8]) -> bool {
        !self.instances_of_ca(shared, path).is_empty() || !self.servers_of_ca(path).is_empty()
    }

    pub fn certificate_used(&self, path: &[u8]) -> bool {
        !self.instances_of_certificate(path).is_empty()
            || !self.servers_of_certificate(path).is_empty()
    }

    /// Takes note of what a commit has to make anew for this server.
    pub fn add_server(
        &mut self,
        global: &Global,
        at: usize,
        number: usize,
        server: &hap_config::proxy::Server,
    ) {
        let ssl = &server.settings.ssl;
        let tls = ssl.enabled == 1 || server.check.as_ref().is_some_and(|c| c.tls);
        if !tls {
            return;
        }
        let verify = match ssl.verify {
            Verify::Required => true,
            Verify::None => false,
            Verify::Unset => global.ssl_server_verify == ServerVerify::Required,
        };
        let files = [&ssl.ca_file, &ssl.crl_file];
        let files: Vec<Vec<u8>> = files
            .into_iter()
            .filter(|_| verify)
            .filter_map(Clone::clone)
            .collect();
        if ssl.client_crt.is_some() || !files.is_empty() {
            self.servers.push(Server {
                backend: at,
                server: number,
                certificate: ssl.client_crt.clone(),
                files,
                gone: false,
            });
        }
    }

    pub fn remove_server(&mut self, backend: usize, number: usize) {
        let of = self.servers.iter_mut();
        for server in of.filter(|s| (s.backend, s.server) == (backend, number)) {
            server.gone = true;
        }
    }

    /// The certificates and CA files as they are now.
    pub fn loaded(&self, into: &mut Store) {
        let certificates = self.certificates.iter();
        let ca_files = self.ca_files.iter();
        into.replace_loaded(
            certificates.map(|(name, c)| (name.as_slice(), c.data.clone())),
            ca_files.filter_map(|(name, c)| Some((name.as_slice(), c.file.clone()?))),
        );
    }

    fn new(global: &Global, proxies: &[Proxy]) -> State {
        let loaded = &global.tls;
        let mut state = State {
            store: {
                let mut store = loaded.store.clone();
                store.forget_pass_phrases();
                store
            },
            noext: loaded.store.options.extra_files_noext,
            files: Arc::new(Files {
                variables: loaded
                    .command_variables()
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect(),
            }),
            ..State::default()
        };
        for (name, data, described) in loaded.store.certificates() {
            let parts = data.map_or_else(
                || loaded.store.incomplete(name).cloned().unwrap_or_default(),
                |d| Parts::from(d.as_ref()),
            );
            let mut certificate = Certificate::new(parts, described);
            // The configuration stays for as long as the process does, so
            // what it holds of OCSP is handed over: a deleted certificate
            // frees its entry.
            if let Some(data) = data {
                let held = certificate.parts.ocsp.share();
                certificate.data = Some(Arc::new(data.with_ocsp(held)));
                data.ocsp.release();
            }
            certificate.configured = true;
            state.certificates.insert(name.to_vec(), certificate);
        }
        for (name, file) in loaded.store.ca_files() {
            let entry = CaEntry {
                kind: file.kind,
                file: Some(file.clone()),
            };
            state.ca_files.insert(name.to_vec(), entry);
        }
        for (name, list) in &loaded.lists {
            let entries: Vec<ListEntry> = list
                .entries
                .iter()
                .enumerate()
                .map(|(at, entry)| ListEntry {
                    id: at as u64,
                    certificate: entry.path.clone(),
                    line: entry.line,
                    settings: entry.settings.clone(),
                    filters: entry.filters.clone(),
                })
                .collect();
            state.next_entry = state.next_entry.max(entries.len() as u64);
            let list = CrtList {
                directory: list.directory,
                lines: list.lines,
                entries,
                binds: Vec::new(),
            };
            state.lists.insert(name.clone(), list);
        }
        // The command line's own lines are those of a frontend among the
        // others, where it was declared.
        let own = global.stats.declared_after.min(proxies.len());
        let binds = |at: usize| match proxies.get(at) {
            Some(proxy) => (at, &proxy.binds[..]),
            None => (CLI, &global.stats.sockets[..]),
        };
        let order = (0..own).chain([usize::MAX]).chain(own..proxies.len());
        for (at, lines) in order.map(binds) {
            for (number, bind) in lines.iter().enumerate() {
                if bind.tls.instances.is_empty() && bind.tls.lists.is_empty() {
                    continue;
                }
                for list in &bind.tls.lists {
                    if let Some(list) = state.lists.get_mut(list) {
                        list.binds.push(state.binds.len());
                    }
                }
                let instances = bind
                    .tls
                    .instances
                    .iter()
                    .map(|i| {
                        Some(Instance {
                            certificate: i.entry.path.clone(),
                            settings: i.entry.settings.clone(),
                            filters: i.entry.filters.clone(),
                            default: i.default,
                            entry: i.list.clone().map(|(list, at)| (list, at as u64)),
                        })
                    })
                    .collect();
                state.binds.push(Bind {
                    proxy: at,
                    bind: number,
                    names: bind.tls.sni.clone(),
                    instances,
                });
            }
        }
        for (at, proxy) in proxies.iter().enumerate() {
            for (number, server) in proxy.servers.iter().enumerate() {
                state.add_server(global, at, number, server);
            }
        }
        // C has a client of HTTP built in which verifies against these, and
        // lists them therefore.
        let cli = !global.stats.sockets.is_empty();
        if cli
            && !state.ca_files.contains_key(&b"@system-ca"[..])
            && let Some(file) = system_ca_file(&*state.files)
        {
            let entry = CaEntry {
                kind: CaKind::Certificates,
                file: Some(Arc::new(file)),
            };
            state.ca_files.insert(b"@system-ca".to_vec(), entry);
        }
        state
    }
}

/// [`Bind::proxy`] of a `stats socket` line.
pub(super) const CLI: usize = usize::MAX;

/// The line `number` of the frontend `proxy`, after the frontend's name.
pub(super) fn bind_line<'a>(
    global: &'a Global,
    proxy: Option<&'a Proxy>,
    number: usize,
) -> (&'a [u8], &'a BindLine) {
    match proxy {
        Some(proxy) => (&proxy.name, &proxy.binds[number]),
        None => (b"GLOBAL", &global.stats.sockets[number]),
    }
}

/// What the store needs of the system while the process runs: the files of
/// `@system-ca`, and the pass phrase command.
#[derive(Default)]
pub(crate) struct Files {
    /// The environment of the configuration, for the pass phrase command.
    variables: Vec<(Vec<u8>, Vec<u8>)>,
}

fn path(name: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(name))
}

impl Environment for Files {
    fn open(&self, name: &[u8]) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(fs::File::open(path(name))?))
    }

    fn is_dir(&self, name: &[u8]) -> io::Result<bool> {
        Ok(fs::metadata(path(name))?.is_dir())
    }

    fn read_dir(&self, name: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        fs::read_dir(path(name))?
            .map(|entry| Ok(entry?.file_name().into_vec()))
            .collect()
    }

    fn error_text(&self, error: &io::Error) -> String {
        error.to_string()
    }

    /// The command is waited for on this thread, as in C. Its root is that of
    /// the process, so it is not found in the directory `chroot` leaves.
    fn passphrase(&self, command: &[Vec<u8>], key_path: &[u8]) -> (u8, Vec<u8>) {
        run_passphrase(command, key_path, &self.variables).unwrap_or((1, Vec::new()))
    }

    fn system_ca_dir(&self) -> Vec<u8> {
        std::env::var_os("SSL_CERT_DIR")
            .map_or_else(|| b"/usr/lib/ssl/certs".to_vec(), OsStringExt::into_vec)
    }
}

/// As much of the output as C has room for (`PEM_BUFSIZE`).
const PHRASE_SIZE: u64 = 1024;

fn run_passphrase(
    command: &[Vec<u8>],
    key_path: &[u8],
    variables: &[(Vec<u8>, Vec<u8>)],
) -> io::Result<(u8, Vec<u8>)> {
    let word = |w: &[u8]| std::ffi::OsString::from_vec(w.to_vec());
    let Some((program, args)) = command.split_first() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let mut child = Command::new(word(program))
        .arg(word(key_path))
        .args(args.iter().map(|a| word(a)))
        .env_clear()
        .envs(variables.iter().map(|(n, v)| (word(n), word(v))))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut phrase = Vec::new();
    if let Some(out) = child.stdout.take() {
        out.take(PHRASE_SIZE).read_to_end(&mut phrase)?;
    }
    // One whose status cannot be had counts as having done well, as in C.
    let status = child.wait().map_or(0, |s| s.code().unwrap_or(0));
    Ok((u8::try_from(status).unwrap_or(0), phrase))
}

/// The state with the lock of C: whoever changes or lists it holds it, and
/// others are told so instead of waiting.
#[derive(Default)]
pub(crate) struct Certificates {
    busy: AtomicBool,
    /// Unlocked twice by a script (`hlua_ckch_set`): no release gives it back.
    stuck: AtomicBool,
    state: Mutex<State>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Certificates")
    }
}

impl Certificates {
    pub fn new(global: &Global, proxies: &[Proxy]) -> Certificates {
        Certificates {
            busy: AtomicBool::new(global.tls.locked),
            stuck: AtomicBool::new(global.tls.locked),
            state: Mutex::new(State::new(global, proxies)),
        }
    }

    /// The state for one step of a command that holds the lock, or of one
    /// that needs none.
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock()
    }
}

/// The lock, held by a command until it is dropped, over the steps of a long
/// one.
pub(crate) struct Lock(pub Arc<Shared>);

/// What `CertCache.set` in a `register_init` function leaves behind.
pub(crate) fn keep_locked(shared: &Shared) {
    shared.tls.certificates.stuck.store(true, Ordering::Release);
    shared.tls.certificates.busy.store(true, Ordering::Release);
}

impl Lock {
    /// `HA_SPIN_TRYLOCK(CKCH_LOCK)`
    pub fn take(shared: &Arc<Shared>) -> Option<Lock> {
        let busy = &shared.tls.certificates.busy;
        busy.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(Lock(shared.clone()))
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.tls.certificates.state()
    }

    /// `HA_SPIN_UNLOCK(CKCH_LOCK)`
    pub fn release(shared: &Shared) {
        let certificates = &shared.tls.certificates;
        if !certificates.stuck.load(Ordering::Acquire) {
            certificates.busy.store(false, Ordering::Release);
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        Lock::release(&self.0);
    }
}
