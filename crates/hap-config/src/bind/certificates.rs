//! The options of `bind` lines that load something: `crt`, `default-crt`,
//! `crt-list` and the CA and CRL files. Certificates are loaded as the line is
//! read, and entered under their names one after the other.
//! C: cfgparse-ssl.c: bind_parse_crt(), bind_parse_crt_list(),
//! ssl_sock.c: ssl_sock_load_cert(), ssl_sock_load_cert_list_file(),
//! ssl_sock_load_ckchs()

use hap_core::msg;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_tls::algorithms::DhParameters;
use hap_tls::store::{
    BindOptions, CaKind, CertificateData, Entry, Keyword, Named, Report, SniNames, Store,
};

use super::{BindLine, BindTls, ClientVerify, Error, Options, required, ssl};
use crate::certificates::{CrtList, Files};
use crate::env::Environment;
use crate::global::{Global, System};
use crate::sections::hardening::Profiles;
use crate::tls;
use hap_core::addr::{IpFamily, SocketInfo};

type Outcome = Result<(), Error>;

/// `MAXPATHLEN`
const MAX_PATH: usize = 4096;

/// One certificate of a line, with what C makes a TLS context of.
#[derive(Debug, Clone)]
pub struct Instance {
    pub entry: Arc<Entry<BindTls>>,
    /// Given with `default-crt`.
    pub explicit_default: bool,
    /// It is also there for names nothing else has.
    pub default: bool,
    /// The list it comes from, and its place in it.
    pub list: Option<(Vec<u8>, usize)>,
}

/// How a certificate comes to be the one for names nothing else has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Default {
    No,
    /// The first of a line.
    Implicit,
    /// `default-crt`
    Explicit,
}

impl Default {
    /// `default-crt` or not, when nothing has been entered yet or something.
    fn of(bind: &BindLine, explicit: bool) -> Default {
        if explicit {
            Default::Explicit
        } else if bind.tls.sni.is_empty() {
            Default::Implicit
        } else {
            Default::No
        }
    }
}

/// `ssl_sock_load_ocsp()`: what a certificate says about OCSP when a context
/// is made of it. The warnings of the line go to `said`.
fn ocsp(
    store: &mut Store,
    entry: &Entry<BindTls>,
    data: &CertificateData,
    said: &mut Vec<u8>,
    reports: &mut Vec<Report>,
) {
    let update = store.described(&entry.path).and_then(|how| how.ocsp_update);
    let outcome = store.load_ocsp(&entry.path, data, update, unix_time());
    if let Some(why) = outcome.ignored {
        let message = msg!("Loading: {}. Content will be ignored.", why);
        reports.push(Report {
            alert: false,
            message,
        });
    }
    said.extend(outcome.warning.unwrap_or_default());
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// What of the global section a certificate is loaded under.
pub(super) struct Limits {
    /// `ssl-security-level`
    level: u8,
    dh_parameters: Option<Arc<DhParameters>>,
    default_dh_param: u32,
    /// `tune.bufsize`
    buffer_size: usize,
}

impl Limits {
    pub(super) fn of_use(global: &Global) -> Limits {
        Limits {
            level: global.tls.store.options.security_level,
            dh_parameters: global.ssl.dh_parameters.clone(),
            default_dh_param: global.ssl.default_dh_param,
            buffer_size: global.tls.store.options.buffer_size,
        }
    }

    pub(super) fn of(options: &Options) -> Limits {
        Limits {
            level: options.certificates.store.options.security_level,
            dh_parameters: options.ssl.dh_parameters.clone(),
            default_dh_param: options.ssl.default_dh_param,
            buffer_size: options.certificates.store.options.buffer_size,
        }
    }
}

/// `ssl_sock_load_ckchs()`: checks a certificate and enters its names.
#[allow(clippy::too_many_arguments)]
fn instantiate(
    store: &mut Store,
    bind: &mut BindLine,
    entry: Entry<BindTls>,
    list: Option<(Vec<u8>, usize)>,
    default: Default,
    limits: &Limits,
    said: &mut Vec<u8>,
    reports: &mut Vec<Report>,
) -> Result<(), Vec<u8>> {
    let data = entry
        .check(limits.level)
        .map_err(|why| [&said[..], &why].concat())?;
    if let Err(warning) = hap_tls::dh_of_certificate(
        data,
        &entry.path,
        limits.dh_parameters.as_deref(),
        limits.default_dh_param,
        limits.level,
    ) {
        said.extend(warning);
    }
    ocsp(store, &entry, data, said, reports);
    if SniNames::<usize>::too_long(&data.certificate, &entry.filters, limits.buffer_size) {
        return Err([&said[..], b"unable to create a sni context.\n"].concat());
    }
    let at = bind.tls.instances.len();
    let warnings = bind.tls.sni.add(
        &at,
        &data.certificate,
        &entry.filters,
        default != Default::No,
        &entry.path,
    );
    bind.tls.unserved.extend(&entry.unserved);
    if !warnings.is_empty() {
        let line = bind.line.to_string();
        for warning in warnings {
            let message = [
                b"parsing [",
                &bind.file[..],
                b":",
                line.as_bytes(),
                b"]: ",
                &warning,
            ]
            .concat();
            reports.push(Report {
                alert: false,
                message,
            });
        }
    }
    bind.tls.instances.push(Instance {
        entry: Arc::new(entry),
        explicit_default: default == Default::Explicit,
        default: default != Default::No,
        list,
    });
    Ok(())
}

/// The instances of a `crt-list` or a directory, one after the other. `said`
/// has the warnings so far, those of reading the list first, which lead any
/// error; more may be added.
pub(super) fn instantiate_list(
    store: &mut Store,
    bind: &mut BindLine,
    name: &[u8],
    entries: &[Entry<BindTls>],
    said: &mut Vec<u8>,
    limits: &Limits,
    reports: &mut Vec<Report>,
) -> Result<(), Vec<u8>> {
    bind.tls.lists.push(name.to_vec());
    for (at, entry) in entries.iter().enumerate() {
        let default = Default::of(bind, false);
        let list = Some((name.to_vec(), at));
        instantiate(
            store,
            bind,
            entry.clone(),
            list,
            default,
            limits,
            said,
            reports,
        )
        .map_err(|why| {
            let line = entry.line.to_string();
            [
                b"error processing line ",
                line.as_bytes(),
                b" in file '",
                name,
                b"' : ",
                &why,
            ]
            .concat()
        })?;
    }
    Ok(())
}

/// The name a list is kept under: without its trailing slashes.
fn list_name(mut path: &[u8]) -> &[u8] {
    while let Some(shorter) = path.strip_suffix(b"/") {
        path = shorter;
    }
    path
}

/// `ssl_sock_load_cert_list_file()` for a directory.
fn directory(
    options: &mut Options,
    bind: &mut BindLine,
    path: &[u8],
    said: &mut Vec<u8>,
    reports: &mut Vec<Report>,
) -> Result<(), Vec<u8>> {
    let name = list_name(path);
    let limits = Limits::of(options);
    let files = options.files();
    let certificates = &mut options.certificates;
    let entries = match certificates.lists.get(name) {
        Some(list) => list.entries.clone(),
        None => {
            let entries = Arc::new(certificates.store.directory(&files, name, reports)?);
            let list = CrtList {
                entries: entries.clone(),
                lines: 0,
                directory: true,
            };
            certificates.lists.insert(name.to_vec(), list);
            entries
        }
    };
    let store = &mut certificates.store;
    instantiate_list(store, bind, name, &entries, said, &limits, reports)
}

/// `crt` and `default-crt`
pub(super) fn crt(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "certificate location")?;
    let base = options.ssl.crt_base.as_ref();
    let path = tls::based(base, value);
    if path != value && path.len() >= MAX_PATH {
        return Err(Error::Fatal([b"'", word, b"' : path too long"].concat()));
    }
    let value = &path[..];
    let default = Default::of(bind, word.starts_with(b"d"));
    let limits = Limits::of(options);
    let files = options.files();
    let store = &mut options.certificates.store;
    let mut reports = Vec::new();
    let mut said = Vec::new();
    let named =
        store.bind_certificates(&files, value, &mut reports, &mut |store, entry, reports| {
            instantiate(
                store, bind, entry, None, default, &limits, &mut said, reports,
            )
        });
    let loaded = match named {
        Ok(Named::Certificates) => Ok(()),
        Ok(Named::Directory) => directory(options, bind, value, &mut said, &mut reports),
        Ok(Named::Incompatible(why)) => {
            options.say(reports);
            return Err(Error::Alert(why));
        }
        Err(why) => Err(why),
    };
    options.say(reports);
    loaded.map_err(Error::Fatal)?;
    if said.is_empty() {
        Ok(())
    } else {
        Err(Error::Warning(said))
    }
}

/// The keywords between the brackets of a `crt-list` line, which are those of
/// `bind` lines. C: `ssl_crtlist_kws`
struct Brackets<'a, 'o> {
    options: &'a mut Options<'o>,
    file: Vec<u8>,
    line: u32,
}

type Parser = fn(&mut Options, &mut BindLine, &[u8], &[u8]) -> Outcome;

/// Name, words it takes, parser.
const BRACKETS: &[(&str, usize, Parser)] = &[
    ("allow-0rtt", 0, ssl::switch),
    ("alpn", 1, ssl::alpn),
    ("ca-file", 1, store),
    ("ca-verify-file", 1, store),
    ("ciphers", 1, ssl::text),
    ("ciphersuites", 1, ssl::text),
    ("client-sigalgs", 1, ssl::text),
    ("crl-file", 1, store),
    ("curves", 1, ssl::text),
    ("ecdhe", 1, ssl::text),
    ("ktls", 1, ssl::ktls),
    ("no-alpn", 0, ssl::switch),
    ("no-ca-names", 0, ssl::switch),
    ("npn", 1, ssl::npn),
    ("sigalgs", 1, ssl::text),
    ("ssl-max-ver", 1, ssl::version_limit),
    ("ssl-min-ver", 1, ssl::version_limit),
    ("verify", 1, ssl::verify),
];

pub(super) fn bracket_keyword(word: &[u8]) -> Option<(usize, Parser)> {
    let found = BRACKETS.iter().find(|(name, ..)| name.as_bytes() == word);
    found.map(|&(_, values, parse)| (values, parse))
}

/// The keywords `-dK` lists for `crt-list` lines.
pub(super) fn listed() -> impl Iterator<Item = (&'static str, isize)> {
    BRACKETS
        .iter()
        .filter(|(name, ..)| !matches!(*name, "ktls" | "npn"))
        .map(|&(name, values, _)| (name, values.cast_signed()))
}

impl BindOptions for Brackets<'_, '_> {
    type Settings = BindTls;

    fn keyword(
        &mut self,
        store: &mut Store,
        reports: &mut Vec<Report>,
        args: &[&[u8]],
        at: usize,
        settings: &mut BindTls,
    ) -> Option<Keyword> {
        let word = args[at];
        let (skip, parse) = bracket_keyword(word)?;
        let value = args.get(at + 1).copied().unwrap_or_default();
        let mut line = BindLine {
            file: self.file.clone(),
            line: self.line,
            tls: std::mem::take(settings),
            ..BindLine::default()
        };
        std::mem::swap(store, &mut self.options.certificates.store);
        let outcome = parse(self.options, &mut line, word, value);
        std::mem::swap(store, &mut self.options.certificates.store);
        *settings = line.tls;
        reports.append(&mut self.options.notes);
        let (message, fatal) = match outcome {
            Ok(()) => (None, false),
            Err(Error::Fatal(message) | Error::Alert(message)) => (Some(message), true),
            Err(Error::Warning(message)) => (Some(message), false),
            Err(Error::Unexplained) => (None, true),
        };
        Some(Keyword {
            skip,
            message,
            fatal,
        })
    }
}

/// `crt-list`
pub(super) fn crt_list(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let value = required(word, value, "certificate location")?;
    let name = list_name(value);
    let about = |why: &[u8]| [b"'", word, b"' : ", why].concat();
    let files = options.files();
    let mut reports = Vec::new();
    let mut said = Vec::new();
    let entries = match options.certificates.lists.get(name) {
        Some(list) => Ok(list.entries.clone()),
        None => {
            // What was said before this option stays before it.
            reports.append(&mut options.notes);
            let mut store = std::mem::take(&mut options.certificates.store);
            let mut brackets = Brackets {
                options,
                file: bind.file.clone(),
                line: bind.line,
            };
            let base = brackets.options.ssl.crt_base.clone();
            let read = store.crt_list(&files, name, base.as_deref(), &mut brackets, &mut reports);
            options.certificates.store = store;
            read.map(|(entries, warned, lines)| {
                said = warned;
                let entries = Arc::new(entries);
                let list = CrtList {
                    entries: entries.clone(),
                    lines,
                    directory: false,
                };
                options.certificates.lists.insert(name.to_vec(), list);
                entries
            })
        }
    };
    let limits = Limits::of(options);
    let loaded = entries.and_then(|entries| {
        let store = &mut options.certificates.store;
        instantiate_list(
            store,
            bind,
            name,
            &entries,
            &mut said,
            &limits,
            &mut reports,
        )
    });
    options.say(reports);
    loaded.map_err(|why| Error::Fatal(about(&why)))?;
    if said.is_empty() {
        Ok(())
    } else {
        Err(Error::Warning(about(&said)))
    }
}

/// `ca-file`, `ca-verify-file` and `crl-file`
pub(super) fn store(
    options: &mut Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Outcome {
    let (slot, what, kind) = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"ca-file" => (&mut bind.tls.ca_file, "CAfile path", CaKind::Certificates),
        b"ca-verify-file" => (
            &mut bind.tls.ca_verify_file,
            "CAfile path",
            CaKind::Certificates,
        ),
        _ => (
            &mut bind.tls.crl_file,
            "CRLfile path",
            CaKind::RevocationLists,
        ),
    };
    let value = required(word, value, what)?;
    let value = &tls::based(options.ssl.ca_base.as_ref(), value)[..];
    *slot = Some(value.to_vec());
    let files = options.files();
    let mut reports = Vec::new();
    let store = &mut options.certificates.store;
    let loaded = store.load_ca_file(&files, value, kind, &mut reports);
    options.say(reports);
    if !loaded {
        return Err(Error::Fatal(
            [b"'", word, b"' : unable to load ", value].concat(),
        ));
    }
    Ok(())
}

impl<'a> Options<'a> {
    pub(super) fn files(&self) -> Files<'a> {
        Files {
            system: self.system,
            ca_dir: self.ca_dir,
            env: self.env,
        }
    }
}

impl BindTls {
    /// Whether the names nothing else has go to a `default-crt`.
    pub(super) fn explicit_default(&self) -> bool {
        self.sni
            .wildcard(b"")
            .iter()
            .any(|e| !e.negated && self.instances[e.target].explicit_default)
    }

    /// Whether some certificate is there for names nothing else has.
    pub(super) fn has_default(&self) -> bool {
        self.sni.wildcard(b"").iter().any(|e| !e.negated)
    }

    /// The versions and the verification of each TLS context C prepares: the
    /// one of the line, then one for each certificate by its first name.
    pub(super) fn contexts(&self) -> impl Iterator<Item = Option<&BindTls>> {
        let entries = self
            .sni
            .contexts()
            .map(|&at| self.instances[at].entry.settings.as_deref());
        std::iter::once(None).chain(entries)
    }

    /// The verification of a context with these `crt-list` options.
    pub(super) fn verification_lacks_ca(&self, entry: Option<&BindTls>) -> bool {
        let verify = entry
            .filter(|e| e.verify_given)
            .map_or(self.verify, |e| e.verify);
        let ca = |tls: &BindTls| tls.ca_file.is_some() || tls.ca_verify_file.is_some();
        verify != ClientVerify::None && !ca(self) && !entry.is_some_and(ca)
    }
}

/// The brackets of a line of `add ssl crt-list`, which the command line reads
/// while the process runs: nothing is read from disk for them, so a CA or CRL
/// file must be in the store.
pub struct CliBrackets<'a> {
    pub global: &'a Global,
    /// The CA and CRL files there are now.
    pub known: &'a dyn Fn(&[u8]) -> bool,
}

/// What [`CliBrackets`] parsers ask of the system: nothing.
struct NoSystem;

impl System for NoSystem {
    fn user_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }
    fn group_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }
    fn host_name(&self) -> Vec<u8> {
        Vec::new()
    }
    fn resolve(&self, _: &[u8], _: Option<IpFamily>, _: bool) -> Option<IpAddr> {
        None
    }
    fn socket(&self, _: i32) -> Result<SocketInfo, String> {
        Err(String::new())
    }
    fn read_file(&self, _: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn current_dir(&self) -> std::io::Result<PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn set_current_dir(&self, _: &std::path::Path) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn set_niceness(&self, _: i32) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn niceness(&self) -> std::io::Result<i32> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

impl BindOptions for CliBrackets<'_> {
    type Settings = BindTls;

    fn keyword(
        &mut self,
        _: &mut Store,
        _: &mut Vec<Report>,
        args: &[&[u8]],
        at: usize,
        settings: &mut BindTls,
    ) -> Option<Keyword> {
        let word = args[at];
        let (skip, parse) = bracket_keyword(word)?;
        let value = args.get(at + 1).copied().unwrap_or_default();
        let outcome = if matches!(word, b"ca-file" | b"ca-verify-file" | b"crl-file") {
            let slot = match word {
                b"ca-file" => &mut settings.ca_file,
                b"ca-verify-file" => &mut settings.ca_verify_file,
                _ => &mut settings.crl_file,
            };
            let path = tls::based(self.global.ssl.ca_base.as_ref(), value);
            if value.is_empty() {
                let what: &[u8] = if word == b"crl-file" {
                    b"' : missing CRLfile path"
                } else {
                    b"' : missing CAfile path"
                };
                Err(Error::Fatal([b"'", word, what].concat()))
            } else if (self.known)(&path) {
                *slot = Some(path);
                Ok(())
            } else {
                Err(Error::Fatal(
                    [b"'", word, b"' : unable to load ", &path].concat(),
                ))
            }
        } else {
            let env = Environment::default();
            let hardening = Profiles::default();
            let mut options = Options::detached(self.global, &NoSystem, &env, &hardening);
            let mut line = BindLine {
                file: b"CLI".to_vec(),
                line: 1,
                tls: std::mem::take(settings),
                ..BindLine::default()
            };
            let outcome = parse(&mut options, &mut line, word, value);
            *settings = line.tls;
            outcome
        };
        let (message, fatal) = match outcome {
            Ok(()) => (None, false),
            Err(Error::Fatal(message) | Error::Alert(message)) => (Some(message), true),
            Err(Error::Warning(message)) => (Some(message), false),
            Err(Error::Unexplained) => (None, true),
        };
        Some(Keyword {
            skip,
            message,
            fatal,
        })
    }
}
