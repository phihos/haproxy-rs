//! The certificates and CA files of a configuration, each loaded once however
//! often it is named.
//!
//! Nothing here touches the system: files, directories and the pass phrase
//! command reach the store through [`Environment`].
//! C: ssl_ckch.c, ssl_crtlist.c

mod cafile;
mod certificate;
mod cipher;
mod crtlist;
mod decrypt;
pub(crate) mod generate;
mod jwt;
pub mod key;
mod names;
mod options;
pub(crate) mod security;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::Arc;

use crate::x509;

pub use cafile::{CaFile, CaKind, CaObject, system_ca_file};
pub use certificate::{Bases, CertificateData, ExtraFiles, Parts, PayloadKind};
pub use crtlist::{BindOptions, CliLine, Entry, Failed, Keyword, Named, parse_cli_line};
pub use generate::{KeyKind, private_key as generate_private_key};
pub(crate) use generate::{tlv, utc_time};
pub use jwt::{JwtKey, keys as jwt_keys};
pub use names::{SniEntry, SniNames, certificate_names};
pub use options::Stored;
pub use options::{CertificateOptions, Refused};
pub use security::check as check_certificate;

/// What the store needs from its caller.
pub trait Environment {
    /// Opens a file for reading.
    fn open(&self, path: &[u8]) -> io::Result<Box<dyn Read + '_>>;
    /// Whether the file can be read again from its start, as a pipe cannot.
    fn seekable(&self, _path: &[u8]) -> bool {
        true
    }
    /// `stat()`: whether `path` is a directory.
    fn is_dir(&self, path: &[u8]) -> io::Result<bool>;
    /// The names in a directory, in any order, without `.` and `..`.
    fn read_dir(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>>;
    /// `strerror()` of an error of the functions above.
    fn error_text(&self, error: &io::Error) -> String;
    /// Runs the `ssl-passphrase-cmd`: `command[0]`, the path of the key, then
    /// the rest of `command`. The result is its exit status (127 and the like
    /// included; C exits with 1 when the program cannot be run) and the first
    /// 1024 bytes of its output.
    fn passphrase(&self, command: &[Vec<u8>], key_path: &[u8]) -> (u8, Vec<u8>);
    /// Where `@system-ca` points: `$SSL_CERT_DIR` of the process, else
    /// OpenSSL's default directory.
    fn system_ca_dir(&self) -> Vec<u8>;
}

/// The global settings that change how certificates are loaded.
#[derive(Clone, Debug)]
pub struct Options {
    /// `ssl-load-extra-files`
    pub extra_files: ExtraFiles,
    /// `ssl-load-extra-del-ext`
    pub extra_files_noext: bool,
    /// `ssl-security-level`, OpenSSL's default being 2.
    pub security_level: u8,
    /// `ssl-passphrase-cmd` and its arguments.
    pub passphrase_command: Option<Vec<Vec<u8>>>,
    /// The size of C's `trash` buffer, which cuts off `.ocsp` and `.sctl`
    /// files: the default one while the configuration is read, whatever
    /// `tune.bufsize` says, and `tune.bufsize` in the running process.
    pub buffer_size: usize,
    /// `ocsp-update.mode`, which holds where no line says otherwise.
    pub ocsp_update: bool,
    /// `ocsp-update.disable`: nothing is fetched.
    pub ocsp_update_disabled: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            extra_files: ExtraFiles::ALL,
            extra_files_noext: false,
            security_level: 2,
            passphrase_command: None,
            buffer_size: 16384,
            ocsp_update: false,
            ocsp_update_disabled: false,
        }
    }
}

/// A message on the side of the result, in the order C emits them. The text
/// is C's, without the file and line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub alert: bool,
    pub message: Vec<u8>,
}

impl Report {
    fn alert(message: Vec<u8>) -> Self {
        Self {
            alert: true,
            message,
        }
    }

    fn warning(message: Vec<u8>) -> Self {
        Self {
            alert: false,
            message,
        }
    }
}

/// Everything that has been loaded, by the path it was asked for with.
#[derive(Clone, Debug, Default)]
pub struct Store {
    pub options: Options,
    /// `None` for one that a `crt-list` line named and that could not be
    /// loaded: C keeps it, empty.
    certificates: BTreeMap<Vec<u8>, Option<Arc<CertificateData>>>,
    /// How those described by keywords were described.
    stored: BTreeMap<Vec<u8>, options::Stored>,
    ca_files: BTreeMap<Vec<u8>, Arc<CaFile>>,
    issuers: Vec<certificate::IssuerChain>,
    /// What there is of those with no key or no certificate, of which
    /// `certificates` has `None`.
    incomplete: BTreeMap<Vec<u8>, Box<Parts>>,
    /// Public keys that `jwt_verify` converters named.
    public_keys: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The pair `acme` uses until it has a certificate.
    temporary: Option<(x509::Certificate, key::PrivateKey)>,
    /// The outputs of the pass phrase command, tried on further keys.
    phrases: Vec<Vec<u8>>,
    /// Set once the start is over: no pass phrase is kept from then on.
    forgetful: bool,
    /// The OCSP responses, of which the process has one table.
    pub ocsp: crate::ocsp::Table,
    /// The `acme` sections that lines loading a certificate named, with the
    /// place of the line, for the caller to take.
    pub acme_uses: Vec<(Vec<u8>, Vec<u8>, u32)>,
    /// The files of `ca-sign-file`, by path.
    signing: BTreeMap<Vec<u8>, Arc<CertificateData>>,
}

/// A PEM block of `data`.
pub fn pem(name: &[u8], data: &[u8]) -> Vec<u8> {
    let content = cafile::content_of(data);
    text(&[
        b"-----BEGIN ",
        name,
        b"-----\n",
        &content,
        b"-----END ",
        name,
        b"-----\n",
    ])
}

/// Joins message parts.
fn text(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

impl Store {
    /// Drops the pass phrases of the start, as C does once it has checked the
    /// configuration. A key loaded later asks the command and nothing else.
    pub fn forget_pass_phrases(&mut self) {
        self.phrases.clear();
        self.forgetful = true;
    }

    /// How the certificate kept under `path` was described.
    pub fn described(&self, path: &[u8]) -> Option<&CertificateOptions> {
        self.stored.get(path)
    }

    pub fn new(options: Options) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }

    /// Keeps what was loaded under `name`, complete or not.
    fn keep(&mut self, name: &[u8], loaded: certificate::Loaded) {
        let data = match loaded {
            Ok(data) => Some(Arc::new(data)),
            Err(parts) => {
                self.incomplete.insert(name.to_vec(), parts);
                None
            }
        };
        self.certificates.insert(name.to_vec(), data);
    }

    /// The parts of a certificate that lacks one.
    pub fn incomplete(&self, name: &[u8]) -> Option<&Parts> {
        self.incomplete.get(name).map(Box::as_ref)
    }

    pub fn certificate(&self, path: &[u8]) -> Option<&Arc<CertificateData>> {
        self.certificates.get(path)?.as_ref()
    }

    pub fn ca_file(&self, path: &[u8]) -> Option<&Arc<CaFile>> {
        self.ca_files.get(path)
    }

    /// What `ca-sign-file` named holds.
    pub fn signing_ca(&self, path: &[u8]) -> Option<&Arc<CertificateData>> {
        self.signing.get(path)
    }

    pub fn ca_files(&self) -> impl Iterator<Item = (&[u8], &Arc<CaFile>)> {
        self.ca_files.iter().map(|(k, v)| (k.as_slice(), v))
    }

    /// Leaves exactly these as the loaded certificates and CA files, which
    /// the command line may have changed since they were read.
    pub fn replace_loaded<'a>(
        &mut self,
        certificates: impl Iterator<Item = (&'a [u8], Option<Arc<CertificateData>>)>,
        ca_files: impl Iterator<Item = (&'a [u8], Arc<CaFile>)>,
    ) {
        self.certificates = certificates
            .map(|(name, data)| (name.to_vec(), data))
            .collect();
        self.ca_files = ca_files.map(|(name, file)| (name.to_vec(), file)).collect();
    }

    /// Whether something was entered under the name, complete or not.
    pub fn knows_certificate(&self, path: &[u8]) -> bool {
        self.certificates.contains_key(path)
    }

    /// Every certificate with what it was described with, by name.
    pub fn certificates(
        &self,
    ) -> impl Iterator<Item = (&[u8], Option<&Arc<CertificateData>>, CertificateOptions)> {
        self.certificates.iter().map(|(name, data)| {
            let described = self.stored.get(name).cloned().unwrap_or_default();
            (name.as_slice(), data.as_ref(), described)
        })
    }

    /// Reads a whole file.
    fn read(&self, env: &dyn Environment, path: &[u8]) -> io::Result<Vec<u8>> {
        crate::pem::read_file(env.open(path)?)
    }

    /// The certificate of `server ... crt`: `ssl_sock_load_srv_cert()`.
    /// The error is the text C alerts with.
    pub fn server_certificate(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Arc<CertificateData>, Vec<u8>> {
        let data = match self.certificates.get(path) {
            Some(Some(data)) => data.clone(),
            Some(None) => {
                return Err(text(&[
                    b"unable to load SSL private key into SSL Context '",
                    path,
                    b"'.\n",
                ]));
            }
            None => {
                let missing = match env.is_dir(path) {
                    Ok(false) => None,
                    // Directories are not handled on this side, and C
                    // then reports an `errno` that is left over.
                    Ok(true) => Some("No such file or directory".to_string()),
                    Err(e) => Some(env.error_text(&e)),
                };
                if let Some(reason) = missing {
                    return Err(text(&[
                        b"unable to stat SSL certificate from file '",
                        path,
                        b"' : ",
                        reason.as_bytes(),
                        b".\n",
                    ]));
                }
                self.load_certificate(env, path, reports)?
            }
        };
        check_certificate(&data, path, self.options.security_level)?;
        Ok(data)
    }

    /// Loads `path` with its extra files and keeps it:
    /// `ckch_store_new_load_files_path()`.
    fn load_certificate(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Arc<CertificateData>, Vec<u8>> {
        let data = Arc::new(self.load_files(env, path, reports)?);
        self.certificates.insert(path.to_vec(), Some(data.clone()));
        // Which files it came from, as messages about it name them.
        let mut base = path.to_vec();
        if self.options.extra_files_noext && base.ends_with(b".crt") {
            base.truncate(base.len() - 4);
        }
        let extra = self.options.extra_files;
        let with =
            |wanted: bool, extension: &str| wanted.then(|| text(&[&base, extension.as_bytes()]));
        let own_key = env.is_dir(&text(&[&base, b".key"])).is_ok() && data.key_elsewhere;
        let stored = CertificateOptions {
            files: [
                Some(if own_key {
                    text(&[&base, b".key"])
                } else {
                    path.to_vec()
                }),
                with(extra.ocsp, ".ocsp"),
                with(extra.issuer && data.ocsp.response().is_some(), ".issuer"),
                with(extra.sctl, ".sctl"),
            ],
            default_update: self.options.ocsp_update,
            ..CertificateOptions::default()
        };
        self.stored.insert(path.to_vec(), stored);
        Ok(data)
    }
}
