//! The certificates of a configuration, and what the store of `hap-tls` needs
//! from here: files through [`System`], and variables of the configuration.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use hap_sample::expr::{JwtCertificates, JwtKey};
use hap_tls::store::{Entry, Report, Store};

use crate::bind::BindTls;
use crate::diag::Diagnostics;
use crate::env::Environment;
use crate::global::System;
use crate::text::os_error;

/// OpenSSL's default certificate directory.
pub(crate) const CA_DIR: &[u8] = b"/usr/lib/ssl/certs";

/// Everything that has been loaded.
#[derive(Clone, Debug, Default)]
pub struct Certificates {
    pub store: Store,
    /// The `crt-list` files and certificate directories, which C reads once
    /// however many lines name them.
    pub lists: BTreeMap<Vec<u8>, CrtList>,
    /// A `CertCache.set` of a script's body has succeeded, after which C's
    /// lock on the certificates stays taken (`hlua_ckch_set` unlocks twice).
    pub locked: bool,
    /// The variables as the last file left them, for the pass phrase command
    /// of certificates that are loaded by the checks.
    pub(crate) env: Environment,
}

impl Certificates {
    /// What a command started for them inherits: in C `setenv` and its kind
    /// change the environment of the process itself.
    pub fn command_variables(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.env.entries()
    }
}

/// A `crt-list` or a certificate directory.
#[derive(Clone, Debug)]
pub struct CrtList {
    pub entries: Arc<Vec<Entry<BindTls>>>,
    /// The lines of the file, which entries added later count on from; 0 for
    /// a directory.
    pub lines: u32,
    pub directory: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Files<'a> {
    pub system: &'a dyn System,
    /// Where `@system-ca` points: `SSL_CERT_DIR`, or [`CA_DIR`].
    pub ca_dir: &'a [u8],
    /// What the pass phrase command inherits.
    pub env: &'a Environment,
}

/// `PEM_BUFSIZE`, all that is taken of a pass phrase.
const PHRASE_SIZE: u64 = 1024;

fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// The certificates as the `jwt_*` converters of a rule see them.
pub(crate) struct Known<'a> {
    pub files: Files<'a>,
    pub store: &'a mut Store,
    /// What loading one said.
    pub reports: Vec<Report>,
}

impl JwtCertificates for Known<'_> {
    fn key(&self, name: &[u8]) -> JwtKey {
        match self.store.jwt_key(name) {
            hap_tls::store::JwtKey::Unknown => JwtKey::Unknown,
            hap_tls::store::JwtKey::Unavailable => JwtKey::Unavailable,
            hap_tls::store::JwtKey::Private => JwtKey::Private,
        }
    }

    fn load(&mut self, name: &[u8]) {
        self.store.jwt_load(&self.files, name, &mut self.reports);
    }
}

/// Gives what the store had to say.
pub(crate) fn say(diag: &mut Diagnostics, reports: Vec<Report>) {
    for report in reports {
        if report.alert {
            diag.alert(message(&report.message));
        } else {
            diag.warning(message(&report.message));
        }
    }
}

/// What a start refuses a key of an unsupported curve as.
pub(crate) fn unsupported_key(name: &[u8]) -> Vec<u8> {
    [&b"the elliptic curve of the JWT key of "[..], name].concat()
}

/// A message of the store without its last newline, which [`Diagnostics`]
/// adds.
///
/// [`Diagnostics`]: crate::diag::Diagnostics
pub(crate) fn message(text: &[u8]) -> &[u8] {
    text.strip_suffix(b"\n").unwrap_or(text)
}

impl hap_tls::store::Environment for Files<'_> {
    fn open(&self, name: &[u8]) -> io::Result<Box<dyn Read + '_>> {
        self.system.open(path(name))
    }

    fn seekable(&self, name: &[u8]) -> bool {
        self.system.seekable(path(name))
    }

    fn is_dir(&self, name: &[u8]) -> io::Result<bool> {
        self.system.is_dir(path(name))
    }

    fn read_dir(&self, name: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.system.read_dir(path(name))
    }

    fn error_text(&self, error: &io::Error) -> String {
        os_error(error)
    }

    /// `ssl_sock_passwd_cb()`: the command gets the path of the key as its
    /// first argument.
    fn passphrase(&self, command: &[Vec<u8>], key_path: &[u8]) -> (u8, Vec<u8>) {
        let mut words: Vec<&[u8]> = command.iter().map(Vec::as_slice).collect();
        words.insert(words.len().min(1), key_path);
        // C's child exits with 1 when it cannot run the program.
        self.system
            .run(&words, self.env, PHRASE_SIZE)
            .unwrap_or((1, Vec::new()))
    }

    fn system_ca_dir(&self) -> Vec<u8> {
        self.ca_dir.to_vec()
    }
}
