//! The certificates of a configuration, and what the store of `hap-tls` needs
//! from here: files through [`System`], and variables of the configuration.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use hap_tls::store::{Entry, Store};

use crate::bind::BindTls;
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
    pub(crate) lists: BTreeMap<Vec<u8>, Arc<Vec<Entry<BindTls>>>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Files<'a> {
    pub system: &'a dyn System,
    /// Where `@system-ca` points: `SSL_CERT_DIR`, or [`CA_DIR`].
    pub ca_dir: &'a [u8],
}

fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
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

    fn is_dir(&self, name: &[u8]) -> io::Result<bool> {
        self.system.is_dir(path(name))
    }

    fn read_dir(&self, name: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.system.read_dir(path(name))
    }

    fn error_text(&self, error: &io::Error) -> String {
        os_error(error)
    }

    /// `ssl-passphrase-cmd` is not a keyword yet, so no command is ever
    /// configured; running it fails as a missing program does.
    fn passphrase(&self, _command: &[Vec<u8>], _key_path: &[u8]) -> (u8, Vec<u8>) {
        (1, Vec::new())
    }

    fn system_ca_dir(&self) -> Vec<u8> {
        self.ca_dir.to_vec()
    }
}
