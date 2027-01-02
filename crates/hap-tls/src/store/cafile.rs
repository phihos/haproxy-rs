//! CA and CRL files and directories, `ca-file`, `crl-file` and the like.
//! C: ssl_ckch.c: ssl_store_load_locations_file()
//! C (OpenSSL): by_file.c: X509_load_cert_crl_file_ex(), pem_info.c:
//! PEM_X509_INFO_read_bio_ex()

use std::sync::{Arc, OnceLock};

use rustls::DistinguishedName;

use super::key::{self, KeyError, PassPhrases};
use super::{Environment, Report, Store, text};
use crate::pem::{PemError, Reader, cipher_info};
use crate::server::context::Held;
use crate::server::crl::Crl;
use crate::server::info::Info;
use crate::x509::der::definite;
use crate::x509::{Certificate, check_crl};

/// Which keyword a store was first loaded for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaKind {
    Certificates,
    RevocationLists,
}

/// What a `ca-file` or `crl-file` holds. Both can hold both.
#[derive(Clone, Debug)]
pub struct CaFile {
    pub kind: CaKind,
    pub certificates: Vec<Certificate>,
    /// Revocation lists, DER.
    pub revocation_lists: Vec<Vec<u8>>,
    /// Both of them in the order of OpenSSL's store, which numbers them.
    pub objects: Vec<CaObject>,
    /// What verification makes of them, for all who use the file.
    pub(crate) made: Made,
}

/// C has one store for a file, whoever names it; with the system's
/// authorities a copy for each server or certificate was several hundred kB.
#[derive(Clone, Debug, Default)]
pub(crate) struct Made {
    pub certificates: OnceLock<Option<Arc<[Arc<Info>]>>>,
    pub revocation_lists: OnceLock<Option<Arc<[Arc<Crl>]>>>,
    pub names: OnceLock<Arc<[DistinguishedName]>>,
    /// Of the file alone, as it goes into the id of a context.
    pub context: OnceLock<Arc<[u8]>>,
}

/// One object of a [`CaFile`]: its place among its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaObject {
    Certificate(usize),
    RevocationList(usize),
}

struct NoPhrases;

impl PassPhrases for NoPhrases {
    fn next(&mut self, _attempt: usize) -> Option<Vec<u8>> {
        None
    }
}

impl CaFile {
    fn is_empty(&self) -> bool {
        self.certificates.is_empty() && self.revocation_lists.is_empty()
    }

    /// One without anything, as `new ssl ca-file` makes it.
    pub fn new(kind: CaKind) -> CaFile {
        CaFile {
            kind,
            certificates: Vec::new(),
            revocation_lists: Vec::new(),
            objects: Vec::new(),
            made: Made::default(),
        }
    }

    /// Adds what a payload of the command line holds,
    /// `ssl_store_load_ca_from_buf()`: it must be PEM with something in it,
    /// which need not be a certificate or a list.
    pub fn add_payload(&mut self, payload: &[u8]) -> bool {
        match self.load(payload) {
            Ok(()) => true,
            Err("no certificate or crl found") => has_key(payload),
            Err(_) => false,
        }
    }

    /// Adds what one `X509_INFO` holds: the certificate before the list,
    /// whichever came first.
    fn take(&mut self, entry: Entry, held: &mut Held) {
        self.made = Made::default();
        if let Some(certificate) = entry.certificate
            && held.certificate(&certificate)
        {
            self.objects
                .push(CaObject::Certificate(self.certificates.len()));
            self.certificates.push(certificate);
        }
        if let Some(list) = entry.list
            && held.list(&list)
        {
            self.objects
                .push(CaObject::RevocationList(self.revocation_lists.len()));
            self.revocation_lists.push(list);
        }
    }

    /// Adds the objects of one file, all of them or none; the error is
    /// OpenSSL's reason string.
    fn load(&mut self, content: &[u8]) -> Result<(), &'static str> {
        let mut reader = Reader::new(content);
        let (mut certificates, mut lists) = (Vec::new(), Vec::new());
        loop {
            let block = match reader.next_block() {
                Ok(block) => block,
                Err(PemError::NoStartLine) => break,
                Err(PemError::Silent) => return Err("PEM lib"),
                Err(e) => return Err(e.reason()),
            };
            match block.name.as_slice() {
                b"CERTIFICATE" | b"X509 CERTIFICATE" | b"TRUSTED CERTIFICATE" => {
                    if let Some(why) = block.header_error() {
                        return Err(why);
                    }
                    let parse = if block.name == b"TRUSTED CERTIFICATE" {
                        Certificate::parse_with_trust
                    } else {
                        Certificate::parse
                    };
                    certificates.push(parse(&block.data).map_err(|e| e.reason())?);
                }
                b"X509 CRL" => {
                    if let Some(why) = block.header_error() {
                        return Err(why);
                    }
                    check_crl(&block.data).map_err(|e| e.reason())?;
                    lists.push(definite(&block.data).into_owned());
                }
                // A key is of no use here, but a broken one is an error.
                b"ENCRYPTED PRIVATE KEY" => {
                    cipher_info(&block.header)?;
                }
                name if name != b"ENCRYPTED PRIVATE KEY"
                    && name.windows(11).any(|w| w == b"PRIVATE KEY") =>
                {
                    let encryption = cipher_info(&block.header)?;
                    let known = matches!(
                        name,
                        b"PRIVATE KEY"
                            | b"RSA PRIVATE KEY"
                            | b"EC PRIVATE KEY"
                            | b"DSA PRIVATE KEY"
                    );
                    if !known {
                        return Err("unsupported");
                    }
                    // A header of any length means the key is encrypted and
                    // is left as it is.
                    if block.header.len() > 10 {
                        continue;
                    }
                    if encryption.is_some() {
                        return Err("bad password read");
                    }
                    let pem = super::pem(&block.name, &block.data);
                    if let Err(e) = key::read(&pem, &mut NoPhrases)
                        && e != KeyError::NoPassword
                    {
                        // The reason OpenSSL has no words for.
                        return Err(
                            match block.name == b"PRIVATE KEY"
                                && key::unknown_algorithm(&block.data)
                            {
                                true => "(null)",
                                false => "unsupported",
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        if certificates.is_empty() && lists.is_empty() {
            return Err("no certificate or crl found");
        }
        // OpenSSL adds them as `PEM_X509_INFO_read_bio()` groups them: a new
        // entry begins with a block of a kind which the current one has. Not
        // every object which is there already is added again.
        let mut held = Held::default();
        for object in &self.objects {
            match *object {
                CaObject::Certificate(at) => {
                    self.certificates.get(at).map(|c| held.certificate(c));
                }
                CaObject::RevocationList(at) => {
                    self.revocation_lists.get(at).map(|l| held.list(l));
                }
            }
        }
        let mut reader = Reader::new(content);
        let (mut certificates, mut lists) = (certificates.into_iter(), lists.into_iter());
        let mut entry = Entry::default();
        while let Ok(block) = reader.next_block() {
            match block.name.as_slice() {
                b"CERTIFICATE" | b"X509 CERTIFICATE" | b"TRUSTED CERTIFICATE" => {
                    if entry.certificate.is_some() {
                        self.take(std::mem::take(&mut entry), &mut held);
                    }
                    entry.certificate = certificates.next();
                }
                b"X509 CRL" => {
                    if entry.list.is_some() {
                        self.take(std::mem::take(&mut entry), &mut held);
                    }
                    entry.list = lists.next();
                }
                name if name.windows(11).any(|w| w == b"PRIVATE KEY") => {
                    if entry.key {
                        self.take(std::mem::take(&mut entry), &mut held);
                    }
                    entry.key = true;
                }
                _ => {}
            }
        }
        self.take(entry, &mut held);
        Ok(())
    }
}

/// One `X509_INFO`.
#[derive(Default)]
struct Entry {
    certificate: Option<Certificate>,
    list: Option<Vec<u8>>,
    key: bool,
}

/// Whether there is a key block, which `PEM_X509_INFO_read_bio()` counts.
fn has_key(content: &[u8]) -> bool {
    let mut reader = Reader::new(content);
    while let Ok(block) = reader.next_block() {
        if block.name.ends_with(b"PRIVATE KEY") {
            return true;
        }
    }
    false
}

/// The body of a PEM block for `data`.
pub(super) fn content_of(data: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len() * 2);
    for (i, chunk) in data.chunks(3).enumerate() {
        let mut word = [0; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes(word);
        for k in 0..4 {
            out.push(if k <= chunk.len() {
                DIGITS[(word >> (18 - 6 * k)) as usize & 63]
            } else {
                b'='
            });
        }
        if i % 16 == 15 {
            out.push(b'\n');
        }
    }
    if out.last() != Some(&b'\n') {
        out.push(b'\n');
    }
    out
}

/// The files of a CA directory that are loaded.
fn taken(name: &[u8]) -> bool {
    !name.starts_with(b".")
        && [&b".pem"[..], b".crt", b".cer", b".crl"]
            .iter()
            .any(|e| name.ends_with(e))
}

impl Store {
    /// `ssl_store_load_locations_file()`. `false` when the store could not be
    /// made, after the alert that says why.
    pub fn load_ca_file(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        kind: CaKind,
        reports: &mut Vec<Report>,
    ) -> bool {
        if self.ca_files.contains_key(path) {
            return true;
        }
        let cannot_open = |reason: &str| {
            Report::alert(text(&[
                b"Couldn't open the ca-file '",
                path,
                b"' (",
                reason.as_bytes(),
                b").\n",
            ]))
        };
        let directory = if path == b"@system-ca" {
            Some(env.system_ca_dir())
        } else {
            match env.is_dir(path) {
                Ok(true) => Some(path.to_vec()),
                Ok(false) => None,
                Err(e) => {
                    reports.push(cannot_open(&env.error_text(&e)));
                    return false;
                }
            }
        };
        let mut loaded = CaFile::new(kind);
        match directory {
            None => {
                let added = match self.read(env, path) {
                    Ok(content) => loaded.load(&content),
                    // OpenSSL has no text for a system error.
                    Err(_) => Err("(null)"),
                };
                if let Err(reason) = added {
                    reports.push(cannot_open(reason));
                    return false;
                }
            }
            Some(directory) => {
                let Ok(mut names) = env.read_dir(&directory) else {
                    return false;
                };
                names.sort();
                for name in names.iter().filter(|n| taken(n)) {
                    let file = text(&[&directory, b"/", name]);
                    let added = match self.read(env, &file) {
                        Ok(content) => loaded.load(&content),
                        Err(_) => Err("(null)"),
                    };
                    if let Err(reason) = added {
                        reports.push(Report::warning(text(&[
                            b"ca-file: '",
                            path,
                            b"' couldn't load '",
                            &file,
                            b"' (",
                            reason.as_bytes(),
                            b")\n",
                        ])));
                    }
                }
            }
        }
        if loaded.is_empty() {
            reports.push(Report::warning(text(&[
                b"ca-file: 0 CA were loaded from '",
                path,
                b"'\n",
            ])));
        }
        self.ca_files.insert(path.to_vec(), Arc::new(loaded));
        true
    }
}
