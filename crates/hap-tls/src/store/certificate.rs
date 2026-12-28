//! A certificate with its key and what comes with it, from a PEM file and the
//! files next to it.
//! C: ssl_ckch.c: ssl_sock_load_files_into_ckch(),
//! ssl_sock_load_pem_into_ckch()

use std::io::Read;
use std::sync::Arc;

use super::crtlist::MAX_PATH;
use super::generate::{KeyKind, dummy_certificate};
use super::key::{self, KeyError, PassPhrases, PrivateKey};
use super::options::{CertificateOptions, check_generation};
use super::{Environment, Report, Store, text};
use crate::algorithms::dh_decode;
use crate::ocsp::Held;
use crate::pem::{PemError, Reader};
use crate::x509::Certificate;

/// Which other files are looked for, `ssl-load-extra-files`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ExtraFiles {
    pub bundle: bool,
    pub sctl: bool,
    pub ocsp: bool,
    pub issuer: bool,
    pub key: bool,
}

fn no_key(path: &[u8], error: KeyError) -> Vec<u8> {
    text(&[
        b"unable to load private key from file '",
        path,
        b"' (",
        error.openssl().as_bytes(),
        b").\n",
    ])
}

impl ExtraFiles {
    pub const NONE: Self = Self {
        bundle: false,
        sctl: false,
        ocsp: false,
        issuer: false,
        key: false,
    };
    pub const ALL: Self = Self {
        bundle: true,
        sctl: true,
        ocsp: true,
        issuer: true,
        key: true,
    };
}

/// A certificate as configured.
#[derive(Debug, Clone)]
pub struct CertificateData {
    pub certificate: Certificate,
    pub key: PrivateKey,
    /// The key was not in the file of the certificate.
    pub(super) key_elsewhere: bool,
    /// The intermediate certificates, as they are to be sent.
    pub chain: Vec<Certificate>,
    /// The file of `issuers-chain-path` the chain is from.
    pub chain_file: Option<Vec<u8>>,
    /// Reading the key asked for a pass phrase.
    pub encrypted: bool,
    /// The `DH PARAMETERS` of the file, DER.
    pub dh_parameters: Option<Vec<u8>>,
    pub sctl: Option<Vec<u8>>,
    /// The stapled response, DER, not looked into.
    pub ocsp: Held,
    pub ocsp_issuer: Option<Certificate>,
}

/// A chain of `issuers-chain-path`.
#[derive(Clone, Debug)]
pub(super) struct IssuerChain {
    path: Vec<u8>,
    chain: Vec<Certificate>,
}

/// What a PEM file holds. All of it is optional: the key may be elsewhere,
/// and OpenSSL can fail to read a certificate without saying so.
#[derive(Default)]
struct PemContent {
    key: Option<PrivateKey>,
    certificate: Option<Certificate>,
    chain: Vec<Certificate>,
    chain_file: Option<Vec<u8>>,
    dh_parameters: Option<Vec<u8>>,
    encrypted: bool,
}

/// The cached pass phrases, then one run of the command.
struct Phrases<'a> {
    cache: &'a mut Vec<Vec<u8>>,
    env: &'a dyn Environment,
    command: Option<&'a [Vec<u8>]>,
    path: &'a [u8],
    /// Set once the command has been asked.
    asked: bool,
    /// Set once a pass phrase was wanted.
    wanted: bool,
    reports: &'a mut Vec<Report>,
}

impl PassPhrases for Phrases<'_> {
    fn next(&mut self, attempt: usize) -> Option<Vec<u8>> {
        self.wanted = true;
        let Some(command) = self.command else {
            if attempt == 0 {
                self.reports.push(Report::alert(
                    b"Trying to load a passphrase-protected private key without an \
                      'ssl-passphrase-cmd' defined.\n"
                        .to_vec(),
                ));
            }
            return None;
        };
        // C goes through the cache and then, if the key is still closed, would
        // loop for ever instead of asking the command; it is asked here.
        if let Some(phrase) = self.cache.get(attempt) {
            return Some(phrase.clone());
        }
        if self.asked {
            return None;
        }
        self.asked = true;
        let (status, phrase) = self.env.passphrase(command, self.path);
        if !phrase.is_empty() {
            self.cache.push(phrase.clone());
        }
        if status != 0 {
            let message = format!("ssl_sock_passwd_cb: external tool error ({status})\n");
            self.reports.push(Report::alert(message.into_bytes()));
            return None;
        }
        Some(phrase)
    }
}

/// The blocks `PEM_read_bio_X509()` takes.
fn is_certificate(name: &[u8]) -> bool {
    matches!(name, b"CERTIFICATE" | b"X509 CERTIFICATE")
}

/// The next certificate of a file, or what is said about it. `Ok(None)` when
/// there is no further one; `trusted` also takes `TRUSTED CERTIFICATE`.
fn next_certificate(
    reader: &mut Reader,
    trusted: bool,
) -> Result<Option<Certificate>, &'static str> {
    loop {
        let block = match reader.next_block() {
            Ok(block) => block,
            Err(PemError::NoStartLine) => return Ok(None),
            Err(e) => return Err(e.reason()),
        };
        if is_certificate(&block.name) || trusted && block.name == b"TRUSTED CERTIFICATE" {
            if let Some(why) = block.header_error() {
                return Err(why);
            }
            let parse = if trusted {
                Certificate::parse_with_trust
            } else {
                Certificate::parse
            };
            return parse(&block.data).map(Some).map_err(|e| e.reason());
        }
    }
}

/// Reads the first certificate of a file, `PEM_read_bio_X509_AUX()`.
pub(super) fn first_certificate(content: &[u8]) -> Result<Certificate, &'static str> {
    next_certificate(&mut Reader::new(content), true)?.ok_or("no start line")
}

/// The DH parameters of a file, `ssl_sock_get_dh_from_bio()`.
fn dh_parameters(content: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::new(content);
    while !reader.at_end() {
        match reader.next_block() {
            Ok(block) if block.name == b"DH PARAMETERS" && dh_decode(&block.data).is_some() => {
                return Some(block.data);
            }
            Ok(_) => {}
            Err(PemError::NoStartLine) => break,
            Err(_) => {}
        }
    }
    None
}

/// `ssl_sock_parse_sctl()`: a list of length-prefixed entries.
fn valid_sctl(data: &[u8]) -> bool {
    let entry = |d: &[u8]| {
        let (length, rest) = d.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_be_bytes(*length));
        rest.get(length..).map(<[u8]>::len)
    };
    let Some((length, mut rest)) = data.split_first_chunk::<2>() else {
        return false;
    };
    if usize::from(u16::from_be_bytes(*length)) != rest.len() {
        return false;
    }
    while !rest.is_empty() {
        let Some(left) = entry(rest) else {
            return false;
        };
        rest = &rest[rest.len() - left..];
    }
    true
}

impl Store {
    /// `ssl_sock_load_pem_into_ckch()`. A certificate that OpenSSL fails to
    /// read without an error is only mentioned in `said`, and the file then
    /// gives nothing.
    fn load_pem(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        said: &mut Vec<u8>,
        reports: &mut Vec<Report>,
    ) -> Result<PemContent, Vec<u8>> {
        let Ok(content) = self.read(env, path) else {
            return Err(text(&[b"cannot open the file '", path, b"'.\n"]));
        };
        self.parse_pem(env, path, &content, said, reports)
    }

    fn parse_pem(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        content: &[u8],
        said: &mut Vec<u8>,
        reports: &mut Vec<Report>,
    ) -> Result<PemContent, Vec<u8>> {
        // Errors with the key are not reported: it may be in another file.
        let (key, encrypted) = self.read_key(env, path, content, reports);
        let key = key.ok();
        // C goes back to the start of the file for what it reads next.
        if !env.seekable(path) {
            return Err(text(&[
                b"an error occurred while reading the file '",
                path,
                b"'.\n",
            ]));
        }
        let dh_parameters = dh_parameters(content);

        let failed = |what: &str, why: &str, end: &[u8]| {
            text(&[
                b"unable to load ",
                what.as_bytes(),
                b" from file '",
                path,
                b"': ",
                why.as_bytes(),
                end,
            ])
        };
        let mut reader = Reader::new(content);
        let certificate = match next_certificate(&mut reader, true) {
            Ok(Some(certificate)) => certificate,
            Ok(None) => return Err(failed("certificate", "no start line", b".\n")),
            Err(why) if why == PemError::Silent.reason() => {
                said.extend(failed("certificate", why, b".\n"));
                return Ok(PemContent::default());
            }
            Err(why) => return Err(failed("certificate", why, b".\n")),
        };
        let mut chain = Vec::new();
        loop {
            match next_certificate(&mut reader, false) {
                Ok(Some(next)) => chain.push(next),
                Ok(None) => break,
                Err(why) if why == PemError::Silent.reason() => break,
                Err(why) => return Err(failed("certificate chain", why, b"\n")),
            }
        }
        let mut chain_file = None;
        if chain.is_empty()
            && let Some(issuer) = self.issuer_chain(&certificate)
        {
            chain = issuer.chain.clone();
            chain_file = Some(issuer.path.clone());
        }
        Ok(PemContent {
            key,
            certificate: Some(certificate),
            chain,
            chain_file,
            encrypted,
            dh_parameters,
        })
    }

    fn read_key(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        content: &[u8],
        reports: &mut Vec<Report>,
    ) -> (Result<PrivateKey, KeyError>, bool) {
        let mut once = Vec::new();
        let mut phrases = Phrases {
            cache: if self.forgetful {
                &mut once
            } else {
                &mut self.phrases
            },
            env,
            command: self.options.passphrase_command.as_deref(),
            path,
            asked: false,
            wanted: false,
            reports,
        };
        let key = key::read(content, &mut phrases);
        (key, phrases.wanted)
    }

    /// The private key `path` holds, as an ACME account key is read. None
    /// for a directory, which opens and holds none. The error is the text of C.
    pub fn check_private_key(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<Option<PrivateKey>, Vec<u8>> {
        if env.is_dir(path).unwrap_or(false) {
            let none = self.read_key(env, path, b"", reports).0;
            return none.map(Some).map_err(|e| no_key(path, e));
        }
        self.load_key(env, path, reports).map(|(key, _)| Some(key))
    }

    /// `ssl_sock_load_key_into_ckch()`
    fn load_key(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<(PrivateKey, bool), Vec<u8>> {
        // C says nothing of a file that it cannot open.
        let content = self.read(env, path).map_err(|_| Vec::new())?;
        let (key, encrypted) = self.read_key(env, path, &content, reports);
        key.map(|key| (key, encrypted)).map_err(|e| no_key(path, e))
    }

    /// `ssl_sock_load_files_into_ckch()`
    pub(super) fn load_files(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<CertificateData, Vec<u8>> {
        // What has been said so far; it prefixes any later error.
        let mut said = Vec::new();
        let pem = self.load_pem(env, path, &mut said, reports)?;
        let fail = |said: &mut Vec<u8>, parts: &[&[u8]]| {
            let mut message = std::mem::take(said);
            message.extend(text(parts));
            message
        };

        let mut base = path.to_vec();
        if self.options.extra_files_noext && base.ends_with(b".crt") {
            base.truncate(base.len() - 4);
        }
        let extra = self.options.extra_files;
        // The name of a file beside the certificate, or what C says of one
        // beyond `MAXPATHLEN`, whether or not the file is there.
        let with = |said: &mut Vec<u8>, extension: &str| {
            let file = text(&[&base, extension.as_bytes()]);
            if file.len() > MAX_PATH {
                return Err(fail(said, &[b" '", &file, b"' filename too long'.\n"]));
            }
            Ok(file)
        };

        let key_elsewhere = pem.key.is_none();
        let mut encrypted = pem.encrypted;
        let key = match pem.key {
            Some(key) => key,
            None => {
                if !extra.key {
                    return Err(fail(
                        &mut said,
                        &[b"No Private Key found in '", &base, b"'.\n"],
                    ));
                }
                let file = with(&mut said, ".key")?;
                let mut key = None;
                if env.is_dir(&file).is_ok() {
                    match self.load_key(env, &file, reports) {
                        Ok((found, asked)) => (key, encrypted) = (Some(found), asked),
                        Err(why) => {
                            said.extend(why);
                            return Err(fail(
                                &mut said,
                                &[
                                    b" '",
                                    &file,
                                    b"' is present but cannot be read or parsed'.\n",
                                ],
                            ));
                        }
                    }
                }
                let Some(key) = key else {
                    return Err(fail(
                        &mut said,
                        &[b"No Private Key found in '", &file, b"'.\n"],
                    ));
                };
                key
            }
        };

        let certificate = pem.certificate.filter(|c| key.matches(&c.public_key));
        let Some(certificate) = certificate else {
            return Err(fail(
                &mut said,
                &[
                    b"inconsistencies between private key and certificate loaded '",
                    path,
                    b"'.\n",
                ],
            ));
        };
        let mut data = CertificateData {
            certificate,
            key,
            key_elsewhere,
            chain: pem.chain,
            chain_file: pem.chain_file,
            encrypted,
            dh_parameters: pem.dh_parameters,
            sctl: None,
            ocsp: Held::default(),
            ocsp_issuer: None,
        };

        if extra.sctl
            && let file = with(&mut said, ".sctl")?
            && env.is_dir(&file).is_ok()
        {
            let sctl = self.read_limited(env, &file).ok().filter(|s| valid_sctl(s));
            if sctl.is_none() {
                return Err(fail(
                    &mut said,
                    &[
                        b" '",
                        &file,
                        b".sctl' is present but cannot be read or parsed'.\n",
                    ],
                ));
            }
            data.sctl = sctl;
        }

        if extra.ocsp
            && let file = with(&mut said, ".ocsp")?
            && env.is_dir(&file).is_ok()
        {
            match self.read_limited(env, &file) {
                Ok(response) => data.ocsp = Held::of(Some(response)),
                Err(why) => return Err(fail(&mut said, &[why.as_bytes()])),
            }
        }

        if data.ocsp.response().is_some()
            && extra.issuer
            && let file = with(&mut said, ".issuer")?
            && env.is_dir(&file).is_ok()
        {
            let Ok(content) = self.read(env, &file) else {
                return Err(fail(&mut said, &[]));
            };
            let Ok(issuer) = first_certificate(&content) else {
                return Err(fail(
                    &mut said,
                    &[b"'", &file, b"' cannot be read or parsed'.\n"],
                ));
            };
            if !crate::ocsp::check_issued(&issuer, &data.certificate) {
                return Err(fail(&mut said, &[b" '", &file, b"' is not an issuer'.\n"]));
            }
            data.ocsp_issuer = Some(issuer);
        }
        Ok(data)
    }

    /// `ckch_store_load_files()`: the parts a line names, each read from the
    /// file given, completed with the bases. Unlike the files that are found
    /// by themselves, the key is not held against the certificate here.
    pub(super) fn load_named(
        &mut self,
        env: &dyn Environment,
        file: &[u8],
        options: &CertificateOptions,
        bases: Bases,
        notices: &mut Vec<Vec<u8>>,
        reports: &mut Vec<Report>,
    ) -> Result<(Loaded, Vec<u8>), Vec<u8>> {
        // The message names the file as the line has it.
        let unreadable = |mut said: Vec<u8>, file: &[u8]| {
            said.extend(text(&[b" '", file, b"' cannot be read or parsed."]));
            said
        };
        let under = |base: Option<&[u8]>, file: &[u8]| {
            path_base(base, file).map_err(|why| unreadable(why, file))
        };
        let mut said = Vec::new();
        let path = under(bases.crt, file)?;
        let kind = check_generation(options).map_err(|why| unreadable(why, file))?;
        let mut pem = match kind {
            Some(kind) => self
                .made_up(kind, options.generate_dummy)
                .map_err(|why| unreadable(why, file))?,
            None if options.acme.is_some() && missing(env, &path) => {
                notices.push(text(&[
                    b"No certificate available for '",
                    &path,
                    b"', generating a temporary key pair before getting the ACME certificate\n",
                ]));
                self.temporary().map_err(|why| unreadable(why, file))?
            }
            None => self
                .load_pem(env, &path, &mut said, reports)
                .map_err(|why| unreadable(why, file))?,
        };
        let [key, ocsp, issuer, sctl] = &options.files;
        if let Some(file) = key {
            let path = under(bases.key, file)?;
            if options.acme.is_some() && missing(env, &path) {
                if pem.key.is_none() {
                    let made = self.temporary().map_err(|why| unreadable(why, file))?;
                    pem.key = made.key;
                }
            } else {
                let found = self.load_key(env, &path, reports);
                let found = found.map_err(|why| unreadable([&said[..], &why].concat(), file))?;
                (pem.key, pem.encrypted) = (Some(found.0), found.1);
            }
        }
        let mut ocsp_response = None;
        if let Some(file) = ocsp {
            let path = under(bases.crt, file)?;
            let found = self.read_limited(env, &path);
            // C's OCSP reader writes over what had been said.
            ocsp_response = Some(found.map_err(|why| unreadable(why.as_bytes().to_vec(), file))?);
        }
        let mut ocsp_issuer = None;
        if let Some(file) = issuer {
            let path = under(bases.crt, file)?;
            let content = self
                .read(env, &path)
                .map_err(|_| unreadable(said.clone(), file))?;
            let found = first_certificate(&content).map_err(|_| {
                let why = text(&[&said, b"'", &path, b"' cannot be read or parsed'.\n"]);
                unreadable(why, file)
            })?;
            ocsp_issuer = Some(found);
        }
        let mut list = None;
        if let Some(file) = sctl {
            let path = under(bases.crt, file)?;
            let found = self.read_limited(env, &path).ok().filter(|s| valid_sctl(s));
            list = Some(found.ok_or_else(|| unreadable(said.clone(), file))?);
        }
        // Without one of the two there is nothing to make a context of, which
        // is said when that is tried.
        let (key, certificate) = match (pem.key, pem.certificate) {
            (Some(key), Some(certificate)) => (key, certificate),
            (key, certificate) => {
                let parts = Parts {
                    certificate,
                    key,
                    chain: pem.chain,
                    chain_file: pem.chain_file,
                    encrypted: pem.encrypted,
                    dh_parameters: pem.dh_parameters,
                    sctl: list,
                    ocsp: Held::of(ocsp_response),
                    ocsp_issuer,
                };
                return Ok((Err(Box::new(parts)), said));
            }
        };
        let data = CertificateData {
            certificate,
            key,
            key_elsewhere: false,
            chain: pem.chain,
            chain_file: pem.chain_file,
            encrypted: pem.encrypted,
            dh_parameters: pem.dh_parameters,
            sctl: list,
            ocsp: Held::of(ocsp_response),
            ocsp_issuer,
        };
        Ok((Ok(data), said))
    }

    /// A key and an expired certificate of its own, for `generate-dummy`.
    fn made_up(&mut self, kind: KeyKind, dummy: bool) -> Result<PemContent, Vec<u8>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        // A size there is no code for gives an RSA key of the usual size, and
        // `generate-dummy` refuses the start anyway.
        let made = dummy_certificate(kind, now)
            .or_else(|| dummy.then(|| dummy_certificate(KeyKind::Rsa(2048), now))?);
        let (certificate, key) = made.ok_or_else(|| b"Couldn't generate a keypair.".to_vec())?;
        Ok(PemContent {
            key: Some(key),
            certificate: Some(certificate),
            ..PemContent::default()
        })
    }

    /// The temporary pair of `acme`, one for all certificates
    /// (`acme_gen_tmp_x509()`).
    fn temporary(&mut self) -> Result<PemContent, Vec<u8>> {
        if self.temporary.is_none() {
            let made = self.made_up(KeyKind::Rsa(2048), false)?;
            self.temporary = made.certificate.zip(made.key);
        }
        let pair = self.temporary.clone();
        let (certificate, key) = pair.ok_or_else(|| b"Couldn't generate a keypair.".to_vec())?;
        Ok(PemContent {
            key: Some(key),
            certificate: Some(certificate),
            ..PemContent::default()
        })
    }

    /// Reads at most a buffer's worth, as C does for the DER files.
    fn read_limited(&self, env: &dyn Environment, path: &[u8]) -> Result<Vec<u8>, &'static str> {
        let Ok(file) = env.open(path) else {
            return Err("Error opening OCSP response file");
        };
        let mut content = Vec::new();
        file.take(self.options.buffer_size as u64)
            .read_to_end(&mut content)
            .map_err(|_| "Error reading OCSP response from file")?;
        Ok(content)
    }

    /// Loads `ca-sign-file`, which holds a certificate with its key, as any
    /// certificate is loaded: `ssl_sock_gencert_load_ca()`.
    pub fn check_signing_ca(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        reports: &mut Vec<Report>,
    ) -> Result<(), Vec<u8>> {
        let data = self.load_files(env, path, reports)?;
        self.signing.insert(path.to_vec(), Arc::new(data));
        Ok(())
    }

    /// Forgets the chains of an earlier `issuers-chain-path`.
    pub fn clear_issuer_chains(&mut self) {
        self.issuers.clear();
    }

    /// `ssl_load_global_issuer_from_BIO()`: a chain to complete certificates
    /// with. The warning, if there is one, is returned.
    pub fn add_issuer_chain(&mut self, path: &[u8], content: &[u8]) -> Option<Vec<u8>> {
        let mut reader = Reader::new(content);
        let mut chain = Vec::new();
        while let Ok(Some(next)) = next_certificate(&mut reader, false) {
            chain.push(next);
        }
        let refused = |why: &str| {
            Some(text(&[
                b"unable to load issuers-chain ",
                path,
                b" : ",
                why.as_bytes(),
                b".\n",
            ]))
        };
        let Some(first) = chain.first() else {
            return refused("pem certificate not found");
        };
        let Some(key_id) = &first.subject_key_id else {
            return refused("SubjectKeyIdentifier not found");
        };
        let known = self.issuers.iter().find(|i| {
            i.chain.first().is_some_and(|c| {
                c.subject_key_id.as_ref() == Some(key_id) && c.subject.der == first.subject.der
            })
        });
        if let Some(known) = known {
            return Some(text(&[
                b"duplicate issuers-chain ",
                path,
                b": ",
                &known.path,
                b" already in store\n",
            ]));
        }
        self.issuers.push(IssuerChain {
            path: path.to_vec(),
            chain,
        });
        None
    }

    /// The certificate of `issuers-chain-path` which issued `certificate`
    /// (`get_issuer_from_chain()`).
    pub fn issuer_of(&self, certificate: &Certificate) -> Option<Certificate> {
        let chain = &self.issuer_chain(certificate)?.chain;
        chain
            .iter()
            .find(|c| crate::ocsp::check_issued(c, certificate))
            .cloned()
    }

    /// `ssl_get0_issuer_chain()`
    fn issuer_chain(&self, certificate: &Certificate) -> Option<&IssuerChain> {
        let wanted = certificate.authority_key_id.as_ref()?.key_id.as_ref()?;
        self.issuers.iter().find(|i| {
            i.chain
                .first()
                .is_some_and(|c| c.subject_key_id.as_ref() == Some(wanted) && c.issued(certificate))
        })
    }
}

/// What keywords name: a certificate, or the parts there are when it lacks
/// its key or itself.
pub(super) type Loaded = Result<CertificateData, Box<Parts>>;

/// The `crt-base` and `key-base` in force where keywords name files.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bases<'a> {
    pub crt: Option<&'a [u8]>,
    pub key: Option<&'a [u8]>,
}

/// `PATH_MAX`
const PATH_MAX: usize = 4096;

/// `path_base()`: a relative name is under the base, if there is one.
fn path_base(base: Option<&[u8]>, path: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let joined = match base {
        Some(base) if !base.is_empty() && !path.starts_with(b"/") => text(&[base, b"/", path]),
        _ => path.to_vec(),
    };
    if joined.len() >= PATH_MAX {
        let base = base.unwrap_or(b"(null)");
        return Err(text(&[b"'", base, b"/", path, b"' : path too long"]));
    }
    Ok(joined)
}

fn missing(env: &dyn Environment, path: &[u8]) -> bool {
    matches!(env.is_dir(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// The file of a certificate a payload of the command line replaces, by the
/// suffix of the name it is given under (`cert_exts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Pem,
    Key,
    Ocsp,
    Sctl,
    Issuer,
}

/// A certificate as the command line changes it, of which anything may be
/// missing until it is committed: `ckch_data`.
#[derive(Clone, Debug, Default)]
pub struct Parts {
    pub certificate: Option<Certificate>,
    pub key: Option<PrivateKey>,
    pub chain: Vec<Certificate>,
    pub chain_file: Option<Vec<u8>>,
    pub encrypted: bool,
    pub dh_parameters: Option<Vec<u8>>,
    pub sctl: Option<Vec<u8>>,
    pub ocsp: Held,
    pub ocsp_issuer: Option<Certificate>,
}

impl CertificateData {
    /// The same with `held` for what it holds of OCSP.
    pub fn with_ocsp(&self, held: Held) -> CertificateData {
        CertificateData {
            ocsp: held,
            ..self.clone()
        }
    }
}

impl From<&CertificateData> for Parts {
    fn from(data: &CertificateData) -> Self {
        Parts {
            certificate: Some(data.certificate.clone()),
            key: Some(data.key.clone()),
            chain: data.chain.clone(),
            chain_file: data.chain_file.clone(),
            encrypted: data.encrypted,
            dh_parameters: data.dh_parameters.clone(),
            sctl: data.sctl.clone(),
            ocsp: data.ocsp.clone(),
            ocsp_issuer: data.ocsp_issuer.clone(),
        }
    }
}

impl Parts {
    /// Whether there is a key and it is not the one of the certificate
    /// (`ckch_store_update_init()`).
    pub fn inconsistent(&self) -> bool {
        self.key.as_ref().is_some_and(|key| {
            !self
                .certificate
                .as_ref()
                .is_some_and(|c| key.matches(&c.public_key))
        })
    }

    /// What a TLS context is made of, when nothing is missing.
    pub fn complete(&self) -> Option<CertificateData> {
        Some(CertificateData {
            certificate: self.certificate.clone()?,
            key: self.key.clone()?,
            key_elsewhere: false,
            chain: self.chain.clone(),
            chain_file: self.chain_file.clone(),
            encrypted: self.encrypted,
            dh_parameters: self.dh_parameters.clone(),
            sctl: self.sctl.clone(),
            ocsp: self.ocsp.share(),
            ocsp_issuer: self.ocsp_issuer.clone(),
        })
    }
}

/// The suffixes `CertCache.set` knows as field names (`cert_exts`).
const FIELDS: [(&[u8], PayloadKind); 5] = [
    (b"", PayloadKind::Pem),
    (b"key", PayloadKind::Key),
    (b"ocsp", PayloadKind::Ocsp),
    (b"sctl", PayloadKind::Sctl),
    (b"issuer", PayloadKind::Issuer),
];

impl Store {
    /// What there is of the certificate entered under `path`.
    pub fn parts(&self, path: &[u8]) -> Option<Parts> {
        match self.certificates.get(path)? {
            Some(data) => Some(Parts::from(data.as_ref())),
            None => Some(self.incomplete(path).cloned().unwrap_or_default()),
        }
    }

    /// Puts `parts` in place of the certificate entered under `path`.
    pub fn replace(&mut self, path: &[u8], parts: Parts) {
        match parts.complete() {
            Some(data) => {
                self.incomplete.remove(path);
                self.certificates
                    .insert(path.to_vec(), Some(Arc::new(data)));
            }
            None => {
                self.certificates.insert(path.to_vec(), None);
                self.incomplete.insert(path.to_vec(), Box::new(parts));
            }
        }
    }

    /// Takes the entries of a script's `CertCache.set` table into `parts`, in
    /// the order it gives them. The error is what the script is told.
    /// C: hlua_ckch_set()
    pub fn load_fields(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        fields: &[(Vec<u8>, Option<Vec<u8>>)],
        parts: &mut Parts,
        reports: &mut Vec<Report>,
    ) -> Result<(), Vec<u8>> {
        // A name C does not know is loaded as the one before it was.
        let mut known = None;
        for (name, value) in fields {
            if name == b"filename" {
                continue;
            }
            known = FIELDS.iter().find(|f| f.0 == &name[..]).or(known);
            let Some(&(suffix, kind)) = known else {
                return Err([&b"Unsupported field '"[..], name, b"'"].concat());
            };
            // C would read through a null pointer for what is no string.
            let loaded = match value {
                Some(value) => self.load_payload(env, path, kind, value, parts, reports),
                None => Err(Vec::new()),
            };
            if let Err(mut why) = loaded {
                why.extend_from_slice(b"Can't load the payload for '");
                why.extend_from_slice(suffix);
                why.push(b'\'');
                return Err(why);
            }
        }
        Ok(())
    }
}

impl Store {
    /// Takes a payload of `set ssl cert` into `parts`. `path` is the name of
    /// the certificate, without the suffix of `kind`. The error is what C
    /// says before "Can't load the payload".
    pub fn load_payload(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        kind: PayloadKind,
        payload: &[u8],
        parts: &mut Parts,
        reports: &mut Vec<Report>,
    ) -> Result<(), Vec<u8>> {
        // As `ssl_sock_copy_cert_key_and_chain()`, which leaves it out.
        parts.encrypted = false;
        // C forgets the identifier of a certificate whose parts change, and
        // does not give up the hold that came with it.
        if matches!(
            kind,
            PayloadKind::Pem | PayloadKind::Key | PayloadKind::Issuer
        ) {
            parts.ocsp.forget_entry();
        }
        match kind {
            PayloadKind::Pem => {
                let mut said = Vec::new();
                let pem = self.parse_pem(env, path, payload, &mut said, reports)?;
                // What OpenSSL fails to read without saying why C takes as
                // loaded, and nothing changes.
                let Some(certificate) = pem.certificate else {
                    return Ok(());
                };
                // Everything else is of the certificate before.
                *parts = Parts {
                    certificate: Some(certificate),
                    key: pem.key,
                    chain: pem.chain,
                    chain_file: pem.chain_file,
                    encrypted: pem.encrypted,
                    dh_parameters: pem.dh_parameters,
                    sctl: None,
                    ocsp: Held::default(),
                    ocsp_issuer: None,
                };
            }
            PayloadKind::Key => {
                let (key, encrypted) = self.read_key(env, path, payload, reports);
                let key = key.map_err(|e| {
                    text(&[
                        b"unable to load private key from file '",
                        path,
                        b"' (",
                        e.openssl().as_bytes(),
                        b").\n",
                    ])
                })?;
                (parts.key, parts.encrypted) = (Some(key), encrypted);
            }
            PayloadKind::Ocsp => {
                let joined: Vec<u8> = payload
                    .iter()
                    .copied()
                    .filter(|&c| c != b'\r' && c != b'\n')
                    .collect();
                let response = hap_core::base64::decode(&joined)
                    .map_err(|_| b"Error reading OCSP response in base64 format".to_vec())?;
                parts.ocsp.replace(response);
            }
            PayloadKind::Sctl => {
                if !valid_sctl(payload) {
                    return Err(Vec::new());
                }
                parts.sctl = Some(payload.to_vec());
            }
            PayloadKind::Issuer => {
                let issuer = first_certificate(payload)
                    .map_err(|_| text(&[b"'", path, b"' cannot be read or parsed'.\n"]))?;
                parts.ocsp_issuer = Some(issuer);
            }
        }
        Ok(())
    }
}
