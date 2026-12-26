//! The words of a `crt-list` line or a `crt-store` `load` line that say where
//! the parts of a certificate are, and loading a certificate by them.
//! C: ssl_ckch.c: ckch_conf_parse(), ckch_conf_cmp(), ckch_store_load_files()

use std::sync::Arc;

use super::certificate::{Bases, CertificateData};
use super::generate::KeyKind;
use super::{Environment, Report, Store, text};
use crate::x509;

/// The file keywords, in the order C loads and compares them.
pub(super) const FILES: [&str; 4] = ["key", "ocsp", "issuer", "sctl"];

/// What a line says about its certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateOptions {
    /// `crt`: the file of a `crt-store` line. A `crt-list` line has its path
    /// in front, which wins over this.
    pub certificate: Option<Vec<u8>>,
    /// `key`, `ocsp`, `issuer` and `sctl`.
    pub files: [Option<Vec<u8>>; 4],
    /// `ocsp-update`
    pub ocsp_update: Option<bool>,
    /// `jwt`
    pub jwt: bool,
    /// `acme`: the section that renews the certificate.
    pub acme: Option<Vec<u8>>,
    /// `domains` and `ips`, as written.
    pub domains: Option<Vec<u8>>,
    pub ips: Option<Vec<u8>>,
    /// `generate-dummy on`
    pub generate_dummy: bool,
    pub key_type: Option<Vec<u8>>,
    pub key_bits: i64,
    pub curves: Option<Vec<u8>>,
    /// Some keyword was given: the certificate must be described the same way
    /// wherever it is named.
    pub used: bool,
    /// Described by a `crt-store`, so that naming it without keywords is fine.
    pub from_store: bool,
    /// `ocsp-update.mode` when the certificate came to be described, which
    /// holds without `ocsp-update`.
    pub default_update: bool,
}

/// Why a word was not taken.
#[derive(Debug)]
pub enum Refused {
    Unknown,
    /// The message, without the place.
    Value(Vec<u8>),
}

impl CertificateOptions {
    /// Takes a keyword with its value; the result is a warning.
    pub fn keyword(
        &mut self,
        word: &[u8],
        value: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Refused> {
        let value = value.unwrap_or_default();
        let expected = |what: &str| {
            Refused::Value(text(&[
                b"cannot parse '",
                word,
                b"' value '",
                value,
                b"', ",
                what.as_bytes(),
                b".\n",
            ]))
        };
        let switch = || match value {
            b"on" => Ok(true),
            b"off" => Ok(false),
            _ => Err(expected("'on' or 'off' is expected")),
        };
        let slot = match word {
            b"crt" => Some(&mut self.certificate),
            b"acme" => Some(&mut self.acme),
            b"domains" => Some(&mut self.domains),
            b"ips" => Some(&mut self.ips),
            b"keytype" => Some(&mut self.key_type),
            b"curves" => Some(&mut self.curves),
            _ => FILES
                .iter()
                .position(|f| f.as_bytes() == word)
                .map(|at| &mut self.files[at]),
        };
        let mut warning = None;
        if let Some(slot) = slot {
            warning = slot
                .is_some()
                .then(|| text(&[b"'", word, b"' already specified, overwriting."]));
            *slot = Some(value.to_vec());
        } else {
            match word {
                b"jwt" => {
                    switch()?;
                    self.jwt = true;
                }
                b"ocsp-update" => self.ocsp_update = Some(switch()?),
                b"generate-dummy" => self.generate_dummy = switch()?,
                b"bits" => {
                    let (number, end) = hap_core::number::strtol(value, 10);
                    if end != value.len() {
                        return Err(expected("an integer is expected"));
                    }
                    self.key_bits = number;
                }
                // A name for `crt-store` lines, which means nothing elsewhere.
                b"alias" => {}
                _ => return Err(Refused::Unknown),
            }
        }
        self.used = true;
        Ok(warning)
    }

    /// The keywords that are understood but that nothing acts on yet.
    pub fn unserved(&self) -> Vec<&'static str> {
        [(
            self.generate_dummy && !self.can_generate(),
            "generate-dummy",
        )]
        .into_iter()
        .filter_map(|(set, word)| set.then_some(word))
        .collect()
    }

    /// Whether there is code to make the key `generate-dummy` asks for.
    fn can_generate(&self) -> bool {
        match check_generation(self) {
            // What a `bind` line can serve.
            Ok(Some(KeyKind::Rsa(bits))) => (2048..=8192).contains(&bits),
            Ok(Some(KeyKind::Ec(curve))) => (23..=25).contains(&curve),
            _ => false,
        }
    }

    fn differences(&self, new: &CertificateOptions) -> Vec<u8> {
        let shown = |v: &Option<Vec<u8>>| v.clone().unwrap_or_else(|| b"(null)".to_vec());
        let mut out = Vec::new();
        let mut compare = |name: &str, old: &Option<Vec<u8>>, new: &Option<Vec<u8>>| {
            if old != new {
                out.extend(text(&[
                    b"- different parameter '",
                    name.as_bytes(),
                    b"' : previously '",
                    &shown(old),
                    b"' vs '",
                    &shown(new),
                    b"'\n",
                ]));
            }
        };
        for (at, name) in FILES.iter().enumerate() {
            compare(name, &self.files[at], &new.files[at]);
        }
        // `default` is what `ocsp-update.mode` says.
        let default_update = self.default_update;
        if self.ocsp_update.unwrap_or(default_update) != new.ocsp_update.unwrap_or(default_update) {
            let mode = |m: Option<bool>| match m {
                None if default_update => "'default' (ocsp-update.mode on)",
                None => "'default' (ocsp-update.mode off)",
                Some(true) => "'on'",
                Some(false) => "'off'",
            };
            let line = format!(
                "- different parameter 'ocsp-update' : previously {} vs {}\n",
                mode(self.ocsp_update),
                mode(new.ocsp_update)
            );
            out.extend(line.into_bytes());
        }
        let mut compare = |name: &str, old: &Option<Vec<u8>>, new: &Option<Vec<u8>>| {
            if old != new {
                out.extend(text(&[
                    b"- different parameter '",
                    name.as_bytes(),
                    b"' : previously '",
                    &shown(old),
                    b"' vs '",
                    &shown(new),
                    b"'\n",
                ]));
            }
        };
        compare("acme", &self.acme, &new.acme);
        compare("keytype", &self.key_type, &new.key_type);
        compare("curves", &self.curves, &new.curves);
        out
    }

    /// `ckch_conf_cmp()`: `self` is how the certificate was first described.
    pub fn differs_from(&self, new: &CertificateOptions) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.from_store {
            if !new.used {
                return None;
            }
        } else if self.used && !new.used {
            out.extend_from_slice(
                b"Can't use the certificate previously defined with keywords without these keywords:\n",
            );
        } else if !self.used && new.used {
            out.extend_from_slice(
                b"Can't use the certificate previously defined without any keyword with these keywords:\n",
            );
        } else if !self.used {
            return None;
        }
        out.extend(self.differences(new));
        (!out.is_empty()).then_some(out)
    }
}

/// How a certificate in the store was described.
pub type Stored = CertificateOptions;

/// `RSA_MIN_MODULUS_BITS`
const MIN_RSA_BITS: i32 = 512;
/// The longest number `bn_expand_internal()` makes room for.
const MAX_BIGNUM_BITS: i32 = i32::MAX / (4 * 64) * 64;

/// What `crt` itself checks of the keywords that make up a certificate, and
/// the key to make one with `generate-dummy`.
pub(super) fn check_generation(options: &CertificateOptions) -> Result<Option<KeyKind>, Vec<u8>> {
    if !options.generate_dummy {
        if options.key_type.is_some() || options.key_bits != 0 || options.curves.is_some() {
            return Err(
                b"keyword 'keytype', 'bits' and 'curves' require 'generate-dummy' set to 'on'\n"
                    .to_vec(),
            );
        }
        return Ok(None);
    }
    let elliptic = match options.key_type.as_deref() {
        None | Some(b"RSA") => false,
        Some(b"ECDSA") => true,
        Some(_) => return Err(b"keyword 'keytype' requires either 'RSA' or 'ECDSA'.".to_vec()),
    };
    let curves = options.curves.as_deref().unwrap_or(b"P-384");
    if !elliptic {
        let bits = match options.key_bits as i32 {
            0 => 2048,
            // What OpenSSL says of sizes it has no key for.
            1..MIN_RSA_BITS => return Err(b"Can't set the bits on the new private key.\n".to_vec()),
            bits if !(0..=MAX_BIGNUM_BITS).contains(&bits) => {
                return Err(b"Can't generate a private key.\n".to_vec());
            }
            bits => bits,
        };
        return Ok(Some(KeyKind::Rsa(bits.unsigned_abs())));
    }
    match x509::curve_group(curves) {
        Some(group) => Ok(Some(KeyKind::Ec(group))),
        None => Err(text(&[b"unsupported curves '", curves, b"'."])),
    }
}

impl Store {
    /// Loads a certificate as a `crt-list` line describes it,
    /// `ckch_store_new_load_files_conf()`, and keeps it under `path`. Without
    /// a file keyword the extra files are looked for, and C goes on when that
    /// fails: `None`, with the complaint added to `said`. With one, only what
    /// is named is read.
    pub(super) fn load_with_options(
        &mut self,
        env: &dyn Environment,
        path: &[u8],
        options: &CertificateOptions,
        said: &mut Vec<u8>,
        reports: &mut Vec<Report>,
    ) -> Result<Option<Arc<CertificateData>>, Vec<u8>> {
        let data = if options.files.iter().all(Option::is_none) {
            match self.load_files(env, path, reports) {
                Ok(data) => Some(Arc::new(data)),
                Err(why) => {
                    said.extend(why);
                    None
                }
            }
        } else {
            let bases = Bases::default();
            let mut notices = Vec::new();
            // C loads before the store has what the line says, so that
            // nothing is generated and nothing about it is checked.
            let loading = CertificateOptions {
                acme: None,
                generate_dummy: false,
                key_type: None,
                key_bits: 0,
                curves: None,
                ..options.clone()
            };
            match self.load_named(env, path, &loading, bases, &mut notices, reports) {
                Ok((data, more)) => {
                    said.extend(more);
                    data.ok().map(Arc::new)
                }
                // C's OCSP reader writes over what had been said.
                Err(why) if why.starts_with(b"Error ") => return Err(why),
                Err(why) => return Err([&said[..], &why].concat()),
            }
        };
        self.certificates.insert(path.to_vec(), data.clone());
        let stored = CertificateOptions {
            default_update: self.options.ocsp_update,
            ..options.clone()
        };
        self.stored.insert(path.to_vec(), stored);
        Ok(data)
    }

    /// A `load` line of a `crt-store`, `crtstore_parse_load()`: what it
    /// names is kept under `name`, which the caller makes of the alias, the
    /// store's name and `crt-base`. `false` when the name is taken. What is
    /// to be given as a notice goes to `notices`.
    pub fn crt_store_load(
        &mut self,
        env: &dyn Environment,
        name: &[u8],
        options: &CertificateOptions,
        bases: Bases,
        notices: &mut Vec<Vec<u8>>,
        reports: &mut Vec<Report>,
    ) -> Result<bool, Vec<u8>> {
        let file = options.certificate.clone().unwrap_or_default();
        let (data, _) = self.load_named(env, &file, options, bases, notices, reports)?;
        if self.certificates.contains_key(name) {
            return Ok(false);
        }
        self.keep(name, data);
        let stored = CertificateOptions {
            used: true,
            from_store: true,
            default_update: self.options.ocsp_update,
            ..options.clone()
        };
        self.stored.insert(name.to_vec(), stored);
        Ok(true)
    }
}
